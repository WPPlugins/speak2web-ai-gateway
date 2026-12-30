<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Handles /auth and /auth/refresh REST endpoints.
 *
 * POST /wp-json/speak2web-ai-gateway/v1/auth         — issue token
 * POST /wp-json/speak2web-ai-gateway/v1/auth/refresh — extend expiry, return new token
 */
class SPKWB_AIG_Auth_Handler {

    /** Hard ceiling on how long past expiry a token may still be refreshed (7 days). */
    const MAX_REFRESH_WINDOW = 604800;

    public function register_routes(): void {
        register_rest_route( 'speak2web-ai-gateway/v1', '/auth', [
            'methods'             => 'POST',
            'callback'            => [ $this, 'issue_token' ],
            'permission_callback' => '__return_true',
        ]);
        register_rest_route( 'speak2web-ai-gateway/v1', '/auth/refresh', [
            'methods'             => 'POST',
            'callback'            => [ $this, 'refresh_token' ],
            'permission_callback' => '__return_true',
        ]);
    }

    // ── POST /auth ───────────────────────────────────────────────────────────
    public function issue_token( WP_REST_Request $request ): WP_REST_Response {
        if ( $this->https_blocked() ) {
            return $this->error( 'https_required', __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }
        if ( $this->gateway_disabled() ) {
            return $this->error( 'gateway_disabled', __( 'Gateway is disabled.', 'speak2web-ai-gateway' ), 503 );
        }

        $ip      = $this->get_client_ip();
        $limiter = new SPKWB_AIG_RateLimiter();

        if ( $limiter->check( $ip ) ) {
            $remaining = $limiter->get_remaining_lockout( $ip );
            return $this->rate_limit_error( $remaining );
        }

        $username = sanitize_user( (string) $request->get_param( 'username' ) );
        $password = (string) $request->get_param( 'password' ); // do not sanitize — passwords are raw

        if ( empty( $username ) || empty( $password ) ) {
            return $this->error( 'missing_credentials', __( 'Username and password are required.', 'speak2web-ai-gateway' ), 400 );
        }

        // Username-scoped backstop: caps credential stuffing against a single
        // account even if the attacker rotates source IPs.
        if ( $limiter->check_user( $username ) ) {
            return $this->rate_limit_error( 0 );
        }

        $user = wp_authenticate( $username, $password );

        if ( is_wp_error( $user ) ) {
            $limiter->record_failure( $ip );
            $limiter->record_user_failure( $username );

            if ( $limiter->check( $ip ) ) {
                $remaining = $limiter->get_remaining_lockout( $ip );
                return $this->rate_limit_error( $remaining );
            }
            if ( $limiter->check_user( $username ) ) {
                return $this->rate_limit_error( 0 );
            }

            return $this->error( 'invalid_credentials', __( 'Invalid username or password.', 'speak2web-ai-gateway' ), 401 );
        }

        // Successful auth — clear failure counters
        $limiter->clear( $ip );
        $limiter->clear_user( $username );

        // Customer-level token, even for administrator accounts (1.9.0): admin
        // access is only granted by a token generated in wp-admin.
        $token = SPKWB_AIG_Token::issue( $user );

        return rest_ensure_response( [
            'token'      => $token,
            'user_id'    => $user->ID,
            'user_email' => $user->user_email,
            'expires_in'   => SPKWB_AIG_Token::default_lifetime_hours() * HOUR_IN_SECONDS,
            'admin_access' => false,
        ] );
    }

    // ── POST /auth/refresh ───────────────────────────────────────────────────
    public function refresh_token( WP_REST_Request $request ): WP_REST_Response {
        if ( $this->https_blocked() ) {
            return $this->error( 'https_required', __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }
        if ( $this->gateway_disabled() ) {
            return $this->error( 'gateway_disabled', __( 'Gateway is disabled.', 'speak2web-ai-gateway' ), 503 );
        }

        $auth_header = $request->get_header( 'Authorization' );
        $token_str   = trim( str_replace( 'Bearer ', '', (string) $auth_header ) );
        $payload     = SPKWB_AIG_Token::verify( $token_str );

        if ( is_wp_error( $payload ) ) {
            $code = $payload->get_error_code();
            // Allow refresh even on expiry, but not on revocation or bad signature
            if ( $code !== 'token_expired' ) {
                return $this->error( $code, $payload->get_error_message(), 401 );
            }
        }

        if ( is_wp_error( $payload ) ) {
            // Expired — re-decode without expiry check to get user_id
            $dot          = strrpos( $token_str, '.' );
            $encoded      = substr( $token_str, 0, $dot );
            $payload_json = base64_decode( strtr( $encoded, '-_', '+/' ) );
            $payload      = json_decode( $payload_json );
            if ( ! $payload || ! isset( $payload->user_id ) ) {
                return $this->error( 'invalid_token', __( 'Cannot refresh: token is corrupt.', 'speak2web-ai-gateway' ), 401 );
            }

            // Refresh has a hard ceiling: a token that expired longer ago than
            // the max-refresh window cannot be resurrected, so a long-lost token
            // never lives forever via refresh.
            $expires_at = isset( $payload->expires_at ) ? (int) $payload->expires_at : 0;
            if ( $expires_at > 0 && time() > $expires_at + self::MAX_REFRESH_WINDOW ) {
                return $this->error( 'refresh_window_expired', __( 'This session is too old to refresh. Please re-authenticate.', 'speak2web-ai-gateway' ), 401 );
            }
        }

        $user = get_userdata( (int) $payload->user_id );
        if ( ! $user ) {
            return $this->error( 'invalid_user', __( 'User not found.', 'speak2web-ai-gateway' ), 401 );
        }

        // Refresh never carries admin access forward: an administrator's generated
        // token expires after at most 7 days and must be generated again.
        $new_token = SPKWB_AIG_Token::issue( $user );

        return rest_ensure_response( [
            'token'      => $new_token,
            'user_id'    => $user->ID,
            'user_email' => $user->user_email,
            'expires_in'   => SPKWB_AIG_Token::default_lifetime_hours() * HOUR_IN_SECONDS,
            'admin_access' => false,
        ] );
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private function gateway_disabled(): bool {
        return ! get_option( 'spkwb_aig_gateway_enabled', true );
    }

    private function https_blocked(): bool {
        return get_option( 'spkwb_aig_require_https', true ) && ! is_ssl();
    }

    /**
     * Resolve the client IP for rate limiting.
     *
     * X-Forwarded-For is set by the client and was previously trusted (leftmost
     * entry), so an attacker could reset the per-IP counter on every request by
     * rotating the header — defeating the brute-force lockout entirely. We now
     * default to REMOTE_ADDR and honour XFF only when the admin declares how many
     * trusted reverse proxies sit in front of WordPress via
     * spkwb_aig_trusted_proxy_hops. With N trusted hops we take the entry N places
     * from the RIGHT of the chain (what the outermost trusted proxy actually
     * saw), which the client cannot forge.
     */
    private function get_client_ip(): string {
        $remote = ! empty( $_SERVER['REMOTE_ADDR'] )
            ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) )
            : '';

        $hops = (int) get_option( 'spkwb_aig_trusted_proxy_hops', 0 );
        if ( $hops > 0 && ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
            $chain = array_values( array_filter( array_map(
                'trim',
                explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) )
            ) ) );
            if ( ! empty( $chain ) ) {
                $idx = count( $chain ) - $hops;
                if ( $idx < 0 ) { $idx = 0; }
                if ( ! empty( $chain[ $idx ] ) ) {
                    return $chain[ $idx ];
                }
            }
        }

        return $remote ?: '0.0.0.0';
    }

    private function error( string $code, string $message, int $status ): WP_REST_Response {
        return new WP_REST_Response( [
            'code'    => $code,
            'message' => $message,
            'data'    => [ 'status' => $status ],
        ], $status );
    }

    private function rate_limit_error( int $remaining_seconds ): WP_REST_Response {
        $response = $this->error(
            'too_many_attempts',
            __( 'Too many failed login attempts. Please try again later.', 'speak2web-ai-gateway' ),
            429
        );
        $response->header( 'Retry-After', (string) $remaining_seconds );
        return $response;
    }
}
