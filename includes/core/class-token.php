<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * HMAC-signed Bearer token system.
 *
 * Token format: base64url(payload_json).hmac_sha256
 *
 * Payload: { user_id, email, capabilities_snapshot, token_version, issued_at, expires_at, aud, adm }
 *
 * No admin access: a token never carries administrator rights. Every token for
 * an administrator account (Generate token, Claude Desktop config, AI-app
 * sign-in over OAuth, /auth username + password, /auth/refresh) acts with
 * customer-level access only: see apply_access_limits(). Remote clients can
 * never perform administrative actions on the site.
 *
 * The AI cannot control identity. Email in payload is informational only.
 * All operations resolve the WP_User from user_id — never from parameters.
 */
class SPKWB_AIG_Token {

    /** Longest lifetime an administrator token may have: 7 days. */
    const ADMIN_MAX_HOURS = 168;

    /** Capabilities a token without admin access keeps (customer level). */
    const LIMITED_CAPS = [ 'read', 'level_0', 'exist' ];

    /** User IDs whose admin rights are switched off for this request. */
    private static $limited_users = [];

    /**
     * Return the signing secret, generating and persisting a strong 64-char one
     * when it is missing. Used on the issue path and proactively on
     * plugins_loaded, so multisite sub-sites and file-copy (no-activation)
     * deploys always get a per-site secret. verify() never self-heals — it fails
     * closed on a missing secret so a token can't be forged with an empty key.
     * A pre-existing non-empty secret is kept as-is (never rotated) so live
     * tokens stay valid.
     */
    public static function ensure_secret(): string {
        $secret = get_option( 'spkwb_aig_hmac_secret', '' );
        if ( is_string( $secret ) && '' !== $secret ) {
            return $secret;
        }
        $secret = wp_generate_password( 64, true, true );
        update_option( 'spkwb_aig_hmac_secret', $secret, false );
        return $secret;
    }

    // ── Issue a new signed token ─────────────────────────────────────────────
    /**
     * @param WP_User  $user           Identity the token resolves to.
     * @param int|null $lifetime_hours Lifetime; default = the spkwb_aig_token_lifetime option.
     */
    public static function issue( WP_User $user, ?int $lifetime_hours = null ): string {
        $lifetime = ( null !== $lifetime_hours && $lifetime_hours > 0 )
            ? $lifetime_hours
            : self::default_lifetime_hours();
        $version  = (int) get_user_meta( $user->ID, 'spkwb_aig_token_version', true );
        if ( $version < 1 ) $version = 1;

        $lifetime = min( $lifetime, self::ADMIN_MAX_HOURS );

        $caps = [];
        if ( user_can( $user, 'read' ) ) {
            $caps[] = 'read';
        }

        $payload = wp_json_encode( [
            'user_id'               => $user->ID,
            'email'                 => $user->user_email,
            'capabilities_snapshot' => $caps,
            'token_version'         => $version,
            'issued_at'             => time(),
            'expires_at'            => time() + ( $lifetime * HOUR_IN_SECONDS ),
            // Audience = the MCP resource this token is for (RFC 8707). Validated
            // on /mcp-server; tokens minted before this (no `aud`) still pass.
            'aud'                   => class_exists( 'SPKWB_AIG_OAuth' )
                ? SPKWB_AIG_OAuth::resource()
                : untrailingslashit( rest_url( 'speak2web-ai-gateway/v1/mcp-server' ) ),
        ] );

        $encoded   = self::base64url_encode( $payload );
        $secret    = self::ensure_secret();
        $signature = hash_hmac( 'sha256', $encoded, $secret );

        return $encoded . '.' . $signature;
    }

    // ── Verify a token — returns stdClass payload or WP_Error ───────────────
    public static function verify( string $token ) {
        if ( empty( $token ) ) {
            return new WP_Error( 'missing_token', __( 'No authentication token provided.', 'speak2web-ai-gateway' ) );
        }

        $dot = strrpos( $token, '.' );
        if ( $dot === false ) {
            return new WP_Error( 'invalid_token', __( 'Malformed token.', 'speak2web-ai-gateway' ) );
        }

        $encoded   = substr( $token, 0, $dot );
        $signature = substr( $token, $dot + 1 );
        $secret    = get_option( 'spkwb_aig_hmac_secret', '' );

        // Fail closed on a missing secret: hash_hmac( ..., '' ) is a valid,
        // publicly computable MAC, so an empty secret would make EVERY token
        // verify. Refuse rather than accept forged tokens.
        if ( ! is_string( $secret ) || '' === $secret ) {
            return new WP_Error( 'gateway_unconfigured', __( 'AI-Gateway is not fully configured — please re-activate the plugin.', 'speak2web-ai-gateway' ) );
        }

        $expected = hash_hmac( 'sha256', $encoded, $secret );
        if ( ! hash_equals( $expected, $signature ) ) {
            return new WP_Error( 'invalid_token', __( 'Token signature is invalid.', 'speak2web-ai-gateway' ) );
        }

        $payload_json = self::base64url_decode( $encoded );
        $payload      = json_decode( $payload_json );

        if ( ! $payload || ! isset( $payload->user_id, $payload->expires_at, $payload->token_version ) ) {
            return new WP_Error( 'invalid_token', __( 'Token payload is corrupt.', 'speak2web-ai-gateway' ) );
        }

        // Revocation is checked BEFORE expiry: otherwise a token that
        // is both revoked and expired returns token_expired, and /auth/refresh —
        // which tolerates expiry — would resurrect it. A revoked token must never
        // be refreshable, so it has to surface as token_revoked first.
        $current_version = (int) get_user_meta( (int) $payload->user_id, 'spkwb_aig_token_version', true );
        if ( $current_version < 1 ) $current_version = 1;
        if ( (int) $payload->token_version < $current_version ) {
            return new WP_Error( 'token_revoked', __( 'Token has been revoked. Please re-authenticate.', 'speak2web-ai-gateway' ) );
        }

        if ( time() > $payload->expires_at ) {
            return new WP_Error( 'token_expired', __( 'Your session has expired. Please re-authenticate.', 'speak2web-ai-gateway' ) );
        }

        self::apply_access_limits( $payload );

        return $payload;
    }

    // ── Admin access ─────────────────────────────────────────────────

    /**
     * Does this verified payload carry administrator rights? Never: tokens are
     * always customer-level, whatever the payload claims (an `adm` flag in an
     * older or forged token is ignored).
     */
    public static function grants_admin( $payload ): bool {
        return false;
    }

    /**
     * When a token for an administrator account does not carry admin access,
     * switch that account's admin rights off for the rest of this request: every
     * capability check (user_can, current_user_can, the tier checks, provider
     * checks, WP Abilities permission callbacks) then sees a customer-level user.
     * Done in map_meta_cap so it also holds for multisite super admins, whose
     * has_cap() short-circuits before the user_has_cap filter.
     */
    public static function apply_access_limits( $payload ): void {
        if ( ! is_object( $payload ) || ! isset( $payload->user_id ) ) {
            return;
        }
        $user_id = (int) $payload->user_id;
        if ( self::grants_admin( $payload ) || isset( self::$limited_users[ $user_id ] ) ) {
            return;
        }
        $user = get_userdata( $user_id );
        if ( ! $user || ! self::user_is_admin( $user ) ) {
            return;
        }
        self::$limited_users[ $user_id ] = true;
        if ( ! has_filter( 'map_meta_cap', [ __CLASS__, 'limit_caps' ] ) ) {
            add_filter( 'map_meta_cap', [ __CLASS__, 'limit_caps' ], PHP_INT_MAX, 4 );
        }
    }

    /** map_meta_cap filter: deny everything above customer level for limited users. */
    public static function limit_caps( $caps, $cap, $user_id, $args ) {
        if ( ! isset( self::$limited_users[ (int) $user_id ] ) ) {
            return $caps;
        }
        foreach ( (array) $caps as $c ) {
            if ( ! in_array( $c, self::LIMITED_CAPS, true ) ) {
                return [ 'do_not_allow' ];
            }
        }
        return $caps;
    }

    /** Is admin access switched off for this user in this request? */
    public static function is_limited( int $user_id ): bool {
        return isset( self::$limited_users[ $user_id ] );
    }

    /** Test helper: forget per-request limits. */
    public static function reset_access_limits(): void {
        self::$limited_users = [];
        remove_filter( 'map_meta_cap', [ __CLASS__, 'limit_caps' ], PHP_INT_MAX );
    }

    /**
     * Lifetime of sign-in tokens (/auth, /auth/refresh, AI-app sign-in) from the
     * Token Lifetime setting, clamped to 1 hour .. 7 days.
     */
    public static function default_lifetime_hours(): int {
        $hours = (int) get_option( 'spkwb_aig_token_lifetime', 24 );
        if ( $hours < 1 ) {
            $hours = 24;
        }
        return min( $hours, self::ADMIN_MAX_HOURS );
    }

    /** Administrator account? (unaffected by a limit already applied). */
    private static function user_is_admin( WP_User $user ): bool {
        if ( isset( self::$limited_users[ (int) $user->ID ] ) ) {
            return true;
        }
        return user_can( $user, 'manage_options' );
    }

    // ── Revoke all tokens for a user by incrementing the version ────────────
    public static function revoke( int $user_id ): void {
        $current = (int) get_user_meta( $user_id, 'spkwb_aig_token_version', true );
        if ( $current < 1 ) $current = 1;
        update_user_meta( $user_id, 'spkwb_aig_token_version', $current + 1 );
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private static function base64url_encode( string $data ): string {
        return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
    }

    private static function base64url_decode( string $data ): string {
        return base64_decode( strtr( $data, '-_', '+/' ) );
    }
}
