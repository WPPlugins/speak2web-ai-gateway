<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * REST endpoint registration and tool dispatch.
 *
 * Legacy endpoint (kept alongside the standard /mcp-server):
 *
 * POST /wp-json/speak2web-ai-gateway/v1/mcp       — execute a tool
 * GET  /wp-json/speak2web-ai-gateway/v1/mcp/tools — get filtered tool manifest
 */
class SPKWB_AIG_MCP_Handler {

    public function register_routes(): void {
        register_rest_route( 'speak2web-ai-gateway/v1', '/mcp', [
            'methods'             => 'POST',
            'callback'            => [ $this, 'dispatch' ],
            'permission_callback' => '__return_true',
        ]);
        register_rest_route( 'speak2web-ai-gateway/v1', '/mcp/tools', [
            'methods'             => 'GET',
            'callback'            => [ $this, 'get_tools' ],
            'permission_callback' => '__return_true',
        ]);
    }

    /**
     * Force the WordPress Abilities API to initialize on this request.
     *
     * WP 6.9's Abilities API is a lazy singleton: `wp_abilities_api_init` only
     * fires the first time `WP_Abilities_Registry::get_instance()` is called
     * after the `init` action. Touching the registry here fires it
     * deterministically before we read the Module Registry, so REST callers and
     * modules added through `spkwb_aig_register_modules` that rely on abilities
     * see the same state as wp-admin.
     */
    private function ensure_abilities_initialized(): void {
        if ( did_action( 'init' ) && class_exists( 'WP_Abilities_Registry' ) ) {
            WP_Abilities_Registry::get_instance();
        }
    }

    // ── POST /mcp — tool dispatch ────────────────────────────────────────────
    public function dispatch( WP_REST_Request $request ): WP_REST_Response {
        // HTTPS check
        if ( get_option( 'spkwb_aig_require_https', true ) && ! is_ssl() ) {
            return $this->error( 'https_required', __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }

        // Provider abilities register lazily on wp_abilities_api_init — make sure
        // that has fired on this REST request before we resolve tools.
        $this->ensure_abilities_initialized();

        // Kill switch
        if ( ! get_option( 'spkwb_aig_gateway_enabled', true ) ) {
            return $this->error( 'gateway_disabled', __( 'Gateway is disabled.', 'speak2web-ai-gateway' ), 503 );
        }

        // Token auth
        $auth_header = $request->get_header( 'Authorization' );
        $token_str   = str_replace( 'Bearer ', '', (string) $auth_header );
        $payload     = SPKWB_AIG_Token::verify( $token_str );
        if ( is_wp_error( $payload ) ) {
            $code = $payload->get_error_code();
            $msg  = $payload->get_error_message();
            $status = ( $code === 'token_expired' ) ? 401 : 401;
            return $this->error( $code, $msg, $status );
        }

        // Resolve user from token — NEVER from params
        $user = get_userdata( (int) $payload->user_id );
        if ( ! $user ) {
            return $this->error( 'invalid_user', __( 'User not found.', 'speak2web-ai-gateway' ), 401 );
        }

        // Tool lookup
        $tool_name = sanitize_text_field( (string) $request->get_param( 'tool' ) );
        $tools     = SPKWB_AIG_Module_Registry::instance()->get_all_tools();

        if ( empty( $tool_name ) || ! isset( $tools[ $tool_name ] ) ) {
            return $this->error( 'tool_not_found', __( 'Tool not found.', 'speak2web-ai-gateway' ), 404 );
        }

        $tool = $tools[ $tool_name ];

        // Capability check
        $required_cap = $tool['required_capability'] ?? 'read';
        if ( ! user_can( $user, $required_cap ) ) {
            return $this->error( 'insufficient_capability', __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );
        }

        // Tier check: a tool above the caller's tier is "not found"
        // even if it forgot to set a stricter required_capability — this catches
        // the misconfigured-tier-3-tool gap that the capability check alone
        // misses, and mirrors /mcp-server and the manifest so higher-tier tool
        // names don't leak to lower tiers.
        $caller_tier = SPKWB_AIG_Module_Registry::MAX_TIER;
        if ( (int) ( $tool['tier'] ?? 1 ) > $caller_tier ) {
            return $this->error( 'tool_not_found', __( 'Tool not found.', 'speak2web-ai-gateway' ), 404 );
        }

        // Establish WP user context (token-derived) so handlers that delegate to
        // WP Abilities pass the callee ability's permission callback, which
        // checks the current user. Identity is ALWAYS the token user, never
        // request params.
        wp_set_current_user( (int) $payload->user_id );

        // Sanitize params
        $raw_params = $request->get_params();
        unset( $raw_params['tool'] );
        $params = $this->sanitize_params( $raw_params, (array) ( $tool['input_schema'] ?? [] ) );

        // Execute handler
        $start  = microtime( true );
        $result = call_user_func( $tool['handler'], $user, $params );
        $ms     = (int) round( ( microtime( true ) - $start ) * 1000 );

        if ( is_wp_error( $result ) ) {
            $this->log_request( $tool_name, $user->user_email, 'error', $ms );
            return $this->error( $result->get_error_code(), $result->get_error_message(), 400 );
        }

        $this->log_request( $tool_name, $user->user_email, 'ok', $ms );
        return $this->no_store( rest_ensure_response( $result ) );
    }

    // ── GET /mcp/tools — tier-filtered manifest ──────────────────────────────
    public function get_tools( WP_REST_Request $request ): WP_REST_Response {
        if ( get_option( 'spkwb_aig_require_https', true ) && ! is_ssl() ) {
            return $this->error( 'https_required', __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }

        // Provider abilities register lazily on wp_abilities_api_init — make sure
        // that has fired on this REST request before we read the manifest.
        $this->ensure_abilities_initialized();

        // Determine caller's tier from token (or anonymous)
        $caller_tier = 1;
        $auth_header = $request->get_header( 'Authorization' );
        if ( ! empty( $auth_header ) ) {
            $token_str = str_replace( 'Bearer ', '', $auth_header );
            $payload   = SPKWB_AIG_Token::verify( $token_str );
            if ( ! is_wp_error( $payload ) ) {
                $user = get_userdata( (int) $payload->user_id );
                if ( $user ) {
                    $caller_tier = SPKWB_AIG_Module_Registry::MAX_TIER;
                }
            }
        }

        $all_tools = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        $manifest  = [];

        foreach ( $all_tools as $name => $tool ) {
            $tool_tier = (int) ( $tool['tier'] ?? 1 );
            if ( $tool_tier > $caller_tier ) continue;

            $manifest[] = [
                'name'        => $name,
                'tier'        => $tool_tier,
                'module'      => $tool['module'] ?? '',
                'description' => $tool['description'] ?? '',
            ];
        }

        return $this->no_store( rest_ensure_response( [ 'tools' => $manifest ] ) );
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private function sanitize_params( array $params, array $schema = [] ): array {
        $clean = [];
        foreach ( $params as $key => $value ) {
            $key      = sanitize_key( (string) $key );
            $declared = $schema[ $key ]['type'] ?? null;
            if ( is_array( $value ) ) {
                $clean[ $key ] = $this->sanitize_params( $value );
            } elseif ( 'string' === $declared ) {
                // A schema-declared string keeps its type: digit-only values
                // (phone numbers, leading-zero zips) must never become ints —
                // strict WP Abilities schemas reject the coerced type and
                // leading zeros are silently lost.
                $clean[ $key ] = sanitize_text_field( (string) $value );
            } elseif ( is_int( $value ) || ctype_digit( (string) $value ) ) {
                $clean[ $key ] = absint( $value );
            } else {
                $clean[ $key ] = sanitize_text_field( (string) $value );
            }
        }
        return $clean;
    }

    private function error( string $code, string $message, int $status ): WP_REST_Response {
        return $this->no_store( new WP_REST_Response( [
            'code'    => $code,
            'message' => $message,
            'data'    => [ 'status' => $status ],
        ], $status ) );
    }

    /**
     * Authed, per-token-varying responses must never be cached by an
     * intermediary (host proxies have cached authed REST GETs before).
     */
    private function no_store( WP_REST_Response $response ): WP_REST_Response {
        $response->header( 'Cache-Control', 'no-store, private' );
        $response->header( 'Vary', 'Authorization' );
        return $response;
    }

    private function log_request( string $tool, string $email, string $status, int $ms ): void {
        if ( ! ( defined( 'SPKWB_AIG_DEBUG' ) && SPKWB_AIG_DEBUG === true ) ) return;

        $log = get_option( 'spkwb_aig_debug_log', [] );
        if ( ! is_array( $log ) ) $log = [];

        // Mask email: j***@example.com
        $masked = preg_replace( '/(?<=.).(?=[^@]*@)/', '*', $email );

        array_unshift( $log, [
            'timestamp' => current_time( 'mysql' ),
            'tool'      => $tool,
            'user'      => $masked,
            'status'    => $status,
            'ms'        => $ms,
        ] );

        if ( count( $log ) > 10 ) {
            $log = array_slice( $log, 0, 10 );
        }

        update_option( 'spkwb_aig_debug_log', $log );
    }
}
