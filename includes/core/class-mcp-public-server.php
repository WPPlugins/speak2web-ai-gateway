<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Public MCP server — no-auth JSON-RPC 2.0 surface.
 *
 * POST /wp-json/speak2web-ai-gateway/v1/mcp-public
 *
 * Companion to SPKWB_AIG_MCP_RPC_Server (/mcp-server, authenticated, Tiers 2-3).
 * This endpoint requires NO token and NEVER establishes a WP user context — there
 * is no principal. It serves ONLY the SPKWB_AIG_Public_Toolset allowlist (read-only,
 * identity-free public tools), so it cannot dispatch a Tier-2 own-data or Tier-3
 * admin tool even though they live in the same Module Registry. The shared
 * registry and the four-tier model are untouched (Tier 1 stays empty there).
 *
 * Methods: initialize | ping | tools/list | tools/call | notifications/* → 202 |
 * (other → -32601 Method not found).
 *
 * Wire format mirrors SPKWB_AIG_MCP_RPC_Server exactly; the JSON-RPC/schema helpers
 * are duplicated here deliberately, to keep the locked authenticated server class
 * untouched.
 */
class SPKWB_AIG_MCP_Public_Server {

    const PROTOCOL_VERSION = '2025-03-26';

    public function register_routes(): void {
        register_rest_route( 'speak2web-ai-gateway/v1', '/mcp-public', [
            [
                'methods'             => 'POST',
                'callback'            => [ $this, 'handle' ],
                'permission_callback' => '__return_true', // intentionally public — no auth
            ],
            // Streamable HTTP: no SSE stream / session here — GET and DELETE
            // must get 405 + Allow, not WP's rest_no_route 404.
            [
                'methods'             => [ 'GET', 'DELETE' ],
                'callback'            => [ __CLASS__, 'method_not_allowed' ],
                'permission_callback' => '__return_true',
            ],
        ]);
    }

    /** 405 + Allow: POST (mirror SPKWB_AIG_MCP_RPC_Server::method_not_allowed). */
    public static function method_not_allowed(): WP_REST_Response {
        $resp = new WP_REST_Response( null, 405 );
        $resp->header( 'Allow', 'POST' );
        return $resp;
    }

    // ── Entry point ──────────────────────────────────────────────────────────
    public function handle( WP_REST_Request $request ): WP_REST_Response {
        // HTTPS enforcement — mirror the authenticated surfaces.
        if ( get_option( 'spkwb_aig_require_https', true ) && ! is_ssl() ) {
            return $this->rpc_error( null, -32000, __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }

        // Global gateway kill switch + the public server's own toggle.
        if ( ! get_option( 'spkwb_aig_gateway_enabled', true ) ) {
            return $this->rpc_error( null, -32000, __( 'Gateway is disabled.', 'speak2web-ai-gateway' ), 503 );
        }
        if ( ! get_option( 'spkwb_aig_mcp_public_enabled', false ) ) {
            return $this->rpc_error( null, -32000, __( 'Public MCP server is disabled.', 'speak2web-ai-gateway' ), 503 );
        }

        // Provider abilities register lazily on wp_abilities_api_init — make sure
        // that has fired on this REST request before we read the registry.
        if ( did_action( 'init' ) && class_exists( 'WP_Abilities_Registry' ) ) {
            WP_Abilities_Registry::get_instance();
        }

        $body = json_decode( (string) $request->get_body(), true );
        if ( ! is_array( $body ) ) {
            return $this->rpc_error( null, -32700, __( 'Parse error', 'speak2web-ai-gateway' ), 200 );
        }

        $id     = $body['id'] ?? null;
        $method = isset( $body['method'] ) ? (string) $body['method'] : '';
        $params = ( isset( $body['params'] ) && is_array( $body['params'] ) ) ? $body['params'] : [];

        // Notifications (no `id`; e.g. notifications/initialized) and client
        // responses are acknowledged with HTTP 202, never a JSON-RPC error.
        // (mirror SPKWB_AIG_MCP_RPC_Server)
        if ( '' !== $method && ( ! array_key_exists( 'id', $body ) || 0 === strpos( $method, 'notifications/' ) ) ) {
            return new WP_REST_Response( null, 202 );
        }
        if ( '' === $method && ( array_key_exists( 'result', $body ) || array_key_exists( 'error', $body ) ) ) {
            return new WP_REST_Response( null, 202 );
        }

        switch ( $method ) {
            case 'ping':
                return $this->rpc_result( $id, new stdClass() );
            case 'initialize':
                return $this->handle_initialize( $id, $params );
            case 'tools/list':
                return $this->handle_tools_list( $id );
            case 'tools/call':
                return $this->handle_tools_call( $id, $params );
            default:
                return $this->rpc_error( $id, -32601, __( 'Method not found', 'speak2web-ai-gateway' ), 200 );
        }
    }

    // ── initialize ───────────────────────────────────────────────────────────
    private function handle_initialize( $id, array $params = [] ): WP_REST_Response {
        $requested = isset( $params['protocolVersion'] ) ? (string) $params['protocolVersion'] : '';
        return $this->rpc_result( $id, [
            'protocolVersion' => SPKWB_AIG_MCP_RPC_Server::negotiate_protocol_version( $requested ),
            'capabilities'    => [ 'tools' => new stdClass() ],
            'serverInfo'      => [ 'name' => 'speak2web-ai-gateway-public', 'version' => SPKWB_AIG_VERSION ],
        ] );
    }

    // ── tools/list — allowlist only, no auth ─────────────────────────────────
    private function handle_tools_list( $id ): WP_REST_Response {
        $tools = [];
        foreach ( SPKWB_AIG_Public_Toolset::manifest() as $name => $tool ) {
            $tools[] = [
                'name'        => $name,
                'description' => $tool['description'] ?? '',
                'inputSchema' => $this->to_mcp_input_schema( $tool['input_schema'] ?? [] ),
            ];
        }
        return $this->rpc_result( $id, [ 'tools' => $tools ] );
    }

    // ── tools/call — allowlist only, anonymous, no current user ──────────────
    private function handle_tools_call( $id, array $params ): WP_REST_Response {
        $tool_name = isset( $params['name'] ) ? sanitize_text_field( (string) $params['name'] ) : '';
        $arguments = ( isset( $params['arguments'] ) && is_array( $params['arguments'] ) ) ? $params['arguments'] : [];

        $public = SPKWB_AIG_Public_Toolset::manifest();

        // Only allowlisted, configured public tools are reachable here. Any other
        // name — including a real Tier-2/3 tool — is "not available", so the public
        // surface never dispatches a personal-data or admin tool.
        if ( $tool_name === '' || ! isset( $public[ $tool_name ] ) ) {
            return $this->tool_error( $id, sprintf(
                /* translators: %s: tool name */
                __( 'Tool "%s" is not available on the public server.', 'speak2web-ai-gateway' ),
                $tool_name
            ) );
        }

        $tool = $public[ $tool_name ];

        // Defence in depth: never run anything above 'read' on the public surface,
        // even if the allowlist and the registry ever disagreed.
        if ( ( $tool['required_capability'] ?? 'read' ) !== 'read' ) {
            return $this->tool_error( $id, __( 'Tool is not available on the public server.', 'speak2web-ai-gateway' ) );
        }

        // No identity: do NOT wp_set_current_user(). Public tools are verified not
        // to read the WP_User; pass an anonymous user object purely to satisfy the
        // handler signature ( WP_User $user, array $params ).
        $anon = new WP_User( 0 );
        $args = $this->sanitize_params( $arguments, (array) ( $tool['input_schema'] ?? [] ) );

        $result = call_user_func( $tool['handler'], $anon, $args );

        if ( is_wp_error( $result ) ) {
            return $this->tool_error( $id, $result->get_error_message() );
        }

        return $this->rpc_result( $id, [
            'content' => [ [ 'type' => 'text', 'text' => wp_json_encode( $result ) ] ],
            'isError' => false,
        ] );
    }

    // ── Schema transform: AIG flat input_schema → JSON Schema Draft-7 ─────────
    // (mirror of SPKWB_AIG_MCP_RPC_Server::to_mcp_input_schema)
    private function to_mcp_input_schema( array $aig_schema ): array {
        $properties = [];
        $required   = [];

        foreach ( $aig_schema as $name => $field ) {
            $properties[ $name ] = array_filter( [
                'type'        => $field['type'] ?? 'string',
                'description' => $field['description'] ?? '',
            ] );
            if ( ! empty( $field['required'] ) ) {
                $required[] = $name;
            }
        }

        $schema = [ 'type' => 'object', 'properties' => $properties ? $properties : new stdClass() ];
        if ( $required ) {
            $schema['required'] = $required;
        }
        return $schema;
    }

    // ── Response builders (mirror SPKWB_AIG_MCP_RPC_Server) ────────────────────
    private function rpc_result( $id, $result ): WP_REST_Response {
        return new WP_REST_Response( [
            'jsonrpc' => '2.0',
            'id'      => $id,
            'result'  => $result,
        ], 200 );
    }

    private function rpc_error( $id, int $code, string $message, int $http_status ): WP_REST_Response {
        return new WP_REST_Response( [
            'jsonrpc' => '2.0',
            'id'      => $id,
            'error'   => [ 'code' => $code, 'message' => $message ],
        ], $http_status );
    }

    /** Tool-level failures: a successful JSON-RPC result with isError = true (MCP convention). */
    private function tool_error( $id, string $message ): WP_REST_Response {
        return $this->rpc_result( $id, [
            'content' => [ [ 'type' => 'text', 'text' => $message ] ],
            'isError' => true,
        ] );
    }

    // ── Param sanitization (mirror SPKWB_AIG_MCP_RPC_Server) ───────────────────
    private function sanitize_params( array $params, array $schema = [] ): array {
        $clean = [];
        foreach ( $params as $key => $value ) {
            $key      = sanitize_key( (string) $key );
            $declared = $schema[ $key ]['type'] ?? null;
            if ( is_array( $value ) ) {
                $clean[ $key ] = $this->sanitize_params( $value );
            } elseif ( 'string' === $declared ) {
                // Same rule as the authenticated servers: a declared string keeps
                // its type, so leading-zero ZIP codes and numeric SKUs survive.
                $clean[ $key ] = sanitize_text_field( (string) $value );
            } elseif ( is_int( $value ) || ctype_digit( (string) $value ) ) {
                $clean[ $key ] = absint( $value );
            } else {
                $clean[ $key ] = sanitize_text_field( (string) $value );
            }
        }
        return $clean;
    }
}
