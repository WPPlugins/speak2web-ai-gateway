<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Standard MCP (Model Context Protocol) server — JSON-RPC 2.0 over Streamable HTTP.
 *
 * POST /wp-json/speak2web-ai-gateway/v1/mcp-server
 *
 * Speaks the MCP spec (2025-03-26) so Claude Desktop, Claude Code, Gemini, and any
 * MCP-compatible client can connect natively and use AIG's registered tools.
 *
 * This is a parallel surface to the simpler custom `/mcp` endpoint
 * (`SPKWB_AIG_MCP_Handler`). Both read the same Module Registry tools and enforce the same
 * four-tier security model — only the wire format differs.
 *
 * Methods:
 *   initialize       — handshake; requires a Bearer token (401 starts OAuth).
 *   ping             — liveness; empty result, no auth.
 *   tools/list       — tier-filtered manifest in MCP shape; requires a Bearer token.
 *   tools/call       — dispatch a tool; requires a Bearer token.
 *   notifications/*  — (and any JSON-RPC notification/response) HTTP 202, no body.
 *   (other)          — JSON-RPC error -32601 "Method not found".
 */
class SPKWB_AIG_MCP_RPC_Server {

    const PROTOCOL_VERSION = '2025-03-26';

    /**
     * Spec revisions this server can negotiate. Wire-identical for our feature
     * set (tools only, JSON responses, no sessions): 2025-06-18 additionally
     * removed JSON-RPC batching (we never accepted batches) and added the
     * MCP-Protocol-Version request header (we tolerate any).
     */
    const SUPPORTED_PROTOCOL_VERSIONS = [ '2025-03-26', '2025-06-18' ];

    public function register_routes(): void {
        register_rest_route( 'speak2web-ai-gateway/v1', '/mcp-server', [
            [
                'methods'             => 'POST',
                'callback'            => [ $this, 'handle' ],
                'permission_callback' => '__return_true', // auth handled inside handle()
            ],
            // Streamable HTTP: a server that offers no SSE stream and no session
            // must answer GET/DELETE with 405, not WP's rest_no_route 404 —
            // clients (claude.ai polls GET) treat 404 as "endpoint gone".
            [
                'methods'             => [ 'GET', 'DELETE' ],
                'callback'            => [ __CLASS__, 'method_not_allowed' ],
                'permission_callback' => '__return_true',
            ],
        ]);
    }

    /** 405 + Allow: POST for the non-POST half of the Streamable HTTP transport. */
    public static function method_not_allowed(): WP_REST_Response {
        $resp = new WP_REST_Response( null, 405 );
        $resp->header( 'Allow', 'POST' );
        return $resp;
    }

    // ── Entry point ──────────────────────────────────────────────────────────
    public function handle( WP_REST_Request $request ): WP_REST_Response {
        // HTTPS enforcement — mirror SPKWB_AIG_MCP_Handler.
        if ( get_option( 'spkwb_aig_require_https', true ) && ! is_ssl() ) {
            return $this->rpc_error( null, -32000, __( 'AI-Gateway requires HTTPS.', 'speak2web-ai-gateway' ), 403 );
        }

        // Global kill switch, then the standard server's own toggle.
        if ( ! get_option( 'spkwb_aig_gateway_enabled', true ) ) {
            return $this->rpc_error( null, -32000, __( 'Gateway is disabled.', 'speak2web-ai-gateway' ), 503 );
        }
        if ( ! get_option( 'spkwb_aig_mcp_server_enabled', true ) ) {
            return $this->rpc_error( null, -32000, __( 'MCP server is disabled.', 'speak2web-ai-gateway' ), 503 );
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

        // JSON-RPC notifications (no `id`; e.g. notifications/initialized, sent
        // by every client right after initialize) and client→server responses
        // must be accepted with HTTP 202 and no body — answering them with a
        // -32601 error made strict 2025-06-18 clients abort the handshake.
        // (Streamable HTTP transport spec)
        if ( $this->is_notification_or_response( $body, $method ) ) {
            return new WP_REST_Response( null, 202 );
        }

        switch ( $method ) {
            case 'ping':
                // Liveness check — MUST answer promptly with an empty result.
                return $this->rpc_result( $id, new stdClass() );
            case 'initialize':
                // Require a valid token on initialize too. MCP clients (e.g.
                // claude.ai custom connectors) connect by POSTing initialize
                // first; if it returns 200 they consider the server connected and
                // never see the 401 that triggers OAuth — then tools/list 401s and
                // they show "no tools". Returning 401 + WWW-Authenticate here (via
                // auth_error) makes the very first request start the OAuth flow.
                // Authenticated clients send their bearer on every request, so
                // initialize-with-token still succeeds.
                $auth = $this->authenticate( $request );
                if ( is_wp_error( $auth ) ) {
                    return $this->auth_error( $id, $auth );
                }
                return $this->handle_initialize( $id, $params );
            case 'tools/list':
                return $this->handle_tools_list( $id, $request );
            case 'tools/call':
                return $this->handle_tools_call( $id, $request, $params );
            default:
                return $this->rpc_error( $id, -32601, __( 'Method not found', 'speak2web-ai-gateway' ), 200 );
        }
    }

    // ── initialize ───────────────────────────────────────────────────────────
    private function handle_initialize( $id, array $params = [] ): WP_REST_Response {
        $requested = isset( $params['protocolVersion'] ) ? (string) $params['protocolVersion'] : '';
        return $this->rpc_result( $id, [
            'protocolVersion' => self::negotiate_protocol_version( $requested ),
            // Empty object (not array) — MCP capabilities are keyed maps.
            'capabilities'    => [ 'tools' => new stdClass() ],
            'serverInfo'      => [ 'name' => 'speak2web-ai-gateway', 'version' => self::public_version() ],
        ] );
    }

    /**
     * Version negotiation (MCP lifecycle): echo the client's revision when we
     * support it; answer a newer client with our newest supported revision and
     * an older/absent one with our oldest, so both sides land on a revision the
     * client can accept. Revisions are ISO dates, so string order is version
     * order.
     */
    public static function negotiate_protocol_version( string $requested ): string {
        if ( in_array( $requested, self::SUPPORTED_PROTOCOL_VERSIONS, true ) ) {
            return $requested;
        }
        $newest = self::SUPPORTED_PROTOCOL_VERSIONS[ count( self::SUPPORTED_PROTOCOL_VERSIONS ) - 1 ];
        if ( '' !== $requested && strcmp( $requested, $newest ) > 0 ) {
            return $newest;
        }
        return self::PROTOCOL_VERSION;
    }

    /**
     * Coarse version for the unauthenticated initialize handshake — the exact
     * build (e.g. 1.7.0-rc.10) is not disclosed to anonymous callers.
     */
    private static function public_version(): string {
        $v     = defined( 'SPKWB_AIG_VERSION' ) ? (string) SPKWB_AIG_VERSION : '0';
        $major = explode( '.', ltrim( $v, 'vV' ) )[0];
        return ctype_digit( $major ) ? $major . '.x' : 'unknown';
    }

    /**
     * True for JSON-RPC notifications (a `method` but no `id` member — includes
     * every `notifications/*` method) and for client→server *responses* (a
     * `result`/`error` but no method). Both are acknowledged with 202.
     */
    private function is_notification_or_response( array $body, string $method ): bool {
        if ( '' !== $method ) {
            return ! array_key_exists( 'id', $body ) || 0 === strpos( $method, 'notifications/' );
        }
        return array_key_exists( 'result', $body ) || array_key_exists( 'error', $body );
    }

    // ── tools/list ───────────────────────────────────────────────────────────
    private function handle_tools_list( $id, WP_REST_Request $request ): WP_REST_Response {
        $auth = $this->authenticate( $request );
        if ( is_wp_error( $auth ) ) return $this->auth_error( $id, $auth );

        $caller_tier = $auth['tier'];
        $all_tools   = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        $tools       = [];

        foreach ( $all_tools as $name => $tool ) {
            // Tier gate: a tool is listed only when its tier <= the caller's tier.
            if ( (int) ( $tool['tier'] ?? 1 ) > $caller_tier ) continue;
            $tools[] = [
                // Normalize to the MCP/Claude tool-name charset (no "/").
                'name'        => self::normalize_tool_name( $name ),
                'description' => $tool['description'] ?? '',
                'inputSchema' => self::to_mcp_input_schema( $tool['input_schema'] ?? [] ),
            ];
        }

        return $this->rpc_result( $id, [ 'tools' => $tools ] );
    }

    // ── tools/call ───────────────────────────────────────────────────────────
    private function handle_tools_call( $id, WP_REST_Request $request, array $params ): WP_REST_Response {
        $auth = $this->authenticate( $request );
        if ( is_wp_error( $auth ) ) return $this->auth_error( $id, $auth );
        $user        = $auth['user'];
        $caller_tier = $auth['tier'];

        $tool_name = isset( $params['name'] ) ? sanitize_text_field( (string) $params['name'] ) : '';
        $arguments = ( isset( $params['arguments'] ) && is_array( $params['arguments'] ) ) ? $params['arguments'] : [];

        $tools = SPKWB_AIG_Module_Registry::instance()->get_all_tools();

        // Resolve the client-facing (normalized, slash-free) name back to the
        // canonical Module Registry key.
        $canonical = $this->resolve_tool_name( $tools, $tool_name );

        // Unknown/ambiguous tool, or one the caller's tier can't reach — same
        // "not found" response either way, so higher-tier tool names don't leak.
        if ( $canonical === null
            || (int) ( $tools[ $canonical ]['tier'] ?? 1 ) > $caller_tier ) {
            return $this->tool_error( $id, sprintf(
                /* translators: %s: tool name */
                __( 'Tool "%s" not found.', 'speak2web-ai-gateway' ), $tool_name
            ) );
        }

        $tool = $tools[ $canonical ];

        // Capability check (mirror SPKWB_AIG_MCP_Handler).
        $required_cap = $tool['required_capability'] ?? 'read';
        if ( ! user_can( $user, $required_cap ) ) {
            return $this->tool_error( $id, __( 'Permission denied.', 'speak2web-ai-gateway' ) );
        }

        // Establish WP user context (token-derived) so handlers that delegate to
        // WP Abilities pass the callee ability's permission callback, which
        // checks the current user. Identity is ALWAYS the token user, never
        // request params.
        wp_set_current_user( (int) $user->ID );

        $args = $this->sanitize_params( $arguments, (array) ( $tool['input_schema'] ?? [] ) );

        $result = call_user_func( $tool['handler'], $user, $args );

        if ( is_wp_error( $result ) ) {
            return $this->tool_error( $id, $result->get_error_message() );
        }

        return $this->rpc_result( $id, [
            'content' => [ [ 'type' => 'text', 'text' => wp_json_encode( $result ) ] ],
            'isError' => false,
        ] );
    }

    // ── Auth helper ──────────────────────────────────────────────────────────
    /**
     * Resolve the caller from the Bearer token.
     *
     * @return array{user:WP_User,tier:int}|WP_Error
     */
    private function authenticate( WP_REST_Request $request ) {
        $auth_header = $request->get_header( 'Authorization' );
        if ( empty( $auth_header ) ) {
            return new WP_Error( 'missing_authorization', __( 'Missing Authorization header.', 'speak2web-ai-gateway' ), [ 'status' => 401 ] );
        }

        $token   = trim( str_replace( 'Bearer ', '', (string) $auth_header ) );
        $payload = SPKWB_AIG_Token::verify( $token );
        if ( is_wp_error( $payload ) ) {
            return new WP_Error( $payload->get_error_code(), $payload->get_error_message(), [ 'status' => 401 ] );
        }

        $user = get_userdata( (int) $payload->user_id );
        if ( ! $user ) {
            return new WP_Error( 'invalid_user', __( 'User not found.', 'speak2web-ai-gateway' ), [ 'status' => 401 ] );
        }

        // Audience binding (RFC 8707 / MCP): a token carrying an `aud` MUST be
        // intended for this MCP resource. Tokens minted before audience binding
        // (no `aud`) are still accepted for backward compatibility.
        if ( class_exists( 'SPKWB_AIG_OAuth' ) && ! empty( $payload->aud ) ) {
            $auds = is_array( $payload->aud ) ? $payload->aud : [ $payload->aud ];
            if ( ! in_array( SPKWB_AIG_OAuth::resource(), $auds, true ) ) {
                return new WP_Error( 'invalid_audience', __( 'Token is not valid for this MCP server.', 'speak2web-ai-gateway' ), [ 'status' => 401 ] );
            }
        }

        $tier = SPKWB_AIG_Module_Registry::MAX_TIER;
        return [ 'user' => $user, 'tier' => $tier ];
    }

    // ── Tool-name normalization ──────────────────────────────────
    /**
     * Normalize a Module Registry tool name to the MCP/Claude tool-name charset.
     * Claude's tool-use API requires names to match ^[a-zA-Z0-9_-]{1,64}$, so a
     * "/" (e.g. a third-party module's "vendor/tool-name") is rejected by the
     * client. Replace any disallowed character with "-" and cap at 64 chars.
     * Pure function of the name only, so tools/call can reverse-resolve without
     * state. Only the standard MCP surface normalizes — the legacy /mcp endpoint
     * and WP Abilities keep the canonical names.
     */
    private static function normalize_tool_name( string $name ): string {
        return substr( preg_replace( '/[^a-zA-Z0-9_-]/', '-', $name ), 0, 64 );
    }

    /**
     * Resolve an incoming (normalized) tool name back to its canonical Module
     * Registry key. A client may also send the canonical name directly. Returns
     * the canonical key, or null when there is no match OR the normalized name is
     * ambiguous (two canonical tools collide — logged, treated as not-found so a
     * collision can never mis-dispatch).
     */
    private function resolve_tool_name( array $tools, string $incoming ): ?string {
        if ( $incoming === '' ) return null;
        if ( isset( $tools[ $incoming ] ) ) return $incoming; // canonical passthrough

        $matches = [];
        foreach ( $tools as $canonical => $_tool ) {
            if ( self::normalize_tool_name( $canonical ) === $incoming ) {
                $matches[] = $canonical;
            }
        }
        if ( count( $matches ) === 1 ) return $matches[0];
        if ( count( $matches ) > 1 && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Only with WP_DEBUG on: flags a tool-name collision for the site admin.
            error_log( "speak2web AI Gateway MCP: ambiguous normalized tool name '{$incoming}' → " . implode( ', ', $matches ) );
        }
        return null;
    }

    // ── Schema transform: AIG flat input_schema → JSON Schema Draft-7 ─────────
    private static function to_mcp_input_schema( array $aig_schema ): array {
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

    // ── Response builders ────────────────────────────────────────────────────
    private function rpc_result( $id, $result ): WP_REST_Response {
        return $this->no_store( new WP_REST_Response( [
            'jsonrpc' => '2.0',
            'id'      => $id,
            'result'  => $result,
        ], 200 ) );
    }

    private function rpc_error( $id, int $code, string $message, int $http_status ): WP_REST_Response {
        return $this->no_store( new WP_REST_Response( [
            'jsonrpc' => '2.0',
            'id'      => $id,
            'error'   => [ 'code' => $code, 'message' => $message ],
        ], $http_status ) );
    }

    /** Authed, per-token-varying responses must never be cached by intermediaries. */
    private function no_store( WP_REST_Response $response ): WP_REST_Response {
        $response->header( 'Cache-Control', 'no-store, private' );
        $response->header( 'Vary', 'Authorization' );
        return $response;
    }

    /** Auth failures: JSON-RPC error body + the HTTP status carried on the WP_Error. */
    private function auth_error( $id, WP_Error $error ): WP_REST_Response {
        $data   = $error->get_error_data();
        $status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 401;
        $resp   = $this->rpc_error( $id, -32001, $error->get_error_message(), $status );

        // Advertise the OAuth 2.1 protected-resource metadata so MCP clients can
        // discover the authorization server and start the auth-code + PKCE flow.
        // Additive — the JSON-RPC error body is unchanged.
        if ( 401 === $status && class_exists( 'SPKWB_AIG_OAuth' ) ) {
            $resp->header(
                'WWW-Authenticate',
                sprintf( 'Bearer resource_metadata="%s"', SPKWB_AIG_OAuth::protected_resource_metadata_url() )
            );
        }
        return $resp;
    }

    /** Tool-level failures: a successful JSON-RPC result with isError = true (MCP convention). */
    private function tool_error( $id, string $message ): WP_REST_Response {
        return $this->rpc_result( $id, [
            'content' => [ [ 'type' => 'text', 'text' => $message ] ],
            'isError' => true,
        ] );
    }

    // ── Param sanitization (mirror SPKWB_AIG_MCP_Handler) ──────────────────────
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
}
