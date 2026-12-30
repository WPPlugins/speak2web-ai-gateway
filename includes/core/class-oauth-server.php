<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * MCP OAuth 2.1 — authorization server + discovery.
 *
 * AIG acts as BOTH the OAuth 2.1 resource server and authorization server (the
 * MCP spec permits co-hosting); the user's WordPress login is the consent step,
 * and the issued access_token is the existing SPKWB_AIG_Token minted for the
 * logged-in WP user (opaque to clients) so MCP dispatch is unchanged.
 *
 * Protected resource: the authenticated MCP endpoint /mcp-server. A client that
 * calls it without a token gets 401 + WWW-Authenticate (added in
 * SPKWB_AIG_MCP_RPC_Server) whose resource_metadata points at the protected-
 * resource metadata; from there it discovers this AS and runs the
 * authorization-code + PKCE flow.
 *
 * ── Discovery is served under /wp-json, NOT root /.well-known ────────────────
 * Many managed hosts (for example SiteGround/nginx) intercept /.well-known/* at the
 * filesystem and never route it to WordPress. /wp-json always routes to WP, so
 * the discovery documents live there and the OAuth **issuer is the REST base**.
 *
 * Client identity: RFC 7591 DCR (below) or a CIMD URL — a client_id that is
 * itself an HTTPS URL resolving to a Client ID Metadata Document (MCP auth rev
 * 2025-11-25; claude.ai + ChatGPT prefer it over DCR).
 *
 * ── Endpoints ───────────────────────────────────────────────────────────────
 *   register  — REST POST /wp-json/speak2web-ai-gateway/v1/oauth/register   (RFC 7591 DCR)
 *   token     — REST POST /wp-json/speak2web-ai-gateway/v1/oauth/token      (code+PKCE, refresh)
 *   authorize — FRONT-END GET/POST home_url('/?spkwb_aig_oauth=authorize')
 *               (front-end, not REST, so the WP login cookie + auth_redirect()
 *                work normally for the browser consent step)
 *
 * Spec anchor: MCP authorization rev 2025-06-18.
 */
class SPKWB_AIG_OAuth {

    const SCOPE            = 'mcp';
    const CODE_TTL         = 120;                  // auth-code lifetime (seconds)
    const RT_TTL           = 30 * DAY_IN_SECONDS;  // refresh-token lifetime
    const CLIENTS_OPTION   = 'spkwb_aig_oauth_clients';
    const MAX_CLIENTS      = 200;                   // bound unauthenticated DCR growth
    const MAX_REDIRECT_URIS = 5;                     // per registered client
    const MAX_URI_LENGTH    = 2000;                  // per redirect_uri
    const MAX_NAME_LENGTH   = 100;                   // client_name shown on the consent screen

    // ── URLs / identity ──────────────────────────────────────────────────────
    public static function resource(): string {
        return untrailingslashit( rest_url( 'speak2web-ai-gateway/v1/mcp-server' ) );
    }
    /** Issuer = REST base (path-bearing, valid per RFC 8414) so AS metadata resolves under /wp-json. */
    public static function issuer(): string {
        return untrailingslashit( rest_url( 'speak2web-ai-gateway/v1' ) );
    }
    public static function protected_resource_metadata_url(): string {
        return rest_url( 'speak2web-ai-gateway/v1/.well-known/oauth-protected-resource' );
    }
    public static function authorization_endpoint(): string {
        return add_query_arg( 'spkwb_aig_oauth', 'authorize', home_url( '/' ) );
    }
    public static function token_endpoint(): string {
        return rest_url( 'speak2web-ai-gateway/v1/oauth/token' );
    }
    public static function registration_endpoint(): string {
        return rest_url( 'speak2web-ai-gateway/v1/oauth/register' );
    }
    public static function revocation_endpoint(): string {
        return rest_url( 'speak2web-ai-gateway/v1/oauth/revoke' );
    }

    // ── REST routes: discovery + register + token ────────────────────────────
    public static function register_routes(): void {
        $ns  = 'speak2web-ai-gateway/v1';
        $pub = [ 'methods' => 'GET', 'permission_callback' => '__return_true' ];

        register_rest_route( $ns, '/\.well-known/oauth-protected-resource', $pub + [
            'callback' => fn() => self::rest_metadata( self::protected_resource_metadata() ),
        ] );
        register_rest_route( $ns, '/\.well-known/oauth-authorization-server', $pub + [
            'callback' => fn() => self::rest_metadata( self::authorization_server_metadata() ),
        ] );
        register_rest_route( $ns, '/\.well-known/openid-configuration', $pub + [
            'callback' => fn() => self::rest_metadata( self::authorization_server_metadata() ),
        ] );

        register_rest_route( $ns, '/oauth/register', [
            'methods'             => 'POST',
            'permission_callback' => '__return_true',
            'callback'            => [ __CLASS__, 'handle_register' ],
        ] );
        register_rest_route( $ns, '/oauth/token', [
            'methods'             => 'POST',
            'permission_callback' => '__return_true',
            'callback'            => [ __CLASS__, 'handle_token' ],
        ] );
        register_rest_route( $ns, '/oauth/revoke', [
            'methods'             => 'POST',
            'permission_callback' => '__return_true',
            'callback'            => [ __CLASS__, 'handle_revoke' ],
        ] );
    }

    private static function rest_metadata( array $doc ): WP_REST_Response {
        $resp = rest_ensure_response( $doc );
        $resp->header( 'Access-Control-Allow-Origin', '*' );
        // no-store, not a short public TTL: hosts have been seen APPENDING a
        // year-long max-age to REST responses ("public, max-age=3600,
        // max-age=31536000" observed live), and a proxy-cached discovery doc
        // serves stale endpoint URLs long after a config change. no-store wins
        // over any appended directive; these documents are trivial to build.
        $resp->header( 'Cache-Control', 'no-store' );
        return $resp;
    }

    // ── Metadata documents (RFC 9728 / RFC 8414) ─────────────────────────────
    public static function protected_resource_metadata(): array {
        return [
            'resource'                 => self::resource(),
            'authorization_servers'    => [ self::issuer() ],
            'scopes_supported'         => [ self::SCOPE ],
            'bearer_methods_supported' => [ 'header' ],
        ];
    }
    public static function authorization_server_metadata(): array {
        return [
            'issuer'                                => self::issuer(),
            'authorization_endpoint'                => self::authorization_endpoint(),
            'token_endpoint'                        => self::token_endpoint(),
            'registration_endpoint'                 => self::registration_endpoint(),
            'revocation_endpoint'                   => self::revocation_endpoint(),
            'response_types_supported'              => [ 'code' ],
            'grant_types_supported'                 => [ 'authorization_code', 'refresh_token' ],
            'code_challenge_methods_supported'      => [ 'S256' ],
            'token_endpoint_auth_methods_supported' => [ 'none', 'client_secret_post', 'client_secret_basic' ],
            'scopes_supported'                      => [ self::SCOPE ],
            // CIMD (Client ID Metadata Documents, MCP auth rev 2025-11-25):
            // claude.ai and ChatGPT prefer a URL client_id over DCR — DCR mints
            // a fresh client row on every reconnect, CIMD is stateless. Clients
            // require BOTH this flag and "none" in token_endpoint_auth_methods_
            // supported before they use CIMD.
            'client_id_metadata_document_supported' => true,
        ];
    }

    // ── Dynamic Client Registration (RFC 7591) ───────────────────────────────
    public static function handle_register( WP_REST_Request $request ) {
        $limited = self::rate_limited( 'oauth_register', 20 );
        if ( $limited ) {
            return $limited;
        }
        // Registration writes to the database for anonymous callers, so it is
        // closed whenever the gateway or its MCP server is switched off.
        if ( ! get_option( 'spkwb_aig_gateway_enabled', true ) || ! get_option( 'spkwb_aig_mcp_server_enabled', true ) ) {
            return self::oauth_error( 'temporarily_unavailable', __( 'The MCP server is disabled on this site.', 'speak2web-ai-gateway' ), 503 );
        }
        $body = $request->get_json_params();
        if ( ! is_array( $body ) ) {
            return self::oauth_error( 'invalid_client_metadata', __( 'A JSON body is required.', 'speak2web-ai-gateway' ), 400 );
        }

        $redirect_uris = isset( $body['redirect_uris'] ) && is_array( $body['redirect_uris'] ) ? $body['redirect_uris'] : [];
        // Bound what an anonymous caller can make us store.
        if ( count( $redirect_uris ) > self::MAX_REDIRECT_URIS ) {
            /* translators: %d: maximum number of redirect URIs */
            return self::oauth_error( 'invalid_redirect_uri', sprintf( __( 'At most %d redirect_uris may be registered.', 'speak2web-ai-gateway' ), self::MAX_REDIRECT_URIS ), 400 );
        }
        foreach ( $redirect_uris as $uri ) {
            if ( ! is_string( $uri ) || strlen( $uri ) > self::MAX_URI_LENGTH ) {
                return self::oauth_error( 'invalid_redirect_uri', __( 'Each redirect_uri must be a string of at most 2000 characters.', 'speak2web-ai-gateway' ), 400 );
            }
        }
        $redirect_uris = array_values( array_filter( array_map( 'esc_url_raw', $redirect_uris ) ) );
        if ( empty( $redirect_uris ) ) {
            return self::oauth_error( 'invalid_redirect_uri', __( 'At least one redirect_uri is required.', 'speak2web-ai-gateway' ), 400 );
        }
        foreach ( $redirect_uris as $uri ) {
            if ( ! self::is_registrable_redirect_uri( $uri ) ) {
                /* translators: %s: the rejected redirect URI */
                return self::oauth_error( 'invalid_redirect_uri', sprintf( __( 'redirect_uri must be https or a loopback address: %s', 'speak2web-ai-gateway' ), $uri ), 400 );
            }
        }

        $auth_method = isset( $body['token_endpoint_auth_method'] ) ? sanitize_text_field( $body['token_endpoint_auth_method'] ) : 'none';
        if ( ! in_array( $auth_method, [ 'none', 'client_secret_post', 'client_secret_basic' ], true ) ) {
            $auth_method = 'none';
        }

        $client = [
            'client_id'                  => 'spkwb_' . bin2hex( random_bytes( 16 ) ),
            'redirect_uris'              => $redirect_uris,
            'client_name'                => isset( $body['client_name'] ) && is_string( $body['client_name'] )
                ? mb_substr( sanitize_text_field( $body['client_name'] ), 0, self::MAX_NAME_LENGTH )
                : 'MCP Client',
            'token_endpoint_auth_method' => $auth_method,
            'grant_types'                => [ 'authorization_code', 'refresh_token' ],
            'response_types'             => [ 'code' ],
            'created'                    => time(),
        ];
        if ( 'none' !== $auth_method ) {
            $client['client_secret'] = bin2hex( random_bytes( 32 ) );
        }

        self::save_client( $client );

        $out = [
            'client_id'                  => $client['client_id'],
            'client_name'                => $client['client_name'],
            'redirect_uris'              => $client['redirect_uris'],
            'token_endpoint_auth_method' => $client['token_endpoint_auth_method'],
            'grant_types'                => $client['grant_types'],
            'response_types'             => $client['response_types'],
            'client_id_issued_at'        => $client['created'],
        ];
        if ( isset( $client['client_secret'] ) ) {
            $out['client_secret']            = $client['client_secret'];
            $out['client_secret_expires_at'] = 0; // never expires
        }

        $resp = rest_ensure_response( $out );
        $resp->set_status( 201 );
        return $resp;
    }

    // ── Token endpoint (authorization_code + refresh_token) ──────────────────
    public static function handle_token( WP_REST_Request $request ) {
        $limited = self::rate_limited( 'oauth_token', 120 );
        if ( $limited ) {
            return $limited;
        }
        if ( get_option( 'spkwb_aig_require_https', true ) && ! is_ssl() ) {
            return self::oauth_error( 'invalid_request', __( 'HTTPS required.', 'speak2web-ai-gateway' ), 403 );
        }
        $grant = (string) $request->get_param( 'grant_type' );
        if ( 'authorization_code' === $grant ) {
            return self::token_from_code( $request );
        }
        if ( 'refresh_token' === $grant ) {
            return self::token_from_refresh( $request );
        }
        return self::oauth_error( 'unsupported_grant_type', __( 'Unsupported grant_type.', 'speak2web-ai-gateway' ), 400 );
    }

    /**
     * Token revocation (RFC 7009). Always returns 200, even for an unknown token.
     * Revokes a refresh token by deleting it; stateless HMAC access tokens are
     * revoked by bumping the user's spkwb_aig_token_version ("rotate everything").
     */
    public static function handle_revoke( WP_REST_Request $request ): WP_REST_Response {
        $token = (string) $request->get_param( 'token' );
        if ( '' !== $token ) {
            delete_transient( 'spkwb_aig_oauth_rt_' . hash( 'sha256', $token ) );
        }
        $resp = rest_ensure_response( (object) [] );
        $resp->header( 'Cache-Control', 'no-store' );
        return $resp;
    }

    /**
     * The client's credentials from HTTP Basic (client_secret_basic) or the
     * body (client_secret_post / public clients). Returns [ client_id, secret ].
     */
    private static function client_credentials( WP_REST_Request $request ): array {
        $auth = (string) $request->get_header( 'authorization' );
        if ( 0 === stripos( $auth, 'Basic ' ) ) {
            $decoded = base64_decode( trim( substr( $auth, 6 ) ), true );
            if ( false !== $decoded && false !== strpos( $decoded, ':' ) ) {
                list( $id, $secret ) = explode( ':', $decoded, 2 );
                return [ rawurldecode( $id ), rawurldecode( $secret ) ];
            }
        }
        return [ (string) $request->get_param( 'client_id' ), (string) $request->get_param( 'client_secret' ) ];
    }

    /** A client registered with a secret must present it (RFC 6749 section 2.3). */
    private static function client_authenticated( string $client_id, string $secret ): bool {
        $client = self::get_client( $client_id );
        if ( ! $client || empty( $client['client_secret'] ) ) {
            return true; // public client (PKCE is its proof) or a CIMD client
        }
        return '' !== $secret && hash_equals( (string) $client['client_secret'], $secret );
    }

    private static function token_from_code( WP_REST_Request $request ) {
        $code         = (string) $request->get_param( 'code' );
        $redirect_uri = (string) $request->get_param( 'redirect_uri' );
        list( $client_id, $secret ) = self::client_credentials( $request );
        $verifier     = (string) $request->get_param( 'code_verifier' );

        if ( ! self::client_authenticated( $client_id, $secret ) ) {
            return self::oauth_error( 'invalid_client', __( 'Client authentication failed.', 'speak2web-ai-gateway' ), 401 );
        }

        $data = self::take_code( $code );
        if ( ! $data ) {
            return self::oauth_error( 'invalid_grant', __( 'Authorization code is invalid or expired.', 'speak2web-ai-gateway' ), 400 );
        }
        if ( $client_id !== $data['client_id'] || $redirect_uri !== $data['redirect_uri'] ) {
            return self::oauth_error( 'invalid_grant', __( 'client_id / redirect_uri mismatch.', 'speak2web-ai-gateway' ), 400 );
        }
        if ( '' === $verifier || ! self::pkce_matches( $data['code_challenge'], $verifier ) ) {
            return self::oauth_error( 'invalid_grant', __( 'PKCE verification failed.', 'speak2web-ai-gateway' ), 400 );
        }
        $user = get_userdata( (int) $data['user_id'] );
        if ( ! $user ) {
            return self::oauth_error( 'invalid_grant', __( 'User no longer exists.', 'speak2web-ai-gateway' ), 400 );
        }
        self::touch_client( $client_id );
        return self::issue_token_response( $user, $client_id, $data['scope'] );
    }

    private static function token_from_refresh( WP_REST_Request $request ) {
        $refresh   = (string) $request->get_param( 'refresh_token' );
        list( $client_id, $secret ) = self::client_credentials( $request );

        if ( '' === $client_id ) {
            return self::oauth_error( 'invalid_request', __( 'client_id is required.', 'speak2web-ai-gateway' ), 400 );
        }
        if ( ! self::client_authenticated( $client_id, $secret ) ) {
            return self::oauth_error( 'invalid_client', __( 'Client authentication failed.', 'speak2web-ai-gateway' ), 401 );
        }
        $data = self::take_refresh( $refresh );
        if ( ! $data ) {
            return self::oauth_error( 'invalid_grant', __( 'Refresh token is invalid or expired.', 'speak2web-ai-gateway' ), 400 );
        }
        if ( $client_id !== $data['client_id'] ) {
            return self::oauth_error( 'invalid_grant', __( 'client_id mismatch.', 'speak2web-ai-gateway' ), 400 );
        }
        $user = get_userdata( (int) $data['user_id'] );
        if ( ! $user ) {
            return self::oauth_error( 'invalid_grant', __( 'User no longer exists.', 'speak2web-ai-gateway' ), 400 );
        }
        // Revoke Tokens (token_version bump) ends every app connection made before it.
        $current_version = (int) get_user_meta( (int) $user->ID, 'spkwb_aig_token_version', true );
        if ( (int) ( $data['token_version'] ?? 0 ) < $current_version ) {
            return self::oauth_error( 'invalid_grant', __( 'Refresh token has been revoked.', 'speak2web-ai-gateway' ), 400 );
        }
        // Rotate: the old refresh token was already consumed by take_refresh().
        return self::issue_token_response( $user, $data['client_id'], $data['scope'] );
    }

    /** Mint the access token (the existing HMAC token) + a rotating refresh token. */
    private static function issue_token_response( WP_User $user, string $client_id, string $scope ): WP_REST_Response {
        $hours   = SPKWB_AIG_Token::default_lifetime_hours(); // customer-level token, max 7 days
        $access  = SPKWB_AIG_Token::issue( $user, $hours );
        $refresh = self::store_refresh( (int) $user->ID, $client_id, $scope );

        $resp = rest_ensure_response( [
            'access_token'  => $access,
            'token_type'    => 'Bearer',
            'expires_in'    => $hours * HOUR_IN_SECONDS,
            'refresh_token' => $refresh,
            'scope'         => $scope ?: self::SCOPE,
        ] );
        $resp->header( 'Cache-Control', 'no-store' );
        $resp->header( 'Pragma', 'no-cache' );
        return $resp;
    }

    // ── Authorize (front-end: WP login + consent) ────────────────────────────
    public static function maybe_handle_authorize(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- OAuth authorize endpoint (RFC 6749); the consent POST below is nonce-checked.
        if ( ! isset( $_GET['spkwb_aig_oauth'] ) || 'authorize' !== sanitize_key( wp_unslash( $_GET['spkwb_aig_oauth'] ) ) ) {
            return;
        }
        nocache_headers();

        $is_post = ( isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) );
        $src     = $is_post ? $_POST : $_GET; // phpcs:ignore WordPress.Security.NonceVerification

        $client_id    = isset( $src['client_id'] ) ? sanitize_text_field( wp_unslash( $src['client_id'] ) ) : '';
        $redirect_uri = isset( $src['redirect_uri'] ) ? esc_url_raw( wp_unslash( $src['redirect_uri'] ) ) : '';
        $resp_type    = isset( $src['response_type'] ) ? sanitize_text_field( wp_unslash( $src['response_type'] ) ) : '';
        $challenge    = isset( $src['code_challenge'] ) ? sanitize_text_field( wp_unslash( $src['code_challenge'] ) ) : '';
        $method       = isset( $src['code_challenge_method'] ) ? sanitize_text_field( wp_unslash( $src['code_challenge_method'] ) ) : '';
        $state        = isset( $src['state'] ) ? sanitize_text_field( wp_unslash( $src['state'] ) ) : '';
        $scope        = isset( $src['scope'] ) ? sanitize_text_field( wp_unslash( $src['scope'] ) ) : self::SCOPE;
        $resource     = isset( $src['resource'] ) ? esc_url_raw( wp_unslash( $src['resource'] ) ) : '';

        $client = self::resolve_client( $client_id ); // DCR store or CIMD URL

        // 1. Hard-validate client + redirect_uri BEFORE trusting redirect_uri.
        if ( ! $client || ! self::redirect_uri_allowed( $client['redirect_uris'], $redirect_uri ) ) {
            wp_die(
                esc_html__( 'Invalid OAuth client or redirect URI.', 'speak2web-ai-gateway' ),
                esc_html__( 'Authorization error', 'speak2web-ai-gateway' ),
                [ 'response' => 400 ]
            );
        }
        // 2. Malformed requests. Errors are only redirected for a signed-in user;
        // an anonymous visitor gets an error page, so this URL can never be used
        // as an open redirect to an attacker-registered address.
        $bad_request = ( 'code' !== $resp_type ) ? 'unsupported_response_type'
            : ( ( '' === $challenge || 'S256' !== $method ) ? 'invalid_request' : '' );
        if ( '' !== $bad_request ) {
            if ( ! is_user_logged_in() ) {
                wp_die(
                    esc_html__( 'This authorization request is not valid.', 'speak2web-ai-gateway' ),
                    esc_html__( 'Authorization error', 'speak2web-ai-gateway' ),
                    [ 'response' => 400 ]
                );
            }
            self::redirect_error( $redirect_uri, $state, $bad_request );
        }

        // 3. Require WP login (front-end context → cookie + auth_redirect work).
        if ( ! is_user_logged_in() ) {
            auth_redirect(); // redirects to wp-login and returns here; exits internally
            exit;
        }

        // 3b. Administrators may only connect apps that return to a known AI-app
        // address or to their own computer. Anyone can register a client named
        // "Claude". An OAuth token never carries admin rights (see
        // SPKWB_AIG_Token::apply_access_limits), so this is defense in depth: an
        // admin who clicks Allow on a phishing link still hands over nothing
        // beyond their own customer-level data.
        if ( user_can( wp_get_current_user(), 'manage_options' ) && ! self::admin_redirect_allowed( $redirect_uri ) ) {
            wp_die(
                esc_html( sprintf(
                    /* translators: %s: host name the app would send the code to */
                    __( 'For your security, administrator accounts can only connect AI apps that return to a known address. This request would send your access to %s. If you trust this app, connect it with a non-administrator account or a token from speak2web AI Gateway > Settings > MCP Server.', 'speak2web-ai-gateway' ),
                    (string) wp_parse_url( $redirect_uri, PHP_URL_HOST )
                ) ),
                esc_html__( 'Connection blocked', 'speak2web-ai-gateway' ),
                [ 'response' => 403 ]
            );
        }

        // 4. Consent.
        if ( $is_post ) {
            $nonce_ok = isset( $_POST['_spkwb_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_spkwb_nonce'] ) ), 'spkwb_aig_oauth_consent' );
            $approved = $nonce_ok && isset( $_POST['decision'] ) && 'allow' === sanitize_key( wp_unslash( $_POST['decision'] ) );
            if ( ! $approved ) {
                self::redirect_error( $redirect_uri, $state, 'access_denied' );
            }
            $code = self::store_code( [
                'client_id'      => $client_id,
                'redirect_uri'   => $redirect_uri,
                'code_challenge' => $challenge,
                'user_id'        => get_current_user_id(),
                'scope'          => $scope,
                'resource'       => $resource,
            ] );
            // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- OAuth redirect to the client's registered redirect_uri (validated above); it is off-site by design and may use a loopback or custom scheme, which wp_safe_redirect() would reject.
            wp_redirect( add_query_arg( array_filter( [ 'code' => $code, 'state' => $state ] ), $redirect_uri ) );
            exit;
        }

        // GET + logged in → render the consent screen.
        self::render_consent( $client, [
            'client_id'             => $client_id,
            'redirect_uri'          => $redirect_uri,
            'response_type'         => $resp_type,
            'code_challenge'        => $challenge,
            'code_challenge_method' => $method,
            'state'                 => $state,
            'scope'                 => $scope,
            'resource'              => $resource,
        ] );
        exit;
    }

    private static function render_consent( array $client, array $params ): void {
        $user      = wp_get_current_user();
        $site      = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
        $client_nm = $client['client_name'] ?: __( 'An application', 'speak2web-ai-gateway' );
        $action    = self::authorization_endpoint();
        $nonce     = wp_create_nonce( 'spkwb_aig_oauth_consent' );
        $is_admin  = user_can( $user, 'manage_options' );
        $dest_host = (string) wp_parse_url( $params['redirect_uri'], PHP_URL_HOST );

        wp_register_style(
            'spkwb-aig-oauth-consent',
            SPKWB_AIG_PLUGIN_URL . 'assets/oauth-consent.css',
            [],
            SPKWB_AIG_VERSION
        );

        status_header( 200 );
        nocache_headers();
        // Frame-protect the authorization endpoint (RFC 9700): front-end pages are
        // framable by default and the consent nonce does not stop clickjacking.
        header( 'X-Frame-Options: DENY' );
        header( "Content-Security-Policy: frame-ancestors 'none'" );
        header( 'Referrer-Policy: no-referrer' );
        ?><!doctype html>
<html <?php language_attributes(); ?>>
<head>
<meta charset="<?php bloginfo( 'charset' ); ?>" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex,nofollow" />
<title><?php
  /* translators: %s: name of the AI app asking for access */
  echo esc_html( sprintf( __( 'Authorize %s', 'speak2web-ai-gateway' ), $client_nm ) );
?></title>
<?php wp_print_styles( 'spkwb-aig-oauth-consent' ); ?>
</head>
<body>
<div class="box">
  <h1><?php
    /* translators: %s: name of the AI app asking for access */
    echo esc_html( sprintf( __( 'Connect %s', 'speak2web-ai-gateway' ), $client_nm ) );
  ?></h1>
  <p class="sub"><?php
    /* translators: %s: site name */
    echo esc_html( sprintf( __( 'to your account on %s', 'speak2web-ai-gateway' ), $site ) );
  ?></p>
  <div class="who">
    <?php
    /* translators: 1: user display name, 2: user email address */
    echo esc_html( sprintf( __( 'Signed in as %1$s (%2$s)', 'speak2web-ai-gateway' ), $user->display_name, $user->user_email ) );
    ?>
  </div>
  <p class="ask"><?php
    /* translators: %s: name of the AI app asking for access */
    echo esc_html( sprintf( __( '%s is requesting access to act on your behalf:', 'speak2web-ai-gateway' ), $client_nm ) );
  ?></p>
  <ul>
  <?php if ( $is_admin ) : ?>
    <li><?php esc_html_e( 'Read your own account data (orders, licenses, subscriptions, account details).', 'speak2web-ai-gateway' ); ?></li>
    <li><strong><?php esc_html_e( 'You are an administrator, but this connection gets customer-level access only.', 'speak2web-ai-gateway' ); ?></strong> <?php esc_html_e( 'It cannot see other customers\' data or change anything on this site. AI apps never get administrator access.', 'speak2web-ai-gateway' ); ?></li>
  <?php else : ?>
    <li><?php esc_html_e( 'Read your own account data (orders, licenses, subscriptions, account details).', 'speak2web-ai-gateway' ); ?></li>
    <li><?php esc_html_e( 'Only your data — never other customers\' data.', 'speak2web-ai-gateway' ); ?></li>
  <?php endif; ?>
    <li><?php
      /* translators: %s: host name the app returns to */
      echo esc_html( sprintf( __( 'After you allow it, you will be sent back to %s.', 'speak2web-ai-gateway' ), $dest_host ) );
    ?></li>
  </ul>
  <form method="post" action="<?php echo esc_url( $action ); ?>">
    <?php foreach ( $params as $k => $v ) : ?>
      <input type="hidden" name="<?php echo esc_attr( $k ); ?>" value="<?php echo esc_attr( $v ); ?>" />
    <?php endforeach; ?>
    <input type="hidden" name="_spkwb_nonce" value="<?php echo esc_attr( $nonce ); ?>" />
    <div class="row">
      <button class="deny"  type="submit" name="decision" value="deny"><?php esc_html_e( 'Cancel', 'speak2web-ai-gateway' ); ?></button>
      <button class="allow" type="submit" name="decision" value="allow"><?php esc_html_e( 'Allow', 'speak2web-ai-gateway' ); ?></button>
    </div>
  </form>
  <p class="fine"><?php esc_html_e( 'Only allow apps you started connecting yourself. To disconnect later, remove the connector in your AI app.', 'speak2web-ai-gateway' ); ?></p>
</div>
</body>
</html><?php
    }

    // ── Root /.well-known best-effort (permissive hosts only) ────────────────
    public static function maybe_serve_discovery(): void {
        $uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $path = (string) wp_parse_url( $uri, PHP_URL_PATH );
        if ( '' === $path ) {
            return;
        }
        if ( 0 === strpos( $path, '/.well-known/oauth-protected-resource' ) ) {
            self::emit_json( self::protected_resource_metadata() );
        }
        if ( 0 === strpos( $path, '/.well-known/oauth-authorization-server' )
            || 0 === strpos( $path, '/.well-known/openid-configuration' ) ) {
            self::emit_json( self::authorization_server_metadata() );
        }
    }

    private static function emit_json( array $doc ): void {
        if ( ! headers_sent() ) {
            status_header( 200 );
            header( 'Content-Type: application/json; charset=utf-8' );
            header( 'Access-Control-Allow-Origin: *' );
            // Mirror rest_metadata(): no-store beats host-appended max-age.
            header( 'Cache-Control: no-store' );
        }
        echo wp_json_encode( $doc );
        exit;
    }

    // ── Root OAuth fallback endpoints ────────────────────────────
    /**
     * claude.ai's 2026 OAuth client, when it cannot read ANY AS metadata (managed
     * hosts intercept root /.well-known/* and the client no longer retries the
     * path-appended /wp-json forms), falls back to the OAuth SDK defaults on the
     * MCP server's origin: POST {origin}/register, GET {origin}/authorize,
     * POST {origin}/token. Serve those paths by delegating to the existing
     * handlers, with strict shape guards so a site's real "register"/"token"/
     * "authorize" pages keep working — anything that doesn't look like an OAuth
     * call falls through to normal WordPress routing. Hooked on `init` (0).
     */
    public static function maybe_serve_root_fallback(): void {
        $path = self::request_path_relative_to_home();
        if ( '' === $path ) {
            return;
        }
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';

        $raw  = '';
        $json = null;
        if ( '/register' === $path && 'POST' === $method ) {
            $raw  = (string) file_get_contents( 'php://input' );
            $body = json_decode( $raw, true );
            $json = is_array( $body ) ? $body : null;
        }

        // phpcs:ignore WordPress.Security.NonceVerification -- OAuth endpoints are nonce-less by design.
        switch ( self::classify_root_fallback( $path, $method, $_GET, $_POST, $json ) ) {
            case 'authorize':
                // Bridge into the canonical front-end authorize flow: mark the
                // request and let maybe_handle_authorize() (template_redirect)
                // pick it up — priority 0 beats redirect_canonical's 404 guess.
                $_GET['spkwb_aig_oauth'] = 'authorize';
                add_action( 'template_redirect', [ __CLASS__, 'maybe_handle_authorize' ], 0 );
                return;
            case 'token':
                self::emit_rest( self::token_fallback_response() );
                return; // unreachable — emit_rest exits; keeps static analysers honest.
            case 'register':
                self::emit_rest( self::register_fallback_response( $raw ) );
                return;
        }
    }

    /**
     * Which OAuth fallback endpoint (if any) this request is. Pure + testable.
     *
     * @param array|null $json_body Decoded JSON body for /register POSTs, else null.
     * @return 'authorize'|'token'|'register'|null
     */
    public static function classify_root_fallback( string $path, string $method, array $get, array $post, ?array $json_body ): ?string {
        if ( '/authorize' === $path && isset( $get['response_type'], $get['client_id'] ) ) {
            return 'authorize';
        }
        if ( '/token' === $path && 'POST' === $method && isset( $post['grant_type'] ) ) {
            return 'token';
        }
        if ( '/register' === $path && 'POST' === $method && isset( $json_body['redirect_uris'] ) ) {
            return 'register';
        }
        return null;
    }

    /** The request path, normalized and relative to the WP home path (subdir installs). */
    private static function request_path_relative_to_home(): string {
        $uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $path = untrailingslashit( (string) wp_parse_url( $uri, PHP_URL_PATH ) );
        $home = untrailingslashit( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ) );
        if ( '' !== $home ) {
            if ( 0 !== strpos( $path, $home ) ) {
                return '';
            }
            $path = substr( $path, strlen( $home ) );
        }
        return $path;
    }

    /** /token fallback: replay the form-encoded POST through the REST handler. */
    public static function token_fallback_response(): WP_REST_Response {
        $req = new WP_REST_Request( 'POST', '/speak2web-ai-gateway/v1/oauth/token' );
        // phpcs:ignore WordPress.Security.NonceVerification -- OAuth token endpoint (RFC 6749) is nonce-less.
        foreach ( wp_unslash( $_POST ) as $k => $v ) {
            if ( is_scalar( $v ) ) {
                $req->set_param( (string) $k, (string) $v );
            }
        }
        $resp = self::handle_token( $req );
        return rest_ensure_response( $resp );
    }

    /** /register fallback: replay the JSON POST through the REST handler. */
    public static function register_fallback_response( string $raw_body ): WP_REST_Response {
        $req = new WP_REST_Request( 'POST', '/speak2web-ai-gateway/v1/oauth/register' );
        $req->set_header( 'Content-Type', 'application/json' );
        $req->set_body( $raw_body );
        $resp = self::handle_register( $req );
        return rest_ensure_response( $resp );
    }

    /** Emit a REST-handler response on a front-end (non-REST) request and exit. */
    private static function emit_rest( WP_REST_Response $resp ): void {
        if ( ! headers_sent() ) {
            status_header( $resp->get_status() );
            header( 'Content-Type: application/json; charset=utf-8' );
            header( 'Cache-Control: no-store' );
            foreach ( $resp->get_headers() as $name => $value ) {
                header( $name . ': ' . $value );
            }
        }
        echo wp_json_encode( $resp->get_data() );
        exit;
    }

    // ── Client store (RFC 7591 registered clients) ───────────────────────────
    public static function get_client( string $client_id ): ?array {
        if ( '' === $client_id ) {
            return null;
        }
        $clients = get_option( self::CLIENTS_OPTION, [] );
        return isset( $clients[ $client_id ] ) && is_array( $clients[ $client_id ] ) ? $clients[ $client_id ] : null;
    }

    /**
     * Resolve a client_id to a client record: the DCR store first, then — when
     * the client_id is itself an HTTPS URL — a Client ID Metadata Document
     * fetched from that URL (CIMD, MCP auth rev 2025-11-25). CIMD clients are
     * always public clients (token_endpoint_auth_method "none").
     */
    public static function resolve_client( string $client_id ): ?array {
        $stored = self::get_client( $client_id );
        if ( $stored ) {
            return $stored;
        }
        if ( ! self::is_cimd_client_id( $client_id ) ) {
            return null;
        }
        return self::fetch_cimd_client( $client_id );
    }

    /** A CIMD client_id is a plain HTTPS URL (no fragment/userinfo, sane length). */
    public static function is_cimd_client_id( string $client_id ): bool {
        if ( strlen( $client_id ) > 512 || 0 !== strpos( $client_id, 'https://' ) ) {
            return false;
        }
        $p = wp_parse_url( $client_id );
        return ! empty( $p['host'] ) && empty( $p['fragment'] ) && empty( $p['user'] ) && empty( $p['pass'] );
    }

    /**
     * Fetch + validate a Client ID Metadata Document. SSRF-safe: wp_safe_remote_get
     * rejects private/loopback targets, the response is size-capped, and the
     * document is only trusted when its own client_id equals the URL it was
     * fetched from (the CIMD integrity rule). Cached briefly — claude.ai fetches
     * its CIMD-backed flows repeatedly during one connect.
     */
    private static function fetch_cimd_client( string $client_id ): ?array {
        $cache_key = 'spkwb_aig_oauth_cimd_' . hash( 'sha256', $client_id );
        $cached    = get_transient( $cache_key );
        if ( is_array( $cached ) ) {
            return $cached;
        }

        $response = wp_safe_remote_get( $client_id, [
            'timeout'             => 5,
            'redirection'         => 2,
            'limit_response_size' => 65536,
            'headers'             => [ 'Accept' => 'application/json' ],
        ] );
        if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
            return null;
        }

        $doc = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $doc ) || ( $doc['client_id'] ?? '' ) !== $client_id ) {
            return null;
        }

        $redirect_uris = isset( $doc['redirect_uris'] ) && is_array( $doc['redirect_uris'] ) ? $doc['redirect_uris'] : [];
        $redirect_uris = array_values( array_filter( array_map( 'esc_url_raw', $redirect_uris ) ) );
        foreach ( $redirect_uris as $uri ) {
            if ( ! self::is_registrable_redirect_uri( $uri ) ) {
                return null;
            }
        }
        if ( empty( $redirect_uris ) ) {
            return null;
        }

        $client = [
            'client_id'                  => $client_id,
            'redirect_uris'              => $redirect_uris,
            'client_name'                => isset( $doc['client_name'] ) ? sanitize_text_field( (string) $doc['client_name'] ) : 'MCP Client',
            'token_endpoint_auth_method' => 'none',
            'grant_types'                => [ 'authorization_code', 'refresh_token' ],
            'response_types'             => [ 'code' ],
        ];
        set_transient( $cache_key, $client, HOUR_IN_SECONDS );
        return $client;
    }

    private static function save_client( array $client ): void {
        $clients = get_option( self::CLIENTS_OPTION, [] );
        if ( ! is_array( $clients ) ) {
            $clients = [];
        }
        $clients[ $client['client_id'] ] = $client;
        // Bound unauthenticated DCR growth. Clients that have completed a sign-in
        // are kept ahead of ones that never did, so a flood of registrations
        // cannot evict the AI apps people actually use.
        if ( count( $clients ) > self::MAX_CLIENTS ) {
            uasort( $clients, function ( $a, $b ) {
                $used = ( empty( $b['last_used'] ) ? 0 : 1 ) <=> ( empty( $a['last_used'] ) ? 0 : 1 );
                if ( 0 !== $used ) {
                    return $used;
                }
                return max( $b['created'] ?? 0, $b['last_used'] ?? 0 ) <=> max( $a['created'] ?? 0, $a['last_used'] ?? 0 );
            } );
            $clients = array_slice( $clients, 0, self::MAX_CLIENTS, true );
        }
        update_option( self::CLIENTS_OPTION, $clients, false );
    }

    /** Record that a registered client completed a sign-in (eviction priority). */
    private static function touch_client( string $client_id ): void {
        $clients = get_option( self::CLIENTS_OPTION, [] );
        if ( ! is_array( $clients ) || ! isset( $clients[ $client_id ] ) ) {
            return; // CIMD clients are not stored
        }
        $clients[ $client_id ]['last_used'] = time();
        update_option( self::CLIENTS_OPTION, $clients, false );
    }

    /**
     * Hosts an administrator may be sent back to after consent: the AI apps
     * we support, plus loopback (desktop and CLI clients on the admin's own
     * computer). Filterable for other trusted apps.
     */
    public static function admin_redirect_allowed( string $redirect_uri ): bool {
        $host = strtolower( (string) wp_parse_url( $redirect_uri, PHP_URL_HOST ) );
        if ( in_array( $host, [ '127.0.0.1', 'localhost', '::1', '[::1]' ], true ) ) {
            return true;
        }
        if ( 'https' !== strtolower( (string) wp_parse_url( $redirect_uri, PHP_URL_SCHEME ) ) ) {
            return false;
        }
        $trusted = (array) apply_filters( 'spkwb_aig_oauth_admin_redirect_hosts', [
            'claude.ai',
            'claude.com',
            'chatgpt.com',
            'chat.openai.com',
            'gemini.google.com',
            'vscode.dev',
            'insiders.vscode.dev',
        ] );
        return in_array( $host, array_map( 'strtolower', $trusted ), true );
    }

    // ── Auth code store (single-use, short TTL) ──────────────────────────────
    private static function store_code( array $payload ): string {
        $code = bin2hex( random_bytes( 32 ) );
        set_transient( 'spkwb_aig_oauth_code_' . hash( 'sha256', $code ), $payload, self::CODE_TTL );
        return $code;
    }
    private static function take_code( string $code ): ?array {
        if ( '' === $code ) {
            return null;
        }
        $key  = 'spkwb_aig_oauth_code_' . hash( 'sha256', $code );
        $data = get_transient( $key );
        if ( false === $data ) {
            return null;
        }
        delete_transient( $key ); // single use
        return is_array( $data ) ? $data : null;
    }

    // ── Refresh token store (rotating) ───────────────────────────────────────
    private static function store_refresh( int $user_id, string $client_id, string $scope ): string {
        $rt = bin2hex( random_bytes( 32 ) );
        set_transient( 'spkwb_aig_oauth_rt_' . hash( 'sha256', $rt ), [
            'user_id'       => $user_id,
            'client_id'     => $client_id,
            'scope'         => $scope ?: self::SCOPE,
            // Revoke Tokens bumps this; a refresh token minted before the bump
            // must not keep a signed-in AI app connected.
            'token_version' => (int) get_user_meta( $user_id, 'spkwb_aig_token_version', true ),
        ], self::RT_TTL );
        return $rt;
    }
    private static function take_refresh( string $rt ): ?array {
        if ( '' === $rt ) {
            return null;
        }
        $key  = 'spkwb_aig_oauth_rt_' . hash( 'sha256', $rt );
        $data = get_transient( $key );
        if ( false === $data ) {
            return null;
        }
        delete_transient( $key ); // rotation: consumed on use
        return is_array( $data ) ? $data : null;
    }

    // ── Helpers ───────────────────────────────────────────────────────────────
    /** S256 PKCE check (RFC 7636) in constant time. */
    private static function pkce_matches( string $challenge, string $verifier ): bool {
        $calc = rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' );
        return hash_equals( (string) $challenge, $calc );
    }

    /** A redirect_uri is registrable if https, or a loopback http address (RFC 8252). */
    private static function is_registrable_redirect_uri( string $uri ): bool {
        $p = wp_parse_url( $uri );
        if ( empty( $p['scheme'] ) || empty( $p['host'] ) ) {
            return false;
        }
        if ( 'https' === $p['scheme'] ) {
            return true;
        }
        return 'http' === $p['scheme'] && in_array( $p['host'], [ '127.0.0.1', 'localhost', '::1' ], true );
    }

    /** Exact match against registered URIs, with loopback port flexibility (RFC 8252 §7.3). */
    private static function redirect_uri_allowed( array $registered, string $uri ): bool {
        if ( '' === $uri ) {
            return false;
        }
        if ( in_array( $uri, $registered, true ) ) {
            return true;
        }
        $u = wp_parse_url( $uri );
        if ( in_array( $u['host'] ?? '', [ '127.0.0.1', 'localhost', '::1' ], true ) ) {
            foreach ( $registered as $r ) {
                $p = wp_parse_url( $r );
                if ( ( $p['scheme'] ?? '' ) === ( $u['scheme'] ?? '' )
                    && ( $p['host'] ?? '' ) === ( $u['host'] ?? '' )
                    && ( $p['path'] ?? '' ) === ( $u['path'] ?? '' ) ) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function redirect_error( string $redirect_uri, string $state, string $error ): void {
        // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- OAuth redirect to the client's registered redirect_uri (validated above); it is off-site by design and may use a loopback or custom scheme, which wp_safe_redirect() would reject.
        wp_redirect( add_query_arg( array_filter( [ 'error' => $error, 'state' => $state ] ), $redirect_uri ) );
        exit;
    }

    /** OAuth 2.0 error response (RFC 6749 §5.2). */
    private static function oauth_error( string $error, string $description, int $status ): WP_REST_Response {
        $resp = rest_ensure_response( [ 'error' => $error, 'error_description' => $description ] );
        $resp->set_status( $status );
        $resp->header( 'Cache-Control', 'no-store' );
        return $resp;
    }

    /**
     * Client IP for rate-limit keying.
     * X-Forwarded-For is caller-controlled, so it is only used when the site
     * says it sits behind a trusted proxy (spkwb_aig_trust_forwarded_for).
     */
    private static function client_ip(): string {
        if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && apply_filters( 'spkwb_aig_trust_forwarded_for', false ) ) {
            $parts = explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) );
            $ip    = trim( $parts[0] );
        } elseif ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
            $ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
        } else {
            $ip = '';
        }
        return $ip ?: '0.0.0.0';
    }

    /**
     * Per-IP fixed-window rate limit on the unauthenticated OAuth endpoints.
     * Returns a 429 response (with Retry-After) when exceeded, else null.
     */
    private static function rate_limited( string $bucket, int $limit ): ?WP_REST_Response {
        if ( ! class_exists( 'SPKWB_AIG_Request_Rate_Limiter' ) ) {
            return null;
        }
        $wait = SPKWB_AIG_Request_Rate_Limiter::hit( $bucket . ':' . self::client_ip(), $limit, MINUTE_IN_SECONDS );
        if ( $wait <= 0 ) {
            return null;
        }
        $resp = self::oauth_error( 'temporarily_unavailable', __( 'Too many requests. Try again shortly.', 'speak2web-ai-gateway' ), 429 );
        $resp->header( 'Retry-After', (string) $wait );
        return $resp;
    }
}
