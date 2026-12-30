<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * speak2web AI Gateway Settings page.
 * Tabs: General | Security | EDD | MCP Server
 *
 * Every option is registered with register_setting() and a sanitize callback,
 * and saved through options.php (one settings group per tab).
 */
class SPKWB_AIG_Settings_Page {

    /** Top-level menu slug. */
    const SLUG = 'speak2web-ai-gateway';

    /** Nonce action for this plugin's admin AJAX calls. */
    const AJAX_NONCE = 'spkwb_aig_ajax';

    /** tab => settings group. */
    const GROUPS = [
        'general'    => 'spkwb_aig_general',
        'security'   => 'spkwb_aig_security',
        'edd'        => 'spkwb_aig_edd',
        'mcp_server' => 'spkwb_aig_mcp',
    ];

    /**
     * Validity choices for a minted token, in hours: 24h / 7d. Seven days is the
     * maximum for an administrator token (SPKWB_AIG_Token::ADMIN_MAX_HOURS).
     */
    private const CLAUDE_CONFIG_VALIDITY_HOURS   = [ 24, 168 ];
    private const CLAUDE_CONFIG_DEFAULT_VALIDITY = 168;

    public function init(): void {
        add_action( 'admin_menu',            [ $this, 'register_menu' ] );
        add_action( 'admin_init',            [ $this, 'register_settings' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_assets' ] );
        add_action( 'admin_post_spkwb_aig_download_claude_config', [ $this, 'handle_claude_config_download' ] );
        add_action( 'wp_ajax_spkwb_aig_generate_token', [ $this, 'ajax_generate_token' ] );
        add_action( 'wp_ajax_spkwb_aig_test_edd',       [ $this, 'ajax_test_edd' ] );
        add_action( 'wp_ajax_spkwb_aig_host_check',     [ $this, 'ajax_host_check' ] );
    }

    public function register_menu(): void {
        add_menu_page(
            __( 'speak2web AI Gateway', 'speak2web-ai-gateway' ),
            __( 'AI Gateway', 'speak2web-ai-gateway' ),
            'manage_options',
            self::SLUG,
            [ $this, 'render' ],
            'dashicons-rest-api',
            31
        );
        add_submenu_page(
            self::SLUG,
            __( 'Settings', 'speak2web-ai-gateway' ),
            __( 'Settings', 'speak2web-ai-gateway' ),
            'manage_options',
            self::SLUG,
            [ $this, 'render' ]
        );
    }

    // ── Settings API ─────────────────────────────────────────────────────────

    public function register_settings(): void {
        // General
        register_setting( self::GROUPS['general'], 'spkwb_aig_gateway_enabled', [
            'type' => 'integer', 'default' => 1, 'sanitize_callback' => [ __CLASS__, 'sanitize_bool' ],
        ] );
        register_setting( self::GROUPS['general'], 'spkwb_aig_require_https', [
            'type' => 'integer', 'default' => 1, 'sanitize_callback' => [ __CLASS__, 'sanitize_bool' ],
        ] );
        register_setting( self::GROUPS['general'], 'spkwb_aig_token_lifetime', [
            'type' => 'integer', 'default' => 24, 'sanitize_callback' => [ __CLASS__, 'sanitize_token_lifetime' ],
        ] );

        // Security
        register_setting( self::GROUPS['security'], 'spkwb_aig_rate_limit_attempts', [
            'type' => 'integer', 'default' => 5, 'sanitize_callback' => [ __CLASS__, 'sanitize_attempts' ],
        ] );
        register_setting( self::GROUPS['security'], 'spkwb_aig_rate_limit_window', [
            'type' => 'integer', 'default' => 15, 'sanitize_callback' => [ __CLASS__, 'sanitize_minutes' ],
        ] );
        register_setting( self::GROUPS['security'], 'spkwb_aig_rate_limit_lockout', [
            'type' => 'integer', 'default' => 30, 'sanitize_callback' => [ __CLASS__, 'sanitize_minutes' ],
        ] );
        register_setting( self::GROUPS['security'], 'spkwb_aig_trusted_proxy_hops', [
            'type' => 'integer', 'default' => 0, 'sanitize_callback' => [ __CLASS__, 'sanitize_proxy_hops' ],
        ] );

        // EDD
        register_setting( self::GROUPS['edd'], 'spkwb_aig_edd_api_key', [
            'type' => 'string', 'default' => '',
            'sanitize_callback' => static function ( $value ) {
                return SPKWB_AIG_Base_Provider::sanitize_credential( 'spkwb_aig_edd_api_key', $value );
            },
        ] );
        register_setting( self::GROUPS['edd'], 'spkwb_aig_edd_api_token', [
            'type' => 'string', 'default' => '',
            'sanitize_callback' => static function ( $value ) {
                return SPKWB_AIG_Base_Provider::sanitize_credential( 'spkwb_aig_edd_api_token', $value );
            },
        ] );
        register_setting( self::GROUPS['edd'], 'spkwb_aig_edd_store_url', [
            'type' => 'string', 'default' => '', 'sanitize_callback' => [ __CLASS__, 'sanitize_url' ],
        ] );

        // MCP server
        register_setting( self::GROUPS['mcp_server'], 'spkwb_aig_mcp_server_enabled', [
            'type' => 'integer', 'default' => 1, 'sanitize_callback' => [ __CLASS__, 'sanitize_bool' ],
        ] );
        register_setting( self::GROUPS['mcp_server'], 'spkwb_aig_mcp_public_enabled', [
            'type' => 'integer', 'default' => 0, 'sanitize_callback' => [ __CLASS__, 'sanitize_bool' ],
        ] );
    }

    /** Checkbox / toggle: 1 or 0. */
    public static function sanitize_bool( $value ): int {
        return ( ! empty( $value ) && '0' !== $value ) ? 1 : 0;
    }

    /** Sign-in token lifetime in hours, 1 .. 168 (7 days). */
    public static function sanitize_token_lifetime( $value ): int {
        $hours = is_numeric( $value ) ? (int) $value : 24;
        return min( SPKWB_AIG_Token::ADMIN_MAX_HOURS, max( 1, $hours ) );
    }

    /** Failed attempts before lockout, 1 .. 100. */
    public static function sanitize_attempts( $value ): int {
        $n = is_numeric( $value ) ? (int) $value : 5;
        return min( 100, max( 1, $n ) );
    }

    /** Minutes, 1 .. 1440. */
    public static function sanitize_minutes( $value ): int {
        $n = is_numeric( $value ) ? (int) $value : 15;
        return min( 1440, max( 1, $n ) );
    }

    /** Trusted reverse-proxy hops in front of WordPress, 0 .. 5. */
    public static function sanitize_proxy_hops( $value ): int {
        $n = is_numeric( $value ) ? (int) $value : 0;
        return min( 5, max( 0, $n ) );
    }

    /** http(s) URL or ''. */
    public static function sanitize_url( $value ): string {
        $url = is_string( $value ) ? esc_url_raw( trim( $value ), [ 'http', 'https' ] ) : '';
        return $url ? untrailingslashit( $url ) : '';
    }

    /** Clamp a requested token validity to the whitelist; fall back to the 7-day default. */
    public static function sanitize_config_validity( int $hours ): int {
        return in_array( $hours, self::CLAUDE_CONFIG_VALIDITY_HOURS, true )
            ? $hours
            : self::CLAUDE_CONFIG_DEFAULT_VALIDITY;
    }

    // ── Assets ───────────────────────────────────────────────────────────────

    public function enqueue_assets( string $hook ): void {
        if ( false === strpos( $hook, self::SLUG ) ) return;
        wp_enqueue_style( 'spkwb-aig-admin', SPKWB_AIG_PLUGIN_URL . 'assets/admin.css', [], SPKWB_AIG_VERSION );
        wp_enqueue_script( 'spkwb-aig-admin', SPKWB_AIG_PLUGIN_URL . 'assets/admin.js', [ 'jquery' ], SPKWB_AIG_VERSION, true );
        SPKWB_AIG_Admin_Kit::enqueue( SPKWB_AIG_PLUGIN_URL, SPKWB_AIG_VERSION );
        wp_localize_script( 'spkwb-aig-admin', 'spkwbAigData', [
            'ajax_url'      => admin_url( 'admin-ajax.php' ),
            'nonce'         => wp_create_nonce( self::AJAX_NONCE ),
            'copied'        => __( 'Copied!', 'speak2web-ai-gateway' ),
            'copy_label'    => __( 'Copy', 'speak2web-ai-gateway' ),
            'generating'    => __( 'Generating…', 'speak2web-ai-gateway' ),
            'token_failed'  => __( 'Could not generate a token.', 'speak2web-ai-gateway' ),
            'testing'       => __( 'Testing…', 'speak2web-ai-gateway' ),
            'checking'      => __( 'Checking…', 'speak2web-ai-gateway' ),
            'request_failed'=> __( 'Request failed.', 'speak2web-ai-gateway' ),
            'host_ok'       => __( 'Passed: AI clients can reach this site. Reload the page to update the panel.', 'speak2web-ai-gateway' ),
            'host_blocked'  => __( 'Still blocked by the host. Reload the page for details and the support message.', 'speak2web-ai-gateway' ),
            'host_restricted' => __( 'The discovery endpoint refused a normal request, so AI clients cannot connect. Reload the page for likely causes.', 'speak2web-ai-gateway' ),
            'host_unknown'  => __( 'No verdict: the site could not reach its own discovery endpoint.', 'speak2web-ai-gateway' ),
            'select_tool'   => __( 'Please select a tool.', 'speak2web-ai-gateway' ),
            'no_inputs'     => __( 'No input fields for this tool.', 'speak2web-ai-gateway' ),
            'required'      => __( 'Required', 'speak2web-ai-gateway' ),
            'optional'      => __( 'Optional', 'speak2web-ai-gateway' ),
            'enter_user'    => __( 'Enter a username or email.', 'speak2web-ai-gateway' ),
            'failed'        => __( 'Failed.', 'speak2web-ai-gateway' ),
        ] );
    }

    // ── Page ─────────────────────────────────────────────────────────────────

    public function render(): void {
        if ( ! current_user_can( 'manage_options' ) ) return;

        $tabs = [
            'general'    => __( 'General', 'speak2web-ai-gateway' ),
            'security'   => __( 'Security', 'speak2web-ai-gateway' ),
            'edd'        => __( 'EDD', 'speak2web-ai-gateway' ),
            'mcp_server' => __( 'MCP Server', 'speak2web-ai-gateway' ),
        ];
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- tab selection only, no state change.
        $active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'general';
        if ( ! isset( $tabs[ $active_tab ] ) ) {
            $active_tab = 'general';
        }
        ?>
        <div class="wrap aigateway-wrap">
            <h1><?php esc_html_e( 'speak2web AI Gateway', 'speak2web-ai-gateway' ); ?></h1>
            <?php settings_errors(); ?>

            <nav class="nav-tab-wrapper spkwb-aig-kit-tabs">
                <?php foreach ( $tabs as $slug => $label ) : ?>
                    <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::SLUG . '&tab=' . $slug ) ); ?>"
                       class="nav-tab <?php echo $active_tab === $slug ? 'nav-tab-active' : ''; ?>">
                        <?php echo esc_html( $label ); ?>
                    </a>
                <?php endforeach; ?>
            </nav>

            <div class="aigateway-layout">
                <div class="aigateway-main">
                    <form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
                        <?php settings_fields( self::GROUPS[ $active_tab ] ); ?>
                        <div class="spkwb-aig-kit">
                        <?php
                        switch ( $active_tab ) {
                            case 'security':   $this->render_security_tab();   break;
                            case 'edd':        $this->render_edd_tab();        break;
                            case 'mcp_server': $this->render_mcp_server_tab(); break;
                            default:           $this->render_general_tab();    break;
                        }
                        SPKWB_AIG_Admin_Kit::save_bar( __( 'Save Changes', 'speak2web-ai-gateway' ) );
                        ?>
                        </div>
                    </form>
                    <?php if ( 'mcp_server' === $active_tab ) $this->render_claude_desktop_connect(); ?>
                </div>
                <div class="aigateway-side">
                    <?php $this->render_links_card(); ?>
                </div>
            </div>
        </div>
        <?php
    }

    /** Small "More from speak2web" card, only on this plugin's own settings page. */
    private function render_links_card(): void {
        ?>
        <div class="aigateway-card">
            <h2><?php esc_html_e( 'More from speak2web', 'speak2web-ai-gateway' ); ?></h2>
            <p><?php esc_html_e( 'speak2web AI Gateway is made by speak2web. We build AI assistants, voice and search tools for WordPress.', 'speak2web-ai-gateway' ); ?></p>
            <p><?php esc_html_e( 'AI Gateway Pro, a separate plugin (free after registering on speak2web.com), adds WooCommerce, Jira, LatePoint, Calendly, Acuity and AI Concierge. You do not need it: this plugin works fully on its own.', 'speak2web-ai-gateway' ); ?></p>
            <ul class="aigateway-links">
                <li><a href="https://speak2web.com/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'speak2web.com', 'speak2web-ai-gateway' ); ?></a></li>
                <li><a href="https://speak2web.com/ai-gateway" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'AI Gateway Pro', 'speak2web-ai-gateway' ); ?></a></li>
                <li><a href="https://wordpress.org/support/plugin/speak2web-ai-gateway/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Support forum', 'speak2web-ai-gateway' ); ?></a></li>
                <li><a href="https://wordpress.org/support/plugin/speak2web-ai-gateway/reviews/#new-post" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Rate this plugin', 'speak2web-ai-gateway' ); ?></a></li>
            </ul>
        </div>
        <?php
    }

    // ── General tab ──────────────────────────────────────────────────────────
    private function render_general_tab(): void {
        $mcp_url  = rest_url( 'speak2web-ai-gateway/v1/mcp-server' );
        $https    = (bool) get_option( 'spkwb_aig_require_https', true );
        $enabled  = (bool) get_option( 'spkwb_aig_gateway_enabled', true );
        $lifetime = (int) get_option( 'spkwb_aig_token_lifetime', 24 );
        ?>
        <div class="spkwb-aig-kit-card is-adopted">
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'MCP Endpoint URL', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <input type="text" value="<?php echo esc_attr( $mcp_url ); ?>" readonly class="regular-text" id="aigateway-mcp-url" />
                    <button type="button" class="button aigateway-copy-btn" data-target="aigateway-mcp-url">
                        <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <p class="description"><?php esc_html_e( 'Add this URL as a custom connector (MCP server) in Claude, ChatGPT, Gemini or any MCP client.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Global Kill-Switch', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <?php SPKWB_AIG_Admin_Kit::toggle( 'spkwb_aig_gateway_enabled', $enabled, __( 'Gateway is enabled', 'speak2web-ai-gateway' ) ); ?>
                    <label for="spkwb_aig_gateway_enabled"><?php esc_html_e( 'Gateway is enabled', 'speak2web-ai-gateway' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Turn off to disable every endpoint immediately: the MCP servers and the /auth endpoint return 503.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Require HTTPS', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <?php SPKWB_AIG_Admin_Kit::toggle( 'spkwb_aig_require_https', $https, __( 'Require HTTPS for all endpoints', 'speak2web-ai-gateway' ) ); ?>
                    <label for="spkwb_aig_require_https"><?php esc_html_e( 'Require HTTPS for all endpoints', 'speak2web-ai-gateway' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Disable only in local/development environments.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><label for="spkwb_aig_token_lifetime"><?php esc_html_e( 'Token Lifetime (hours)', 'speak2web-ai-gateway' ); ?></label></th>
                <td>
                    <input type="number" name="spkwb_aig_token_lifetime" id="spkwb_aig_token_lifetime"
                        value="<?php echo esc_attr( (string) min( $lifetime, SPKWB_AIG_Token::ADMIN_MAX_HOURS ) ); ?>" min="1" max="168" class="small-text" />
                    <p class="description"><?php esc_html_e( 'How long sign-in tokens remain valid (AI-app sign-in and the /auth endpoint). Default: 24 hours, maximum: 7 days (168 hours). These tokens never carry administrator rights.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
        </table>
        </div>
        <?php
    }

    // ── Security tab ─────────────────────────────────────────────────────────
    private function render_security_tab(): void {
        $attempts = (int) get_option( 'spkwb_aig_rate_limit_attempts', 5 );
        $window   = (int) get_option( 'spkwb_aig_rate_limit_window', 15 );
        $lockout  = (int) get_option( 'spkwb_aig_rate_limit_lockout', 30 );
        $hops     = (int) get_option( 'spkwb_aig_trusted_proxy_hops', 0 );
        ?>
        <div class="spkwb-aig-kit-card is-adopted">
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Rate Limiting', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <p>
                        <label for="spkwb_aig_rate_limit_attempts"><?php esc_html_e( 'Lock out an IP after', 'speak2web-ai-gateway' ); ?></label>
                        <input type="number" id="spkwb_aig_rate_limit_attempts" name="spkwb_aig_rate_limit_attempts" value="<?php echo esc_attr( (string) $attempts ); ?>" min="1" max="100" class="small-text" />
                        <label for="spkwb_aig_rate_limit_window"><?php esc_html_e( 'failed login attempts within', 'speak2web-ai-gateway' ); ?></label>
                        <input type="number" id="spkwb_aig_rate_limit_window" name="spkwb_aig_rate_limit_window" value="<?php echo esc_attr( (string) $window ); ?>" min="1" max="1440" class="small-text" />
                        <label for="spkwb_aig_rate_limit_lockout"><?php esc_html_e( 'minutes for', 'speak2web-ai-gateway' ); ?></label>
                        <input type="number" id="spkwb_aig_rate_limit_lockout" name="spkwb_aig_rate_limit_lockout" value="<?php echo esc_attr( (string) $lockout ); ?>" min="1" max="1440" class="small-text" />
                        <?php esc_html_e( 'minutes.', 'speak2web-ai-gateway' ); ?>
                    </p>
                    <p class="description"><?php esc_html_e( 'Applied to the /auth endpoint (per IP, plus a per-username backstop).', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><label for="spkwb_aig_trusted_proxy_hops"><?php esc_html_e( 'Trusted proxies', 'speak2web-ai-gateway' ); ?></label></th>
                <td>
                    <input type="number" id="spkwb_aig_trusted_proxy_hops" name="spkwb_aig_trusted_proxy_hops" value="<?php echo esc_attr( (string) $hops ); ?>" min="0" max="5" class="small-text" />
                    <p class="description"><?php esc_html_e( 'Number of reverse proxies (for example a CDN or load balancer) in front of WordPress. Leave at 0 unless you know your setup: the X-Forwarded-For header is only used for rate limiting when this is above 0.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
        </table>
        </div>
        <?php
    }

    // ── EDD tab ──────────────────────────────────────────────────────────────
    private function render_edd_tab(): void {
        $module = SPKWB_AIG_Module_Registry::instance()->get_module( 'edd' );
        if ( ! $module ) {
            $module = new SPKWB_AIG_EDD_Provider();
        }
        echo '<div class="spkwb-aig-kit-card is-adopted">';
        echo '<p>' . esc_html__( 'Connect an Easy Digital Downloads store (this site or another site you run) so AI apps can look up the signed-in customer\'s orders, licenses and subscriptions, and browse your products. Create the API key and token in EDD under Downloads > Tools > API Keys.', 'speak2web-ai-gateway' ) . '</p>';
        $module->render_settings();
        echo '</div>';
    }

    // ── MCP Server tab ───────────────────────────────────────────────────────
    private function render_mcp_server_tab(): void {
        $this->render_host_check_notice();
        $enabled         = (bool) get_option( 'spkwb_aig_mcp_server_enabled', true );
        $endpoint        = rest_url( 'speak2web-ai-gateway/v1/mcp-server' );
        $public_enabled  = (bool) get_option( 'spkwb_aig_mcp_public_enabled', false );
        $public_endpoint = rest_url( 'speak2web-ai-gateway/v1/mcp-public' );
        $public_tools    = SPKWB_AIG_Public_Toolset::manifest();
        $config          = wp_json_encode( [
            'mcpServers' => [
                'speak2web-ai-gateway' => [
                    'type'    => 'http',
                    'url'     => $endpoint,
                    'headers' => [ 'Authorization' => 'Bearer YOUR_TOKEN_HERE' ],
                ],
            ],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
        ?>
        <div class="spkwb-aig-kit-card is-adopted">
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Standard MCP Server', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <?php SPKWB_AIG_Admin_Kit::toggle( 'spkwb_aig_mcp_server_enabled', $enabled, __( 'Enable the standard MCP (JSON-RPC 2.0) server', 'speak2web-ai-gateway' ) ); ?>
                    <label for="spkwb_aig_mcp_server_enabled"><?php esc_html_e( 'Enable the standard MCP (JSON-RPC 2.0) server', 'speak2web-ai-gateway' ); ?></label>
                    <p class="description">
                        <?php esc_html_e( 'Lets Claude, ChatGPT, Gemini and any MCP-compatible client connect, sign in with a WordPress account (OAuth 2.1) or use a generated token. The legacy /mcp endpoint is unaffected.', 'speak2web-ai-gateway' ); ?>
                    </p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Endpoint URL', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <input type="text" value="<?php echo esc_attr( $endpoint ); ?>" readonly class="regular-text" id="aigateway-mcp-server-url" />
                    <button type="button" class="button aigateway-copy-btn" data-target="aigateway-mcp-server-url">
                        <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <p class="description"><?php esc_html_e( 'Point your MCP client at this URL (POST, JSON-RPC 2.0).', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Access token', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <label for="aigateway-token-validity"><?php esc_html_e( 'Valid for:', 'speak2web-ai-gateway' ); ?></label>
                    <select id="aigateway-token-validity">
                        <option value="24"><?php esc_html_e( '24 hours', 'speak2web-ai-gateway' ); ?></option>
                        <option value="168" selected><?php esc_html_e( '7 days', 'speak2web-ai-gateway' ); ?></option>
                    </select>
                    <button type="button" class="button button-primary" id="aigateway-generate-token">
                        <?php esc_html_e( 'Generate token', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <p>
                        <input type="text" value="" readonly class="regular-text code" id="aigateway-token-value"
                               placeholder="<?php esc_attr_e( 'Click "Generate token": your token appears here', 'speak2web-ai-gateway' ); ?>" />
                        <button type="button" class="button aigateway-copy-btn" data-target="aigateway-token-value">
                            <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                        </button>
                    </p>
                    <p class="description">
                        <?php esc_html_e( 'Generate a token here and paste it into your client. It also fills the config snippet below. Treat it like a password.', 'speak2web-ai-gateway' ); ?>
                    </p>
                    <p class="description">
                        <?php esc_html_e( 'AI apps never get administrator access to this site: every token, including one generated here by an administrator, gives customer-level access only (your own orders, licenses and subscriptions, plus public site content). Revoke Tokens (AI Gateway > Diagnostics > System Status) cuts off every token for an account at once.', 'speak2web-ai-gateway' ); ?>
                    </p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'MCP client config (HTTP)', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <textarea readonly rows="10" class="large-text code" id="aigateway-mcp-server-config"><?php echo esc_textarea( (string) $config ); ?></textarea>
                    <button type="button" class="button aigateway-copy-btn" data-target="aigateway-mcp-server-config">
                        <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <p class="description">
                        <?php esc_html_e( 'For clients that support HTTP servers with custom headers (for example Claude Code\'s .mcp.json). Click Generate token above to fill in YOUR_TOKEN_HERE. Connecting Claude Desktop? Use the download below instead.', 'speak2web-ai-gateway' ); ?>
                    </p>
                </td>
            </tr>
        </table>
        </div>

        <div class="spkwb-aig-kit-card is-adopted">
        <h2><?php esc_html_e( 'Public MCP server (no token)', 'speak2web-ai-gateway' ); ?></h2>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Public MCP server', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <?php SPKWB_AIG_Admin_Kit::toggle( 'spkwb_aig_mcp_public_enabled', $public_enabled, __( 'Enable the public, no-authentication MCP server', 'speak2web-ai-gateway' ) ); ?>
                    <label for="spkwb_aig_mcp_public_enabled"><?php esc_html_e( 'Enable the public, no-authentication MCP server', 'speak2web-ai-gateway' ); ?></label>
                    <p class="description">
                        <?php esc_html_e( 'A separate endpoint that needs no token: a link anyone can paste into Claude or another MCP client. It exposes ONLY public, read-only tools (site content search, product catalogue, prices, checkout links) and never returns orders, carts, accounts, or any personal data. Off until you turn it on.', 'speak2web-ai-gateway' ); ?>
                    </p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Public endpoint URL', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <input type="text" value="<?php echo esc_attr( $public_endpoint ); ?>" readonly class="regular-text" id="aigateway-mcp-public-url" />
                    <button type="button" class="button aigateway-copy-btn" data-target="aigateway-mcp-public-url">
                        <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <p class="description"><?php esc_html_e( 'Share this URL: no token required. Requires HTTPS and the toggle above.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Public tools', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <?php if ( empty( $public_tools ) ) : ?>
                        <p class="description"><?php esc_html_e( 'No public tools available yet.', 'speak2web-ai-gateway' ); ?></p>
                    <?php else : ?>
                        <ul class="aigateway-tool-list">
                            <?php foreach ( $public_tools as $name => $tool ) : ?>
                                <li><code><?php echo esc_html( $name ); ?></code> — <?php echo esc_html( $tool['description'] ?? '' ); ?></li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                    <p class="description">
                        <?php esc_html_e( 'These are the only tools the public server serves. All are read-only and never return personal data. Configure EDD to add its catalogue tools.', 'speak2web-ai-gateway' ); ?>
                    </p>
                </td>
            </tr>
        </table>
        </div>
        <?php
    }

    // ── Host compatibility check ─────────────────────────────────────────────

    private function render_host_check_notice(): void {
        $check = SPKWB_AIG_Host_Check::run();
        ?>
        <div id="aigateway-host-check" data-status="<?php echo esc_attr( $check['status'] ); ?>">
            <?php if ( 'blocked' === $check['status'] ) : ?>
                <div class="notice notice-error inline aigateway-inline-notice">
                    <p><strong><?php esc_html_e( 'Your hosting provider appears to block automated clients, so AI app connections will fail.', 'speak2web-ai-gateway' ); ?></strong></p>
                    <p><?php esc_html_e( 'A test request to this site using the same kind of user agent AI assistants send was refused by the server, while a normal browser request succeeded. This blocking happens at the hosting layer, before WordPress runs. Ask your hosting support to lift it; you can copy the message below into their support chat.', 'speak2web-ai-gateway' ); ?></p>
                    <p>
                        <textarea readonly rows="4" class="large-text code" id="aigateway-host-check-message"><?php echo esc_textarea( SPKWB_AIG_Host_Check::support_message() ); ?></textarea>
                        <button type="button" class="button aigateway-copy-btn" data-target="aigateway-host-check-message">
                            <?php esc_html_e( 'Copy', 'speak2web-ai-gateway' ); ?>
                        </button>
                    </p>
                </div>
            <?php elseif ( 'restricted' === $check['status'] ) : ?>
                <div class="notice notice-error inline aigateway-inline-notice">
                    <p><strong><?php esc_html_e( 'This site\'s MCP discovery endpoint refused a normal request, so AI clients cannot connect.', 'speak2web-ai-gateway' ); ?></strong></p>
                    <p>
                        <?php
                        /* translators: %s: HTTP status of the refused self-request */
                        echo esc_html( sprintf( __( 'A browser-style test request to this site\'s own discovery URL was refused (%s). Common causes: a security plugin that restricts the WordPress REST API to logged-in users, staging or password protection in front of the site, or hosting-level filtering of automated requests.', 'speak2web-ai-gateway' ), SPKWB_AIG_Host_Check::describe_failure( $check['control'] ) ) );
                        ?>
                    </p>
                </div>
            <?php elseif ( 'unknown' === $check['status'] ) : ?>
                <div class="notice notice-warning inline aigateway-inline-notice">
                    <p><?php esc_html_e( 'The host compatibility check could not reach this site\'s own MCP discovery endpoint, so no verdict is possible. This can happen on hosts that restrict loopback requests, or on local development sites.', 'speak2web-ai-gateway' ); ?></p>
                    <p>
                        <?php
                        /* translators: %s: transport error or HTTP status of the failed self-request */
                        echo esc_html( sprintf( __( 'Details: %s', 'speak2web-ai-gateway' ), SPKWB_AIG_Host_Check::describe_failure( $check['control'] ) ) );
                        ?>
                    </p>
                </div>
            <?php endif; ?>
            <p class="description">
                <?php if ( 'ok' === $check['status'] ) : ?>
                    <span class="aigateway-ok"><?php esc_html_e( 'Host compatibility check passed: AI clients can reach this site.', 'speak2web-ai-gateway' ); ?></span>
                <?php endif; ?>
                <button type="button" class="button" id="aigateway-host-recheck">
                    <?php esc_html_e( 'Re-check host compatibility', 'speak2web-ai-gateway' ); ?>
                </button>
                <span id="aigateway-host-recheck-result"></span>
            </p>
        </div>
        <?php
    }

    public function ajax_host_check(): void {
        check_ajax_referer( self::AJAX_NONCE, 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );
        }
        wp_send_json_success( SPKWB_AIG_Host_Check::run( true ) );
    }

    // ── Connect Claude Desktop (rendered outside the settings <form>) ─────────

    private function render_claude_desktop_connect(): void {
        if ( ! (bool) get_option( 'spkwb_aig_mcp_server_enabled', true ) ) {
            return;
        }
        $choices = [
            24  => __( '24 hours', 'speak2web-ai-gateway' ),
            168 => __( '7 days', 'speak2web-ai-gateway' ),
        ];
        ?>
        <div class="spkwb-aig-kit">
        <div class="spkwb-aig-kit-card is-adopted">
        <h2><?php esc_html_e( 'Connect Claude Desktop', 'speak2web-ai-gateway' ); ?></h2>
        <p><?php esc_html_e( 'Download a ready-to-use config file containing a fresh access token for your account.', 'speak2web-ai-gateway' ); ?></p>
        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
            <?php wp_nonce_field( 'spkwb_aig_claude_config', 'spkwb_aig_claude_nonce' ); ?>
            <input type="hidden" name="action" value="spkwb_aig_download_claude_config" />
            <label for="aigateway-claude-token-validity"><?php esc_html_e( 'Token valid for:', 'speak2web-ai-gateway' ); ?></label>
            <select name="token_validity" id="aigateway-claude-token-validity">
                <?php foreach ( $choices as $hours => $label ) : ?>
                    <option value="<?php echo esc_attr( (string) $hours ); ?>" <?php selected( $hours, self::CLAUDE_CONFIG_DEFAULT_VALIDITY ); ?>>
                        <?php echo esc_html( $label ); ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <?php submit_button( __( 'Download Claude Desktop config', 'speak2web-ai-gateway' ), 'primary', 'submit', false ); ?>
        </form>
        <ol>
            <li><?php esc_html_e( 'Click the button above and save claude_desktop_config.json.', 'speak2web-ai-gateway' ); ?></li>
            <li><?php esc_html_e( 'In Claude Desktop, open Settings > Developer > Edit Config. This reveals your claude_desktop_config.json file.', 'speak2web-ai-gateway' ); ?></li>
            <li><?php esc_html_e( 'Replace that file with the downloaded one. (Already have other MCP servers configured? Copy just the "speak2web-ai-gateway" entry into your existing "mcpServers" section instead.)', 'speak2web-ai-gateway' ); ?></li>
            <li><?php esc_html_e( 'Quit and reopen Claude Desktop. The AI Gateway tools appear in the tool picker.', 'speak2web-ai-gateway' ); ?></li>
        </ol>
        <p class="description">
            <?php esc_html_e( 'Requires Node.js on your computer (the config launches the connection via npx mcp-remote). The file contains a live access token for your account: treat it like a password. When the token expires, download a fresh config.', 'speak2web-ai-gateway' ); ?>
        </p>
        </div>
        </div>
        <?php
    }

    /**
     * Build the claude_desktop_config.json structure with a freshly-minted token.
     *
     * Claude Desktop's config file only runs stdio command/args servers, so the
     * HTTP endpoint is wrapped in npx mcp-remote. The header value goes through
     * an env var ("Authorization:${AUTH_HEADER}") because Claude Desktop on
     * Windows splits args on spaces.
     */
    public static function build_claude_desktop_config( WP_User $user, int $lifetime_hours ): array {
        // Customer-level token: tokens never carry administrator rights.
        $token = SPKWB_AIG_Token::issue( $user, self::sanitize_config_validity( $lifetime_hours ) );

        return [
            'mcpServers' => [
                'speak2web-ai-gateway' => [
                    'command' => 'npx',
                    'args'    => [
                        '-y',
                        'mcp-remote',
                        rest_url( 'speak2web-ai-gateway/v1/mcp-server' ),
                        '--header',
                        'Authorization:${AUTH_HEADER}',
                    ],
                    'env'     => [ 'AUTH_HEADER' => 'Bearer ' . $token ],
                ],
            ],
        ];
    }

    public function handle_claude_config_download(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Permission denied.', 'speak2web-ai-gateway' ) );
        }
        check_admin_referer( 'spkwb_aig_claude_config', 'spkwb_aig_claude_nonce' );

        $validity = isset( $_POST['token_validity'] ) ? absint( wp_unslash( $_POST['token_validity'] ) ) : self::CLAUDE_CONFIG_DEFAULT_VALIDITY;
        $config   = self::build_claude_desktop_config( wp_get_current_user(), $validity );

        nocache_headers();
        header( 'Content-Type: application/json; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="claude_desktop_config.json"' );
        echo wp_json_encode( $config, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
        exit;
    }

    /**
     * Mint a Bearer token for the current admin so they can paste it into any
     * MCP client config.
     */
    public function ajax_generate_token(): void {
        check_ajax_referer( self::AJAX_NONCE, 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );
        }

        $validity = self::sanitize_config_validity( isset( $_POST['token_validity'] ) ? absint( wp_unslash( $_POST['token_validity'] ) ) : 0 );
        $token    = SPKWB_AIG_Token::issue( wp_get_current_user(), $validity ); // customer-level, max 7 days

        wp_send_json_success( [
            'token'        => $token,
            'expires_in'   => $validity * HOUR_IN_SECONDS,
            'validity_hrs' => $validity,
        ] );
    }

    // ── AJAX: test EDD connection ────────────────────────────────────────────
    public function ajax_test_edd(): void {
        check_ajax_referer( self::AJAX_NONCE, 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );
        }

        $module = SPKWB_AIG_Module_Registry::instance()->get_module( 'edd' );
        if ( ! $module || ! $module->is_configured() ) {
            wp_send_json_error( __( 'EDD credentials not configured. Save the API key and token first.', 'speak2web-ai-gateway' ) );
        }

        // Store stats as a connection test (admin context).
        $result = $module->get_store_stats( wp_get_current_user(), [] );

        if ( isset( $result['error'] ) ) {
            wp_send_json_error( sanitize_text_field( (string) $result['error'] ) );
        }

        $site_name = isset( $result['store']['name'] ) ? (string) $result['store']['name'] : get_bloginfo( 'name' );
        wp_send_json_success( sprintf(
            /* translators: %s: store name */
            __( 'Store connected: %s.', 'speak2web-ai-gateway' ),
            sanitize_text_field( $site_name )
        ) );
    }
}
