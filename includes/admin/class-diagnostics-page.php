<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * speak2web AI Gateway Diagnostics page.
 * Tabs: Tool Tester | System Status | Debug Log
 */
class SPKWB_AIG_Diagnostics_Page {

    public function init(): void {
        add_action( 'admin_menu',            [ $this, 'register_menu' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_assets' ] );
        add_action( 'wp_ajax_spkwb_aig_run_tool_test',    [ $this, 'ajax_run_tool_test' ] );
        add_action( 'wp_ajax_spkwb_aig_unblock_ip',       [ $this, 'ajax_unblock_ip' ] );
        add_action( 'wp_ajax_spkwb_aig_revoke_tokens',    [ $this, 'ajax_revoke_tokens' ] );
        add_action( 'wp_ajax_spkwb_aig_clear_debug_log',  [ $this, 'ajax_clear_debug_log' ] );
    }

    public function enqueue_assets( string $hook ): void {
        if ( strpos( $hook, 'speak2web-ai-gateway-diagnostics' ) === false ) return;

        // Build schema map directly from Module Registry — simpler and more reliable.
        $schema_map = [];
        $all_tools  = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        foreach ( $all_tools as $tool_name => $tool ) {
            if ( ! empty( $tool['input_schema'] ) ) {
                $schema_map[ $tool_name ] = $tool['input_schema'];
            }
        }

        wp_localize_script( 'spkwb-aig-admin', 'spkwbAigDiagData', [
            'schema_map' => $schema_map,
        ] );
    }

    public function register_menu(): void {
        add_submenu_page(
            'speak2web-ai-gateway',
            __( 'Diagnostics', 'speak2web-ai-gateway' ),
            __( 'Diagnostics', 'speak2web-ai-gateway' ),
            'manage_options',
            'speak2web-ai-gateway-diagnostics',
            [ $this, 'render' ]
        );
    }

    public function render(): void {
        if ( ! current_user_can( 'manage_options' ) ) return;

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- tab selection only, no state change.
        $active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'tester';
        $tabs = [
            'tester'       => __( 'Tool Tester', 'speak2web-ai-gateway' ),
            'status'       => __( 'System Status', 'speak2web-ai-gateway' ),
            'log'          => __( 'Debug Log', 'speak2web-ai-gateway' ),
        ];
        if ( ! isset( $tabs[ $active_tab ] ) ) {
            $active_tab = 'tester';
        }
        ?>
        <div class="wrap aigateway-wrap">
            <h1><?php esc_html_e( 'speak2web AI Gateway Diagnostics', 'speak2web-ai-gateway' ); ?></h1>

            <nav class="nav-tab-wrapper">
                <?php foreach ( $tabs as $slug => $label ) : ?>
                    <a href="<?php echo esc_url( admin_url( 'admin.php?page=speak2web-ai-gateway-diagnostics&tab=' . $slug ) ); ?>"
                       class="nav-tab <?php echo $active_tab === $slug ? 'nav-tab-active' : ''; ?>">
                        <?php echo esc_html( $label ); ?>
                    </a>
                <?php endforeach; ?>
            </nav>

            <?php
            switch ( $active_tab ) {
                case 'status':       $this->render_status_tab();          break;
                case 'log':          $this->render_log_tab();             break;
                default:             $this->render_tester_tab();          break;
            }
            ?>
        </div>
        <?php
    }

    // ── Tool Tester tab ───────────────────────────────────────────────────────
    private function render_tester_tab(): void {
        $all_tools = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        // Only show Tier 1 and Tier 2 read-only tools in the tester
        $testable = array_filter( $all_tools, function ( $t ) { return ( $t['tier'] ?? 3 ) <= 2; } );
        ?>
        <div class="aigateway-tab-content">
            <h2><?php esc_html_e( 'Tool Tester', 'speak2web-ai-gateway' ); ?></h2>
            <p><?php esc_html_e( 'Test individual tools using your own credentials. Results are shown as raw JSON.', 'speak2web-ai-gateway' ); ?></p>

            <table class="form-table">
                <tr>
                    <th scope="row"><label for="aigateway-test-tool-name"><?php esc_html_e( 'Tool', 'speak2web-ai-gateway' ); ?></label></th>
                    <td>
                        <select id="aigateway-test-tool-name" class="regular-text">
                            <option value=""><?php esc_html_e( '— Select a tool —', 'speak2web-ai-gateway' ); ?></option>
                            <?php foreach ( $testable as $name => $tool ) : ?>
                                <option value="<?php echo esc_attr( $name ); ?>">
                                    <?php echo esc_html( $name ); ?> (<?php echo esc_html( sprintf( /* translators: 1: tier number, 2: module id */ __( 'Tier %1$d, %2$s', 'speak2web-ai-gateway' ), (int) $tool['tier'], (string) ( $tool['module'] ?? '' ) ) ); ?>)
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </td>
                </tr>
                <tr id="aigw-dynamic-fields-row" class="aigateway-hidden">
                    <th scope="row"><?php esc_html_e( 'Parameters', 'speak2web-ai-gateway' ); ?></th>
                    <td><div id="aigw-dynamic-fields"></div></td>
                </tr>
                <tr>
                    <th scope="row"></th>
                    <td>
                        <button type="button" id="aigateway-run-test" class="button button-primary">
                            <?php esc_html_e( 'Run Diagnostic', 'speak2web-ai-gateway' ); ?>
                        </button>
                        <span id="aigateway-test-spinner" class="spinner aigateway-spinner-inline"></span>
                    </td>
                </tr>
            </table>

            <div id="aigateway-test-result" class="aigateway-hidden">
                <h3><?php esc_html_e( 'Result:', 'speak2web-ai-gateway' ); ?></h3>
                <pre id="aigateway-test-output"></pre>
            </div>
        </div>
        <?php
    }

    // ── System Status tab ─────────────────────────────────────────────────────
    private function render_status_tab(): void {
        global $wp_version;
        $https_ok  = is_ssl();
        $enabled   = (bool) get_option( 'spkwb_aig_gateway_enabled', true );
        $all_tools = SPKWB_AIG_Module_Registry::instance()->get_all_tools();

        $tier_counts = [ 1 => 0, 2 => 0 ];
        foreach ( $all_tools as $t ) {
            $tier = (int) ( $t['tier'] ?? 1 );
            if ( isset( $tier_counts[ $tier ] ) ) $tier_counts[ $tier ]++;
        }

        $locked_ips = ( new SPKWB_AIG_RateLimiter() )->get_locked_ips();
        ?>
        <div class="aigateway-tab-content">
            <h2><?php esc_html_e( 'System Status', 'speak2web-ai-gateway' ); ?></h2>

            <table class="widefat fixed striped aigateway-status-table">
                <tbody>
                    <tr>
                        <td><?php esc_html_e( 'WordPress Version', 'speak2web-ai-gateway' ); ?></td>
                        <td><?php echo esc_html( $wp_version ); ?></td>
                    </tr>
                    <tr>
                        <td><?php esc_html_e( 'PHP Version', 'speak2web-ai-gateway' ); ?></td>
                        <td><?php echo esc_html( PHP_VERSION ); ?></td>
                    </tr>
                    <tr>
                        <td><?php esc_html_e( 'HTTPS', 'speak2web-ai-gateway' ); ?></td>
                        <td>
                            <span class="aigateway-badge <?php echo $https_ok ? 'badge-green' : 'badge-red'; ?>">
                                <?php echo $https_ok ? esc_html__( 'Active', 'speak2web-ai-gateway' ) : esc_html__( 'Not active', 'speak2web-ai-gateway' ); ?>
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <td><?php esc_html_e( 'Gateway Status', 'speak2web-ai-gateway' ); ?></td>
                        <td>
                            <span class="aigateway-badge <?php echo $enabled ? 'badge-green' : 'badge-red'; ?>">
                                <?php echo $enabled ? esc_html__( 'Enabled', 'speak2web-ai-gateway' ) : esc_html__( 'Disabled', 'speak2web-ai-gateway' ); ?>
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <td><?php esc_html_e( 'Active Tools', 'speak2web-ai-gateway' ); ?></td>
                        <td>
                            <?php
                            printf(
                                /* translators: 1: number of public tools, 2: number of tools limited to the signed-in user's own data */
                                esc_html__( 'Public: %1$d &nbsp; Own data (signed in): %2$d', 'speak2web-ai-gateway' ),
                                (int) $tier_counts[1],
                                (int) $tier_counts[2]
                            );
                            ?>
                        </td>
                    </tr>
                </tbody>
            </table>

            <?php if ( ! empty( $locked_ips ) ) : ?>
            <h3><?php esc_html_e( 'Locked IPs', 'speak2web-ai-gateway' ); ?></h3>
            <table class="widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'IP Address', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'Locked At', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'Unlocks At', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'Action', 'speak2web-ai-gateway' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $locked_ips as $entry ) :
                        // Mask middle octets: 192.168.*.* → 192.*.*.1
                        $ip      = $entry['ip'] ?? '';
                        $masked  = preg_replace( '/(\d+\.\d+\.)\d+\.(\d+)/', '$1*.*', $ip );
                    ?>
                    <tr>
                        <td><?php echo esc_html( $masked ); ?></td>
                        <td><?php echo esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $entry['locked_at'] ?? 0 ) ); ?></td>
                        <td><?php echo esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $entry['unlocks_at'] ?? 0 ) ); ?></td>
                        <td>
                            <button type="button" class="button button-small aigateway-unblock-ip"
                                data-ip="<?php echo esc_attr( $ip ); ?>">
                                <?php esc_html_e( 'Unblock', 'speak2web-ai-gateway' ); ?>
                            </button>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            <?php else : ?>
            <p><?php esc_html_e( 'No IPs are currently locked out.', 'speak2web-ai-gateway' ); ?></p>
            <?php endif; ?>

            <h3><?php esc_html_e( 'Token Management', 'speak2web-ai-gateway' ); ?></h3>
            <table class="form-table">
                <tr>
                    <th scope="row"><label for="aigateway-revoke-user"><?php esc_html_e( 'Username or Email', 'speak2web-ai-gateway' ); ?></label></th>
                    <td>
                        <input type="text" id="aigateway-revoke-user" class="regular-text"
                            placeholder="<?php esc_attr_e( 'Enter username or email', 'speak2web-ai-gateway' ); ?>" />
                        <button type="button" id="aigateway-revoke-btn" class="button">
                            <?php esc_html_e( 'Revoke Tokens', 'speak2web-ai-gateway' ); ?>
                        </button>
                        <span id="aigateway-revoke-result"></span>
                    </td>
                </tr>
            </table>
        </div>
        <?php
    }

    // ── Debug Log tab ─────────────────────────────────────────────────────────
    private function render_log_tab(): void {
        $log = get_option( 'spkwb_aig_debug_log', [] );
        if ( ! is_array( $log ) ) $log = [];

        $debug_on = defined( 'SPKWB_AIG_DEBUG' ) && SPKWB_AIG_DEBUG === true;
        ?>
        <div class="aigateway-tab-content">
            <h2><?php esc_html_e( 'Debug Log', 'speak2web-ai-gateway' ); ?></h2>

            <?php if ( ! $debug_on ) : ?>
            <div class="notice notice-warning inline"><p>
                <?php esc_html_e( 'Debug logging is inactive. Add', 'speak2web-ai-gateway' ); ?>
                <code>define( 'SPKWB_AIG_DEBUG', true );</code>
                <?php esc_html_e( 'to wp-config.php to enable it.', 'speak2web-ai-gateway' ); ?>
            </p></div>
            <?php endif; ?>

            <?php if ( empty( $log ) ) : ?>
            <p><?php esc_html_e( 'No log entries yet.', 'speak2web-ai-gateway' ); ?></p>
            <?php else : ?>
            <button type="button" id="aigateway-clear-log" class="button">
                <?php esc_html_e( 'Clear Log', 'speak2web-ai-gateway' ); ?>
            </button>
            <table class="widefat fixed striped">
                <thead>
                    <tr>
                        <th class="aigateway-col-time"><?php esc_html_e( 'Timestamp', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'Tool', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'User', 'speak2web-ai-gateway' ); ?></th>
                        <th class="aigateway-col-narrow"><?php esc_html_e( 'Status', 'speak2web-ai-gateway' ); ?></th>
                        <th class="aigateway-col-narrow"><?php esc_html_e( 'Latency', 'speak2web-ai-gateway' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $log as $entry ) : ?>
                    <tr>
                        <td><?php echo esc_html( $entry['timestamp'] ?? '' ); ?></td>
                        <td><?php echo esc_html( $entry['tool'] ?? '' ); ?></td>
                        <td><?php echo esc_html( $entry['user'] ?? '' ); ?></td>
                        <td>
                            <span class="aigateway-badge <?php echo ( $entry['status'] ?? '' ) === 'ok' ? 'badge-green' : 'badge-red'; ?>">
                                <?php echo esc_html( $entry['status'] ?? '' ); ?>
                            </span>
                        </td>
                        <td><?php echo esc_html( ( $entry['ms'] ?? 0 ) . 'ms' ); ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            <?php endif; ?>
        </div>
        <?php
    }

    // ── AJAX handlers ─────────────────────────────────────────────────────────
    public function ajax_run_tool_test(): void {
        check_ajax_referer( 'spkwb_aig_ajax', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );

        $tool_name = isset( $_POST['tool'] ) ? sanitize_text_field( wp_unslash( $_POST['tool'] ) ) : '';

        $all_tools = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        if ( empty( $tool_name ) || ! isset( $all_tools[ $tool_name ] ) ) {
            wp_send_json_error( __( 'Tool not found.', 'speak2web-ai-gateway' ) );
        }

        $tool = $all_tools[ $tool_name ];
        if ( ( $tool['tier'] ?? 3 ) > 2 ) {
            wp_send_json_error( __( 'Only Tier 1 and Tier 2 tools can be tested here.', 'speak2web-ai-gateway' ) );
        }

        $raw_input = isset( $_POST['input'] ) ? sanitize_text_field( wp_unslash( $_POST['input'] ) ) : '{}';
        $params    = json_decode( $raw_input, true );
        $params    = is_array( $params ) ? array_map( 'sanitize_text_field', $params ) : [];

        $user   = wp_get_current_user();
        $result = call_user_func( $tool['handler'], $user, $params );
        wp_send_json_success( $result );
    }

    public function ajax_unblock_ip(): void {
        check_ajax_referer( 'spkwb_aig_ajax', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );

        $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        if ( empty( $ip ) ) wp_send_json_error( __( 'IP required.', 'speak2web-ai-gateway' ) );

        ( new SPKWB_AIG_RateLimiter() )->unblock( $ip );
        wp_send_json_success( __( 'IP unblocked.', 'speak2web-ai-gateway' ) );
    }

    public function ajax_revoke_tokens(): void {
        check_ajax_referer( 'spkwb_aig_ajax', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );

        $search = isset( $_POST['user'] ) ? sanitize_text_field( wp_unslash( $_POST['user'] ) ) : '';
        if ( empty( $search ) ) wp_send_json_error( __( 'Username or email required.', 'speak2web-ai-gateway' ) );

        $user = is_email( $search ) ? get_user_by( 'email', $search ) : get_user_by( 'login', $search );
        if ( ! $user ) {
            wp_send_json_error( __( 'User not found.', 'speak2web-ai-gateway' ) );
        }

        SPKWB_AIG_Token::revoke( $user->ID );
        wp_send_json_success( sprintf(
            /* translators: %s: user display name */
            __( 'All tokens revoked for %s.', 'speak2web-ai-gateway' ),
            $user->display_name
        ));
    }

    public function ajax_clear_debug_log(): void {
        check_ajax_referer( 'spkwb_aig_ajax', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( __( 'Permission denied.', 'speak2web-ai-gateway' ), 403 );

        update_option( 'spkwb_aig_debug_log', [], false );
        wp_send_json_success( __( 'Log cleared.', 'speak2web-ai-gateway' ) );
    }
}
