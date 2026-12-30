<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * speak2web AI Gateway Tools page — read-only tool manifest viewer.
 */
class SPKWB_AIG_Tools_Page {

    public function init(): void {
        add_action( 'admin_menu', [ $this, 'register_menu' ] );
    }

    public function register_menu(): void {
        add_submenu_page(
            'speak2web-ai-gateway',
            __( 'Tools', 'speak2web-ai-gateway' ),
            __( 'Tools', 'speak2web-ai-gateway' ),
            'manage_options',
            'speak2web-ai-gateway-tools',
            [ $this, 'render' ]
        );
    }

    public function render(): void {
        if ( ! current_user_can( 'manage_options' ) ) return;

        $registry = SPKWB_AIG_Module_Registry::instance();
        $modules  = $registry->get_modules();
        $all_tools = [];

        foreach ( $modules as $module ) {
            $tools = $module->get_tools();
            foreach ( $tools as $name => $tool ) {
                $all_tools[ $name ] = array_merge( $tool, [
                    'module_label'  => $module->get_label(),
                    'module_active' => $module->is_configured(),
                ]);
            }
        }

        $tier_labels = [
            1 => __( 'Public', 'speak2web-ai-gateway' ),
            2 => __( 'User', 'speak2web-ai-gateway' ),
            3 => __( 'Admin', 'speak2web-ai-gateway' ),
        ];
        $tier_classes = [ 1 => 'badge-grey', 2 => 'badge-blue', 3 => 'badge-orange' ];
        ?>
        <div class="wrap aigateway-wrap">
            <h1><?php esc_html_e( 'speak2web AI Gateway: Tool Manifest', 'speak2web-ai-gateway' ); ?></h1>
            <p><?php esc_html_e( 'All registered tools. Configure module credentials in Settings to activate them.', 'speak2web-ai-gateway' ); ?></p>

            <table class="widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'Tool Name', 'speak2web-ai-gateway' ); ?></th>
                        <th class="aigateway-col-tier"><?php esc_html_e( 'Tier', 'speak2web-ai-gateway' ); ?></th>
                        <th class="aigateway-col-module"><?php esc_html_e( 'Module', 'speak2web-ai-gateway' ); ?></th>
                        <th><?php esc_html_e( 'Description', 'speak2web-ai-gateway' ); ?></th>
                        <th class="aigateway-col-status"><?php esc_html_e( 'Status', 'speak2web-ai-gateway' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ( empty( $all_tools ) ) : ?>
                    <tr><td colspan="5"><?php esc_html_e( 'No tools registered.', 'speak2web-ai-gateway' ); ?></td></tr>
                    <?php else : ?>
                    <?php foreach ( $all_tools as $name => $tool ) :
                        $tier       = (int) ( $tool['tier'] ?? 1 );
                        $active     = (bool) ( $tool['module_active'] ?? false );
                        $tier_label = $tier_labels[ $tier ] ?? sprintf( /* translators: %d: tier number */ __( 'Tier %d', 'speak2web-ai-gateway' ), $tier );
                        $tier_class = $tier_classes[ $tier ] ?? 'badge-grey';
                    ?>
                    <tr>
                        <td><code><?php echo esc_html( $name ); ?></code></td>
                        <td><span class="aigateway-badge <?php echo esc_attr( $tier_class ); ?>"><?php echo esc_html( $tier_label ); ?></span></td>
                        <td><?php echo esc_html( $tool['module_label'] ?? '' ); ?></td>
                        <td><?php echo esc_html( $tool['description'] ?? '' ); ?></td>
                        <td>
                            <span class="aigateway-badge <?php echo $active ? 'badge-green' : 'badge-grey'; ?>">
                                <?php echo $active ? esc_html__( 'Active', 'speak2web-ai-gateway' ) : esc_html__( 'Inactive', 'speak2web-ai-gateway' ); ?>
                            </span>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }
}
