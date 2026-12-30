<?php
/**
 * Plugin Name:       speak2web AI Gateway
 * Plugin URI:        https://wordpress.org/plugins/speak2web-ai-gateway/
 * Description:       MCP server for WordPress. Lets Claude, ChatGPT, Gemini and other AI apps use your site's content and your Easy Digital Downloads store data, with sign-in, tokens and a tiered security model.
 * Version:           1.0.1
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            speak2web
 * Author URI:        https://speak2web.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       speak2web-ai-gateway
 *
 * @package Speak2web_AI_Gateway
 */

/*
 * Copyright (c) 2026 speak2web
 *
 * speak2web AI Gateway is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License, version 2 or, at
 * your discretion, any later version, as published by the Free
 * Software Foundation.
 *
 * speak2web AI Gateway is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 */

defined( 'ABSPATH' ) || exit;

define( 'SPKWB_AIG_VERSION',     '1.0.1' );
define( 'SPKWB_AIG_PLUGIN_DIR',  plugin_dir_path( __FILE__ ) );
define( 'SPKWB_AIG_PLUGIN_URL',  plugin_dir_url( __FILE__ ) );
define( 'SPKWB_AIG_PLUGIN_FILE', __FILE__ );

// ── Classes ──────────────────────────────────────────────────────────────────
// Every class, function, option and hook is prefixed SPKWB_AIG_ / spkwb_aig_
// and the REST namespace is speak2web-ai-gateway/v1, so this edition never
// collides with any other plugin. No updater: updates come from WordPress.org.
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/crypto/class-crypto.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-token.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-rate-limiter.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-request-rate-limiter.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-host-check.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-module-registry.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/providers/class-base-provider.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/providers/class-edd-provider.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/providers/class-site-content-provider.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-public-toolset.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-mcp-handler.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-mcp-rpc-server.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-mcp-public-server.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-oauth-server.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/core/class-auth-handler.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/class-admin-kit.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/admin/class-settings-page.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/admin/class-diagnostics-page.php';
require_once SPKWB_AIG_PLUGIN_DIR . 'includes/admin/class-tools-page.php';

// ── Coexistence with AI Gateway Pro ───────────────────────────────────────────
/**
 * Whether the separately sold AI Gateway Pro plugin is active.
 *
 * Not a license check: Pro is a different plugin. When it is active, this
 * edition registers no endpoints so the two never answer the same OAuth
 * discovery or root fallback requests. (Pro also deactivates this edition
 * when it is activated.)
 *
 * @return bool
 */
function spkwb_aig_pro_is_active(): bool {
    $pro    = 's2w-ai-gateway/s2w-ai-gateway.php';
    $active = in_array( $pro, (array) get_option( 'active_plugins', array() ), true );
    if ( ! $active && is_multisite() ) {
        $network = (array) get_site_option( 'active_sitewide_plugins', array() );
        $active  = isset( $network[ $pro ] );
    }
    /**
     * Filters whether AI Gateway Pro counts as active.
     *
     * @param bool $active
     */
    return (bool) apply_filters( 'spkwb_aig_pro_active', $active );
}

/** Notice on the Plugins screen while Pro is active. */
function spkwb_aig_pro_active_notice(): void {
    if ( ! current_user_can( 'activate_plugins' ) ) return;
    $screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
    if ( ! $screen || 'plugins' !== $screen->id ) return;
    echo '<div class="notice notice-info"><p>'
        . esc_html__( 'AI Gateway Pro is active; the free speak2web AI Gateway edition is paused.', 'speak2web-ai-gateway' )
        . '</p></div>';
}

add_action( 'plugins_loaded', 'spkwb_aig_bootstrap', 5 );

/**
 * Wire every hook, unless AI Gateway Pro is active.
 */
function spkwb_aig_bootstrap(): void {
    if ( spkwb_aig_pro_is_active() ) {
        add_action( 'admin_notices', 'spkwb_aig_pro_active_notice' );
        return;
    }

    // Ensure the HMAC signing secret exists in every request context —
    // multisite sub-sites and file-copy deploys never run the activation hook.
    SPKWB_AIG_Token::ensure_secret();

    // OAuth 2.1 discovery documents at root /.well-known (best effort; the
    // reliable copies live under /wp-json), root fallback endpoints, and the
    // front-end authorize/consent screen.
    add_action( 'init', array( 'SPKWB_AIG_OAuth', 'maybe_serve_discovery' ), 0 );
    add_action( 'init', array( 'SPKWB_AIG_OAuth', 'maybe_serve_root_fallback' ), 0 );
    add_action( 'template_redirect', array( 'SPKWB_AIG_OAuth', 'maybe_handle_authorize' ) );

    add_action( 'plugins_loaded', 'spkwb_aig_register_builtin_modules', 20 );
    add_action( 'plugins_loaded', 'spkwb_aig_init' );
}

/**
 * Built-in modules register at plugins_loaded priority 20. Third-party
 * modules hook into 'spkwb_aig_register_modules' and register their own
 * SPKWB_AIG_Base_Provider subclasses.
 */
function spkwb_aig_register_builtin_modules(): void {
    $registry = SPKWB_AIG_Module_Registry::instance();
    $registry->register( new SPKWB_AIG_EDD_Provider() );
    // Site content search/fetch — always available; the exact tool names
    // ChatGPT connectors require outside developer mode.
    $registry->register( new SPKWB_AIG_Site_Content_Provider() );

    /**
     * Register additional modules.
     *
     * @param SPKWB_AIG_Module_Registry $registry
     */
    do_action( 'spkwb_aig_register_modules', $registry );
}

/**
 * Register REST routes, admin screens and abilities.
 */
function spkwb_aig_init(): void {
    add_action( 'rest_api_init', 'spkwb_aig_register_rest_routes' );

    if ( is_admin() ) {
        ( new SPKWB_AIG_Settings_Page() )->init();
        ( new SPKWB_AIG_Diagnostics_Page() )->init();
        ( new SPKWB_AIG_Tools_Page() )->init();
    }
    // Only ever fire in wp-admin; the notice itself is limited to this plugin's screens.
    add_filter( 'plugin_row_meta', 'spkwb_aig_row_meta', 10, 2 );
    add_filter( 'plugin_action_links_' . plugin_basename( SPKWB_AIG_PLUGIN_FILE ), 'spkwb_aig_action_links' );
    add_action( 'admin_notices', 'spkwb_aig_https_admin_notice' );

    add_action( 'show_user_profile',        'spkwb_aig_user_profile_fields' );
    add_action( 'edit_user_profile',        'spkwb_aig_user_profile_fields' );
    add_action( 'personal_options_update',  'spkwb_aig_save_user_profile_fields' );
    add_action( 'edit_user_profile_update', 'spkwb_aig_save_user_profile_fields' );

    add_action( 'wp_abilities_api_categories_init', 'spkwb_aig_register_ability_categories' );
    add_action( 'wp_abilities_api_init', 'spkwb_aig_register_abilities' );
}

/**
 * REST routes under speak2web-ai-gateway/v1.
 */
function spkwb_aig_register_rest_routes(): void {
    ( new SPKWB_AIG_Auth_Handler() )->register_routes();
    ( new SPKWB_AIG_MCP_Handler() )->register_routes();
    ( new SPKWB_AIG_MCP_RPC_Server() )->register_routes();
    // Public, no-auth MCP surface: serves only the read-only, identity-free
    // SPKWB_AIG_Public_Toolset allowlist, and only when enabled (default off).
    ( new SPKWB_AIG_MCP_Public_Server() )->register_routes();
    // OAuth 2.1 discovery metadata + register/token/revoke under /wp-json.
    SPKWB_AIG_OAuth::register_routes();
}

// ── Activation ───────────────────────────────────────────────────────────────
register_activation_hook( __FILE__, 'spkwb_aig_activate' );

/**
 * Set defaults and create the per-site signing secret.
 */
function spkwb_aig_activate(): void {
    SPKWB_AIG_Token::ensure_secret();
    $defaults = array(
        'spkwb_aig_require_https'       => 1,
        'spkwb_aig_gateway_enabled'     => 1,
        'spkwb_aig_mcp_server_enabled'  => 1,
        'spkwb_aig_mcp_public_enabled'  => 0,
        'spkwb_aig_token_lifetime'      => 24,
        'spkwb_aig_rate_limit_attempts' => 5,
        'spkwb_aig_rate_limit_window'   => 15,
        'spkwb_aig_rate_limit_lockout'  => 30,
    );
    foreach ( $defaults as $option => $value ) {
        // Explicit null default: a registered setting default must not hide a missing option.
        if ( null === get_option( $option, null ) ) {
            update_option( $option, $value );
        }
    }
    /**
     * Fires when the set of abilities this plugin offers may have changed,
     * so a plugin that caches WordPress Abilities can clear its cache.
     */
    do_action( 'spkwb_aig_abilities_changed' );
}

// ── Plugins screen links ─────────────────────────────────────────────────────
/**
 * Extra links under the plugin's description on the Plugins screen.
 *
 * @param string[] $links Row meta links.
 * @param string   $file  Plugin basename of the row.
 * @return string[]
 */
function spkwb_aig_row_meta( $links, $file ) {
    if ( plugin_basename( SPKWB_AIG_PLUGIN_FILE ) !== $file ) {
        return $links;
    }
    $links[] = '<a href="' . esc_url( 'https://wordpress.org/support/plugin/speak2web-ai-gateway/' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Support', 'speak2web-ai-gateway' ) . '</a>';
    $links[] = '<a href="' . esc_url( 'https://speak2web.com/products/' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'More plugins by speak2web', 'speak2web-ai-gateway' ) . '</a>';
    return $links;
}

/**
 * "Settings" link in the plugin's action links.
 *
 * @param string[] $links Action links.
 * @return string[]
 */
function spkwb_aig_action_links( $links ) {
    array_unshift(
        $links,
        '<a href="' . esc_url( admin_url( 'admin.php?page=speak2web-ai-gateway' ) ) . '">' . esc_html__( 'Settings', 'speak2web-ai-gateway' ) . '</a>'
    );
    return $links;
}

// ── User profile field: EDD email override ───────────────────────────────────
// The override decides whose EDD data a token user sees, so only an
// administrator may set it; users never see or save it on their own profile.
/**
 * @param int $user_id Profile being edited or saved.
 */
function spkwb_aig_can_edit_email_override( int $user_id ): bool {
    return current_user_can( 'manage_options' ) && current_user_can( 'edit_user', $user_id );
}

/**
 * @param WP_User $user Profile being edited.
 */
function spkwb_aig_user_profile_fields( $user ): void {
    if ( ! $user instanceof WP_User || ! spkwb_aig_can_edit_email_override( (int) $user->ID ) ) return;
    ?>
    <h2><?php esc_html_e( 'speak2web AI Gateway', 'speak2web-ai-gateway' ); ?></h2>
    <table class="form-table" role="presentation">
        <tr>
            <th><label for="spkwb_aig_edd_email"><?php esc_html_e( 'EDD Email Override', 'speak2web-ai-gateway' ); ?></label></th>
            <td>
                <?php wp_nonce_field( 'spkwb_aig_profile_' . $user->ID, 'spkwb_aig_profile_nonce' ); ?>
                <input type="email" name="spkwb_aig_edd_email" id="spkwb_aig_edd_email"
                    value="<?php echo esc_attr( get_user_meta( $user->ID, 'spkwb_aig_edd_email', true ) ); ?>"
                    class="regular-text"
                    placeholder="<?php esc_attr_e( 'Leave blank to use the account email', 'speak2web-ai-gateway' ); ?>" />
                <p class="description"><?php esc_html_e( 'Administrators only. Used for Easy Digital Downloads customer lookups if this user\'s store email differs from their WordPress account email.', 'speak2web-ai-gateway' ); ?></p>
            </td>
        </tr>
    </table>
    <?php
}

/**
 * @param int $user_id Profile being saved.
 */
function spkwb_aig_save_user_profile_fields( $user_id ): void {
    $user_id = (int) $user_id;
    if ( ! spkwb_aig_can_edit_email_override( $user_id ) ) return;
    if ( ! isset( $_POST['spkwb_aig_profile_nonce'] )
        || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['spkwb_aig_profile_nonce'] ) ), 'spkwb_aig_profile_' . $user_id ) ) {
        return;
    }
    $edd_email = isset( $_POST['spkwb_aig_edd_email'] ) ? sanitize_email( wp_unslash( $_POST['spkwb_aig_edd_email'] ) ) : '';
    update_user_meta( $user_id, 'spkwb_aig_edd_email', $edd_email );
    if ( '' === $edd_email ) {
        delete_user_meta( $user_id, SPKWB_AIG_Base_Provider::OVERRIDE_SET_BY_META );
    } else {
        update_user_meta( $user_id, SPKWB_AIG_Base_Provider::OVERRIDE_SET_BY_META, get_current_user_id() );
    }
}

// ── WordPress Abilities API (WP 6.9+) ────────────────────────────────────────
/**
 * Category for this plugin's abilities.
 */
function spkwb_aig_register_ability_categories(): void {
    if ( ! function_exists( 'wp_register_ability_category' ) ) return;

    wp_register_ability_category( 'speak2web-ai-gateway', array(
        'label'       => __( 'speak2web AI Gateway', 'speak2web-ai-gateway' ),
        'description' => __( 'Tools exposed by speak2web AI Gateway for Easy Digital Downloads customer and store data.', 'speak2web-ai-gateway' ),
    ) );
}

/**
 * Let every configured module that supports it register its abilities.
 * Tier 3 (admin) tools are never registered as abilities.
 */
function spkwb_aig_register_abilities(): void {
    if ( ! function_exists( 'wp_register_ability' ) ) return;

    foreach ( SPKWB_AIG_Module_Registry::instance()->get_modules() as $module ) {
        if ( method_exists( $module, 'register_abilities' ) && $module->is_configured() ) {
            $module->register_abilities( 'spkwb_aig_ability_permission_callback' );
        }
    }
}

/**
 * Permission callback for abilities registered by this plugin.
 *
 * Any logged-in WordPress user passes this gate. Data isolation is enforced
 * inside each ability (EDD data is scoped to the current user's account).
 *
 * @return bool
 */
function spkwb_aig_ability_permission_callback(): bool {
    return is_user_logged_in();
}

// ── HTTPS admin notice (only on this plugin's own screens) ───────────────────
function spkwb_aig_https_admin_notice(): void {
    if ( ! current_user_can( 'manage_options' ) ) return;
    $screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
    if ( ! $screen || false === strpos( (string) $screen->id, 'speak2web-ai-gateway' ) ) return;

    $require_https = (bool) get_option( 'spkwb_aig_require_https', true );

    if ( $require_https && ! is_ssl() ) {
        echo '<div class="notice notice-error"><p><strong>'
            . esc_html__( 'speak2web AI Gateway', 'speak2web-ai-gateway' ) . ':</strong> '
            . esc_html__( 'HTTPS is required, so all endpoints are currently disabled. Turn off "Require HTTPS" under Settings > General only in a local environment.', 'speak2web-ai-gateway' )
            . '</p></div>';
    } elseif ( ! $require_https ) {
        echo '<div class="notice notice-warning"><p><strong>'
            . esc_html__( 'speak2web AI Gateway', 'speak2web-ai-gateway' ) . ':</strong> '
            . esc_html__( 'HTTPS enforcement is disabled. Only turn this off in local or development environments.', 'speak2web-ai-gateway' )
            . '</p></div>';
    }
}
