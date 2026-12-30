<?php
/**
 * speak2web AI Gateway — uninstall.
 *
 * Runs when the plugin is deleted (not just deactivated) and removes every
 * option, transient and user meta value the plugin created. On multisite it
 * cleans every site.
 *
 * @package Speak2web_AI_Gateway
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Remove this plugin's data from the current site.
 */
function spkwb_aig_uninstall_site() {
	global $wpdb;

	$options = array(
		// Core.
		'spkwb_aig_hmac_secret',
		'spkwb_aig_require_https',
		'spkwb_aig_gateway_enabled',
		'spkwb_aig_token_lifetime',
		'spkwb_aig_mcp_server_enabled',
		'spkwb_aig_mcp_public_enabled',
		// OAuth sign-in: registered AI apps.
		'spkwb_aig_oauth_clients',
		// Rate limiter config and state.
		'spkwb_aig_trusted_proxy_hops',
		'spkwb_aig_rate_limit_attempts',
		'spkwb_aig_rate_limit_window',
		'spkwb_aig_rate_limit_lockout',
		'spkwb_aig_locked_ips',
		// EDD module settings (credentials are stored encrypted).
		'spkwb_aig_edd_api_key',
		'spkwb_aig_edd_api_token',
		'spkwb_aig_edd_store_url',
		// Debug log.
		'spkwb_aig_debug_log',
	);
	foreach ( $options as $option ) {
		delete_option( $option );
	}

	// Transients: host check, rate limiter counters (spkwb_aig_ratelimit_*,
	// spkwb_aig_rl_*), OAuth codes / refresh tokens / client metadata cache
	// (spkwb_aig_oauth_*).
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_spkwb_aig_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_spkwb_aig_' ) . '%'
		)
	);
}

if ( is_multisite() ) {
	$spkwb_aig_site_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
	foreach ( $spkwb_aig_site_ids as $spkwb_aig_site_id ) {
		switch_to_blog( (int) $spkwb_aig_site_id );
		spkwb_aig_uninstall_site();
		restore_current_blog();
	}
} else {
	spkwb_aig_uninstall_site();
}

// User meta is network-wide: token revocation counters and the per-user EDD
// email override.
delete_metadata( 'user', 0, 'spkwb_aig_token_version', '', true );
delete_metadata( 'user', 0, 'spkwb_aig_edd_email', '', true );
delete_metadata( 'user', 0, 'spkwb_aig_email_override_set_by', '', true );
