<?php
/**
 * SPKWB_AIG_Admin_Kit — small shared look for this plugin's admin pages:
 * a toggle switch for "1"/"0" options and a Save bar pinned to the bottom of
 * the screen. It only changes how fields look; field names, option names and
 * the Settings API save path are unchanged.
 *
 * Everything passed in is escaped here.
 *
 * @package Speak2web_AI_Gateway
 */

defined( 'ABSPATH' ) || exit;

class SPKWB_AIG_Admin_Kit {

	const HANDLE = 'spkwb-aig-admin-kit';

	/**
	 * Enqueue the kit's CSS and JS.
	 *
	 * @param string $plugin_url Base URL of the plugin (with trailing slash).
	 * @param string $version    Plugin version, used for cache busting.
	 */
	public static function enqueue( string $plugin_url, string $version ): void {
		if ( wp_style_is( self::HANDLE, 'enqueued' ) ) {
			return;
		}
		wp_enqueue_style( self::HANDLE, $plugin_url . 'assets/admin-kit.css', array(), $version );
		wp_enqueue_script( self::HANDLE, $plugin_url . 'assets/admin-kit.js', array(), $version, true );
	}

	/**
	 * A toggle switch for a 1/0 option. A real checkbox, so the Settings API,
	 * keyboard and screen readers work as usual.
	 *
	 * @param string $name     Option / field name (also the id).
	 * @param bool   $checked  Current value.
	 * @param string $aria     Accessible label (the row label).
	 * @param bool   $disabled Disabled (not editable right now).
	 */
	public static function toggle( string $name, bool $checked, string $aria, bool $disabled = false ): void {
		printf(
			'<span class="spkwb-aig-kit-toggle"><input type="checkbox" role="switch" id="%1$s" name="%1$s" value="1" aria-label="%2$s"%3$s%4$s /><span class="spkwb-aig-kit-toggle__track" aria-hidden="true"></span></span>',
			esc_attr( $name ),
			esc_attr( $aria ),
			checked( $checked, true, false ),
			disabled( $disabled, true, false )
		);
	}

	/**
	 * Wrap the page's submit button in a bar pinned to the bottom of the
	 * screen. The bar says "Unsaved changes" once a field changes.
	 *
	 * @param string $label Button text.
	 */
	public static function save_bar( string $label = '' ): void {
		if ( '' === $label ) {
			$label = __( 'Save Settings', 'speak2web-ai-gateway' );
		}
		printf(
			'<div class="spkwb-aig-kit-savebar" data-dirty-label="%s"><span class="spkwb-aig-kit-savebar__state" aria-live="polite"></span>',
			esc_attr__( 'Unsaved changes', 'speak2web-ai-gateway' )
		);
		submit_button( $label, 'primary', 'submit', false );
		echo '</div>';
	}
}
