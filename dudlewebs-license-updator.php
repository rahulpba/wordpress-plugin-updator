<?php
/**
 * Plugin Name: DudleWebs License Updator
 * Description: Secure, license-aware updater integration for private plugins.
 * Version: 1.0.0
 * Author: DudleWebs
 * Requires PHP: 7.4
 */

if (! defined('ABSPATH')) {
	exit;
}

define('DWLU_PLUGIN_VERSION', '1.0.0');
define('DWLU_PLUGIN_FILE', __FILE__);
define('DWLU_PLUGIN_BASENAME', plugin_basename(__FILE__));
define('DWLU_PLUGIN_SLUG', sanitize_key(basename(__FILE__, '.php')));

require_once __DIR__ . '/class-dw-license-manager.php';
require_once __DIR__ . '/class-dw-plugin-updater.php';
require_once __DIR__ . '/class-dw-license-admin.php';

/**
 * Plugin bootstrap.
 *
 * @return void
 */
function dwlu_bootstrap() {
	static $booted = false;

	if ($booted) {
		return;
	}

	$booted = true;

	$default_api_base = 'https://example.com/wp-json/dudlewebs/license';
	$api_base         = defined('DUDLEWEBS_LICENSE_API_BASE') ? (string) DUDLEWEBS_LICENSE_API_BASE : $default_api_base;
	$api_base         = untrailingslashit((string) apply_filters('dudlewebs_license_api_base', $api_base));

	$license_manager = new DW_License_Manager(
		array(
			'api_base'       => $api_base,
			'plugin_file'    => DWLU_PLUGIN_FILE,
			'plugin_slug'    => DWLU_PLUGIN_SLUG,
			'plugin_version' => DWLU_PLUGIN_VERSION,
		)
	);

	new DW_Plugin_Updater(
		array(
			'plugin_file'    => DWLU_PLUGIN_FILE,
			'plugin_slug'    => DWLU_PLUGIN_SLUG,
			'plugin_version' => DWLU_PLUGIN_VERSION,
			'api_base'       => $api_base,
		),
		$license_manager
	);

	if (is_admin()) {
		new DW_License_Admin($license_manager);
	}
}

add_action('plugins_loaded', 'dwlu_bootstrap');

register_activation_hook(
	DWLU_PLUGIN_FILE,
	static function () {
		if (false === get_option(DW_License_Manager::OPTION_NAME, false)) {
			add_option(DW_License_Manager::OPTION_NAME, DW_License_Manager::default_state(), '', false);
		}
	}
);
