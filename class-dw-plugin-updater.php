<?php
/**
 * Plugin updater with license gating and hardened validation.
 *
 * @package DudleWebsLicenseUpdator
 */

if (! defined('ABSPATH')) {
	exit;
}

/**
 * Handles WordPress update checks for the plugin.
 */
class DW_Plugin_Updater {
	/**
	 * Version check cache key.
	 */
	private const VERSION_CACHE_TRANSIENT = 'dwlu_update_payload';

	/**
	 * Minimum interval between remote checks in seconds.
	 */
	private const REMOTE_CHECK_TTL = 1800;

	/**
	 * Updater arguments.
	 *
	 * @var array<string, string>
	 */
	private $args;

	/**
	 * License manager instance.
	 *
	 * @var DW_License_Manager
	 */
	private $license_manager;

	/**
	 * Constructor.
	 *
	 * @param array<string, string> $args           Updater args.
	 * @param DW_License_Manager    $license_manager License manager.
	 */
	public function __construct(array $args, DW_License_Manager $license_manager) {
		$defaults = array(
			'plugin_file'    => '',
			'plugin_slug'    => '',
			'plugin_version' => '',
		);

		$this->args            = wp_parse_args($args, $defaults);
		$this->license_manager = $license_manager;

		add_filter('pre_set_site_transient_update_plugins', array($this, 'inject_update_info'));
		add_filter('plugins_api', array($this, 'plugins_api'), 20, 3);
		add_filter('upgrader_pre_download', array($this, 'authorize_package_download'), 10, 4);
		add_filter('http_request_args', array($this, 'inject_download_request_headers'), 10, 2);
		add_action('upgrader_process_complete', array($this, 'clear_update_cache'), 10, 2);
	}

	/**
	 * Inject update object into plugin transient.
	 *
	 * @param object|false $transient Current transient.
	 *
	 * @return object|false
	 */
	public function inject_update_info($transient) {
		if (! is_object($transient)) {
			return $transient;
		}

		$plugin_basename = plugin_basename($this->args['plugin_file']);

		if (empty($transient->checked) || ! isset($transient->checked[$plugin_basename])) {
			return $transient;
		}

		if (! $this->license_manager->is_active()) {
			return $transient;
		}

		$payload = $this->get_remote_update_payload();
		if (is_wp_error($payload)) {
			return $transient;
		}

		if (
			empty($payload['latest_version']) ||
			empty($payload['package_url']) ||
			version_compare((string) $payload['latest_version'], (string) $this->args['plugin_version'], '<=')
		) {
			return $transient;
		}

		$transient->response[$plugin_basename] = (object) array(
			'slug'        => $this->args['plugin_slug'],
			'plugin'      => $plugin_basename,
			'new_version' => (string) $payload['latest_version'],
			'url'         => ! empty($payload['homepage']) ? esc_url_raw((string) $payload['homepage']) : '',
			'package'     => esc_url_raw((string) $payload['package_url']),
			'requires'    => ! empty($payload['requires']) ? (string) $payload['requires'] : '',
			'requires_php'=> ! empty($payload['requires_php']) ? (string) $payload['requires_php'] : '',
			'tested'      => ! empty($payload['tested']) ? (string) $payload['tested'] : '',
		);

		return $transient;
	}

	/**
	 * Provide plugin info details in update modal.
	 *
	 * @param false|object|array $result Result.
	 * @param string             $action Action.
	 * @param object             $args   Args.
	 *
	 * @return false|object|array
	 */
	public function plugins_api($result, $action, $args) {
		if ('plugin_information' !== $action || empty($args->slug) || $this->args['plugin_slug'] !== $args->slug) {
			return $result;
		}

		if (! $this->license_manager->is_active()) {
			return $result;
		}

		$payload = $this->get_remote_update_payload();
		if (is_wp_error($payload)) {
			return $result;
		}

		return (object) array(
			'name'          => ! empty($payload['name']) ? sanitize_text_field((string) $payload['name']) : 'Plugin',
			'slug'          => $this->args['plugin_slug'],
			'version'       => ! empty($payload['latest_version']) ? sanitize_text_field((string) $payload['latest_version']) : $this->args['plugin_version'],
			'author'        => ! empty($payload['author']) ? wp_kses_post((string) $payload['author']) : '',
			'homepage'      => ! empty($payload['homepage']) ? esc_url_raw((string) $payload['homepage']) : '',
			'requires'      => ! empty($payload['requires']) ? sanitize_text_field((string) $payload['requires']) : '',
			'requires_php'  => ! empty($payload['requires_php']) ? sanitize_text_field((string) $payload['requires_php']) : '',
			'tested'        => ! empty($payload['tested']) ? sanitize_text_field((string) $payload['tested']) : '',
			'sections'      => array(
				'description' => ! empty($payload['description']) ? wp_kses_post((string) $payload['description']) : '',
				'changelog'   => ! empty($payload['changelog']) ? wp_kses_post((string) $payload['changelog']) : '',
			),
			'download_link' => ! empty($payload['package_url']) ? esc_url_raw((string) $payload['package_url']) : '',
		);
	}

	/**
	 * Prevent package download unless URL and token are authorized.
	 *
	 * @param mixed        $reply   Existing reply.
	 * @param string       $package Package URL.
	 * @param WP_Upgrader  $upgrader Upgrader.
	 * @param array<mixed> $hook_extra Hook context.
	 *
	 * @return mixed
	 */
	public function authorize_package_download($reply, $package, $upgrader, $hook_extra) {
		if (! is_string($package) || '' === $package) {
			return $reply;
		}

		$plugin_basename = plugin_basename($this->args['plugin_file']);
		$is_target       = ! empty($hook_extra['plugin']) && $plugin_basename === $hook_extra['plugin'];

		if (! $is_target) {
			return $reply;
		}

		if (! $this->license_manager->is_active()) {
			return new WP_Error('dwlu_license_inactive', __('License is not active. Update blocked.', 'dudlewebs-license-updator'));
		}

		if (! $this->license_manager->is_allowed_remote_url($package)) {
			return new WP_Error('dwlu_invalid_package_host', __('Package host/scheme is not trusted.', 'dudlewebs-license-updator'));
		}

		return $reply;
	}

	/**
	 * Add auth headers to package download requests only.
	 *
	 * @param array<string, mixed> $args Request args.
	 * @param string               $url  Request URL.
	 * @return array<string, mixed>
	 */
	public function inject_download_request_headers($args, $url) {
		if (! is_array($args) || ! is_string($url) || $url === '') {
			return is_array($args) ? $args : array();
		}

		if (! $this->license_manager->is_active() || ! $this->license_manager->is_allowed_remote_url($url)) {
			return $args;
		}

		$cached = get_site_transient(self::VERSION_CACHE_TRANSIENT);
		if (! is_array($cached) || empty($cached['payload']) || ! is_array($cached['payload'])) {
			return $args;
		}

		$package_url = isset($cached['payload']['package_url']) ? (string) $cached['payload']['package_url'] : '';
		if ($package_url === '' || ! hash_equals($package_url, $url)) {
			return $args;
		}

		$headers         = isset($args['headers']) && is_array($args['headers']) ? $args['headers'] : array();
		$args['headers'] = array_merge($headers, $this->license_manager->get_download_auth_headers());
		$args['sslverify'] = true;

		return $args;
	}

	/**
	 * Clears cached update payload.
	 *
	 * @param WP_Upgrader  $upgrader Upgrader.
	 * @param array<mixed> $hook_extra Hook context.
	 *
	 * @return void
	 */
	public function clear_update_cache($upgrader, $hook_extra) {
		if (! is_array($hook_extra) || empty($hook_extra['action']) || 'update' !== $hook_extra['action']) {
			return;
		}

		delete_site_transient(self::VERSION_CACHE_TRANSIENT);
	}

	/**
	 * Return update payload from remote API (cached).
	 *
	 * @param string $license_key License key.
	 *
	 * @return array<string, mixed>|WP_Error
	 */
	private function get_remote_update_payload() {
		$state      = $this->license_manager->get_state();
		$cache_hash = $this->cache_key((string) $state['license_key']);

		$cached = get_site_transient(self::VERSION_CACHE_TRANSIENT);
		if (is_array($cached) && ! empty($cached['payload']) && ! empty($cached['cache_key']) && hash_equals((string) $cached['cache_key'], $cache_hash)) {
			return $cached['payload'];
		}

		$meta = $this->license_manager->get_update_meta(true);
		if (is_wp_error($meta)) {
			return $meta;
		}

		if (! is_array($meta)) {
			return new WP_Error('dwlu_invalid_meta', __('Invalid update metadata response.', 'dudlewebs-license-updator'));
		}

		if (empty($meta['latest_version']) || empty($meta['package_url'])) {
			return new WP_Error('dwlu_meta_incomplete', __('Update metadata is incomplete.', 'dudlewebs-license-updator'));
		}

		set_site_transient(
			self::VERSION_CACHE_TRANSIENT,
			array(
				'cache_key' => $cache_hash,
				'payload'   => $meta,
			),
			self::REMOTE_CHECK_TTL
		);

		return $meta;
	}

	/**
	 * Build cache key for current site + license.
	 *
	 * @param string $license_key License key.
	 *
	 * @return string
	 */
	private function cache_key($license_key) {
		return hash_hmac('sha256', $license_key . '|' . home_url('/'), wp_salt('auth'));
	}
}
