<?php
/**
 * Handles secure license communication and local state.
 *
 * @package DudleWebsLicenseUpdator
 */

if (! defined('ABSPATH')) {
	exit;
}

class DW_License_Manager {
	public const OPTION_NAME = 'dwlu_license_state';

	/**
	 * @var string
	 */
	private $api_base;

	/**
	 * @var string
	 */
	private $api_host;

	/**
	 * @var string
	 */
	private $plugin_file;

	/**
	 * @var string
	 */
	private $plugin_basename;

	/**
	 * @var string
	 */
	private $plugin_slug;

	/**
	 * @var string
	 */
	private $plugin_version;

	/**
	 * @param array<string, string> $config Runtime configuration.
	 */
	public function __construct(array $config) {
		$this->api_base       = isset($config['api_base']) ? untrailingslashit((string) $config['api_base']) : '';
		$this->plugin_file    = isset($config['plugin_file']) ? (string) $config['plugin_file'] : '';
		$this->plugin_basename = plugin_basename($this->plugin_file);
		$this->plugin_slug    = isset($config['plugin_slug']) ? sanitize_key((string) $config['plugin_slug']) : '';
		$this->plugin_version = isset($config['plugin_version']) ? (string) $config['plugin_version'] : '0.0.0';
		$this->api_host       = strtolower((string) wp_parse_url($this->api_base, PHP_URL_HOST));
	}

	/**
	 * Default saved state.
	 *
	 * @return array<string, mixed>
	 */
	public static function default_state(): array {
		return array(
			'license_key'      => '',
			'status'           => 'inactive',
			'expires_at'       => 0,
			'last_checked'     => 0,
			'next_check'       => 0,
			'last_error'       => '',
			'download_token'   => '',
			'token_expires_at' => 0,
			'meta'             => array(),
		);
	}

	/**
	 * Read state from options table.
	 *
	 * @return array<string, mixed>
	 */
	public function get_state(): array {
		$stored = get_option(self::OPTION_NAME, array());
		$state  = wp_parse_args(is_array($stored) ? $stored : array(), self::default_state());

		$state['license_key']      = $this->decrypt_license_key((string) $state['license_key']);
		$state['license_key']      = $this->sanitize_license_key((string) $state['license_key']);
		$state['status']           = $this->sanitize_status((string) $state['status']);
		$state['expires_at']       = max(0, (int) $state['expires_at']);
		$state['last_checked']     = max(0, (int) $state['last_checked']);
		$state['next_check']       = max(0, (int) $state['next_check']);
		$state['last_error']       = sanitize_text_field((string) $state['last_error']);
		$state['download_token']   = sanitize_text_field((string) $state['download_token']);
		$state['token_expires_at'] = max(0, (int) $state['token_expires_at']);
		$state['meta']             = is_array($state['meta']) ? $state['meta'] : array();

		return $state;
	}

	/**
	 * Mask license key for UI use.
	 *
	 * @return string
	 */
	public function get_masked_license_key(): string {
		$key = (string) $this->get_state()['license_key'];
		if ($key === '') {
			return '';
		}

		if (strlen($key) <= 8) {
			return str_repeat('*', strlen($key));
		}

		return substr($key, 0, 4) . str_repeat('*', max(4, strlen($key) - 8)) . substr($key, -4);
	}

	/**
	 * @return string
	 */
	public function get_status(): string {
		return (string) $this->get_state()['status'];
	}

	/**
	 * @return bool
	 */
	public function has_license_key(): bool {
		return ((string) $this->get_state()['license_key']) !== '';
	}

	/**
	 * @return bool
	 */
	public function is_active(): bool {
		$state = $this->get_state();
		if ($state['status'] !== 'active') {
			return false;
		}

		if ((string) $state['license_key'] === '') {
			return false;
		}

		if ((int) $state['expires_at'] > 0 && time() >= (int) $state['expires_at']) {
			return false;
		}

		return true;
	}

	/**
	 * Get update metadata. Performs a status refresh when needed.
	 *
	 * @param bool $force Force a fresh remote status call.
	 * @return array<string, mixed>|WP_Error
	 */
	public function get_update_meta(bool $force = false) {
		$status_result = $this->check_status($force);
		if (is_wp_error($status_result)) {
			return $status_result;
		}

		$state = $this->get_state();
		return is_array($state['meta']) ? $state['meta'] : array();
	}

	/**
	 * Activate a license key.
	 *
	 * @param string $license_key License key from admin input.
	 * @return array<string, mixed>|WP_Error
	 */
	public function activate(string $license_key) {
		$license_key = $this->sanitize_license_key($license_key);
		if ($license_key === '') {
			return new WP_Error('dwlu_empty_key', __('License key is required.', 'dudlewebs-license-updator'));
		}

		$result = $this->request(
			'activate',
			array(
				'license_key' => $license_key,
			)
		);

		if (is_wp_error($result)) {
			$this->record_failure($result->get_error_message(), $license_key);
			return $result;
		}

		$state = $this->apply_response_to_state($result, $license_key);
		$this->persist_state($state);
		return $state;
	}

	/**
	 * Deactivate a license key from server and local state.
	 *
	 * @return array<string, mixed>|WP_Error
	 */
	public function deactivate() {
		$state = $this->get_state();
		$key   = (string) $state['license_key'];

		if ($key === '') {
			$this->persist_state(self::default_state());
			return $this->get_state();
		}

		$result = $this->request(
			'deactivate',
			array(
				'license_key' => $key,
			)
		);

		if (is_wp_error($result)) {
			$this->record_failure($result->get_error_message(), $key);
			return $result;
		}

		$this->persist_state(self::default_state());
		return $this->get_state();
	}

	/**
	 * Refresh local license status from remote status endpoint.
	 *
	 * @param bool $force Force a remote call.
	 * @return array<string, mixed>|WP_Error
	 */
	public function check_status(bool $force = false) {
		$state = $this->get_state();
		$key   = (string) $state['license_key'];
		if ($key === '') {
			return new WP_Error('dwlu_no_license', __('No license key configured.', 'dudlewebs-license-updator'));
		}

		if (! $force && ! $this->should_refresh($state)) {
			return $state;
		}

		$result = $this->request(
			'status',
			array(
				'license_key' => $key,
			)
		);

		if (is_wp_error($result)) {
			$this->record_failure($result->get_error_message(), $key);
			return $result;
		}

		$state = $this->apply_response_to_state($result, $key);
		$this->persist_state($state);
		return $state;
	}

	/**
	 * Validate remote URL for package/status requests.
	 *
	 * @param string $url URL to validate.
	 * @return bool
	 */
	public function is_allowed_remote_url(string $url): bool {
		if (! wp_http_validate_url($url)) {
			return false;
		}

		$scheme = (string) wp_parse_url($url, PHP_URL_SCHEME);
		$host   = (string) wp_parse_url($url, PHP_URL_HOST);
		if ($scheme !== 'https' || $host === '' || $this->api_host === '') {
			return false;
		}

		$allowed_hosts = array($this->api_host);
		$allowed_hosts = apply_filters('dudlewebs_license_allowed_hosts', $allowed_hosts, $url);
		$allowed_hosts = array_filter(array_map('strtolower', array_map('strval', is_array($allowed_hosts) ? $allowed_hosts : array())));

		return in_array(strtolower($host), $allowed_hosts, true);
	}

	/**
	 * Download authorization headers for update package calls.
	 *
	 * @return array<string, string>
	 */
	public function get_download_auth_headers(): array {
		$state = $this->get_state();
		$key   = (string) $state['license_key'];
		if ($key === '') {
			return array();
		}

		$headers = array(
			'X-Dudlewebs-License-Key' => $key,
			'X-Dudlewebs-Site'        => home_url('/'),
			'X-Dudlewebs-Plugin'      => $this->plugin_slug,
		);

		$token = (string) $state['download_token'];
		if ($token !== '' && (int) $state['token_expires_at'] > time()) {
			$headers['Authorization'] = 'Bearer ' . $token;
		}

		$ts = (string) time();
		$headers['X-Dudlewebs-Timestamp'] = $ts;

		$request_secret = defined('DUDLEWEBS_LICENSE_REQUEST_SECRET') ? (string) DUDLEWEBS_LICENSE_REQUEST_SECRET : '';
		if ($request_secret !== '') {
			$headers['X-Dudlewebs-Signature'] = hash_hmac(
				'sha256',
				$ts . '|' . home_url('/') . '|' . $this->plugin_slug . '|' . $key,
				$request_secret
			);
		}

		return $headers;
	}

	/**
	 * @param array<string, mixed> $state Current state.
	 * @return bool
	 */
	private function should_refresh(array $state): bool {
		return time() >= (int) $state['next_check'];
	}

	/**
	 * @param array<string, mixed> $state State to persist.
	 * @return void
	 */
	private function persist_state(array $state): void {
		$state['license_key'] = $this->encrypt_license_key((string) $state['license_key']);
		update_option(self::OPTION_NAME, $state, false);
	}

	/**
	 * @param string $message Error detail.
	 * @param string $license_key Optional existing key.
	 * @return void
	 */
	private function record_failure(string $message, string $license_key = ''): void {
		$state                = $this->get_state();
		$state['license_key'] = $license_key !== '' ? $this->sanitize_license_key($license_key) : (string) $state['license_key'];
		$state['last_error']  = sanitize_text_field($message);
		$state['last_checked'] = time();
		$state['next_check']  = time() + (15 * MINUTE_IN_SECONDS);
		$state['status']      = $state['status'] === 'active' ? 'inactive' : $this->sanitize_status((string) $state['status']);

		$this->persist_state($state);
	}

	/**
	 * @param array<string, mixed> $response Remote payload.
	 * @param string               $license_key Current key.
	 * @return array<string, mixed>
	 */
	private function apply_response_to_state(array $response, string $license_key): array {
		$status_data = isset($response['license']) && is_array($response['license']) ? $response['license'] : $response;

		$status = isset($status_data['status']) ? $this->sanitize_status((string) $status_data['status']) : 'inactive';

		$expires_at = 0;
		if (isset($status_data['expires_at'])) {
			$expires_raw = $status_data['expires_at'];
			if (is_numeric($expires_raw)) {
				$expires_at = max(0, (int) $expires_raw);
			} elseif (is_string($expires_raw)) {
				$timestamp = strtotime($expires_raw);
				$expires_at = false === $timestamp ? 0 : max(0, $timestamp);
			}
		}

		$update = isset($response['update']) && is_array($response['update']) ? $response['update'] : array();
		$meta   = $this->sanitize_update_meta($update);

		$download = isset($response['download']) && is_array($response['download']) ? $response['download'] : array();
		$token    = isset($download['token']) ? sanitize_text_field((string) $download['token']) : '';
		$token_exp = isset($download['token_expires_at']) ? (int) $download['token_expires_at'] : 0;
		if ($token_exp <= 0 && isset($download['token_ttl']) && is_numeric($download['token_ttl'])) {
			$token_exp = time() + max(0, (int) $download['token_ttl']);
		}

		$cache_ttl = isset($response['cache_ttl']) && is_numeric($response['cache_ttl']) ? (int) $response['cache_ttl'] : 6 * HOUR_IN_SECONDS;
		$cache_ttl = min(max($cache_ttl, 5 * MINUTE_IN_SECONDS), DAY_IN_SECONDS);

		return array(
			'license_key'      => $this->sanitize_license_key($license_key),
			'status'           => $status,
			'expires_at'       => $expires_at,
			'last_checked'     => time(),
			'next_check'       => time() + $cache_ttl,
			'last_error'       => '',
			'download_token'   => $token,
			'token_expires_at' => max(0, $token_exp),
			'meta'             => $meta,
		);
	}

	/**
	 * @param array<string, mixed> $update Update metadata from server.
	 * @return array<string, mixed>
	 */
	private function sanitize_update_meta(array $update): array {
		$meta = array(
			'latest_version' => isset($update['latest_version']) ? sanitize_text_field((string) $update['latest_version']) : '',
			'package_url'    => isset($update['package_url']) ? esc_url_raw((string) $update['package_url']) : '',
			'requires'       => isset($update['requires']) ? sanitize_text_field((string) $update['requires']) : '',
			'requires_php'   => isset($update['requires_php']) ? sanitize_text_field((string) $update['requires_php']) : '',
			'tested'         => isset($update['tested']) ? sanitize_text_field((string) $update['tested']) : '',
			'changelog'      => isset($update['changelog']) ? wp_kses_post((string) $update['changelog']) : '',
			'homepage'       => isset($update['homepage']) ? esc_url_raw((string) $update['homepage']) : '',
		);

		if (! $this->is_allowed_remote_url((string) $meta['package_url'])) {
			$meta['package_url'] = '';
		}

		return $meta;
	}

	/**
	 * @param string $raw_status Any status string from API.
	 * @return string
	 */
	private function sanitize_status(string $raw_status): string {
		$status  = strtolower(sanitize_key($raw_status));
		$allowed = array('active', 'inactive', 'invalid', 'expired', 'disabled', 'revoked');

		return in_array($status, $allowed, true) ? $status : 'inactive';
	}

	/**
	 * @param string $license_key Raw key.
	 * @return string
	 */
	private function sanitize_license_key(string $license_key): string {
		$license_key = sanitize_text_field(trim($license_key));
		return (string) preg_replace('/[^A-Za-z0-9._-]/', '', $license_key);
	}

	/**
	 * @param string               $endpoint status|activate|deactivate
	 * @param array<string, mixed> $payload Endpoint payload.
	 * @return array<string, mixed>|WP_Error
	 */
	private function request(string $endpoint, array $payload) {
		$allowed = array('status', 'activate', 'deactivate');
		if (! in_array($endpoint, $allowed, true)) {
			return new WP_Error('dwlu_invalid_endpoint', __('Invalid license endpoint.', 'dudlewebs-license-updator'));
		}

		$url = $this->api_base . '/' . $endpoint;
		if (! $this->is_allowed_remote_url($url)) {
			return new WP_Error('dwlu_invalid_url', __('License API URL must use HTTPS and an allowed host.', 'dudlewebs-license-updator'));
		}

		$request_payload = array_merge(
			$this->base_payload(),
			$payload
		);

		$body = wp_json_encode($request_payload);
		if (! is_string($body)) {
			return new WP_Error('dwlu_encode_error', __('Failed to encode API payload.', 'dudlewebs-license-updator'));
		}

		$request_headers = array(
			'Accept'                => 'application/json',
			'Content-Type'          => 'application/json; charset=utf-8',
			'User-Agent'            => 'DWLU/' . $this->plugin_version . '; ' . home_url('/'),
			'X-Dudlewebs-Timestamp' => (string) time(),
			'X-Dudlewebs-Nonce'     => wp_generate_uuid4(),
		);

		$request_signature = $this->generate_request_signature($body);
		if ($request_signature !== '') {
			$request_headers['X-Dudlewebs-Signature'] = $request_signature;
		}

		$response = wp_remote_post(
			$url,
			array(
				'method'      => 'POST',
				'timeout'     => 20,
				'redirection' => 0,
				'sslverify'   => true,
				'headers'     => $request_headers,
				'body'        => $body,
			)
		);

		if (is_wp_error($response)) {
			return new WP_Error('dwlu_http_error', $response->get_error_message());
		}

		$code = (int) wp_remote_retrieve_response_code($response);
		$raw  = (string) wp_remote_retrieve_body($response);

		if (! $this->verify_response_signature($response, $raw)) {
			return new WP_Error('dwlu_signature_failed', __('Response signature validation failed.', 'dudlewebs-license-updator'));
		}

		if ($code < 200 || $code >= 300) {
			$message = __('License API rejected request.', 'dudlewebs-license-updator');
			$data    = json_decode($raw, true);
			if (is_array($data) && isset($data['message'])) {
				$message = sanitize_text_field((string) $data['message']);
			}
			return new WP_Error('dwlu_http_status_' . $code, $message);
		}

		$decoded = json_decode($raw, true);
		if (! is_array($decoded)) {
			return new WP_Error('dwlu_invalid_json', __('Invalid JSON response from license API.', 'dudlewebs-license-updator'));
		}

		return $decoded;
	}

	/**
	 * Verify body HMAC using optional shared secret.
	 *
	 * If DUDLEWEBS_LICENSE_RESPONSE_SECRET is not defined, signature validation is skipped.
	 *
	 * @param array<string, mixed> $response HTTP response.
	 * @param string               $body_raw Raw body.
	 * @return bool
	 */
	private function verify_response_signature(array $response, string $body_raw): bool {
		$secret = defined('DUDLEWEBS_LICENSE_RESPONSE_SECRET') ? (string) DUDLEWEBS_LICENSE_RESPONSE_SECRET : '';
		if ($secret === '') {
			return true;
		}

		$ts_header = (string) wp_remote_retrieve_header($response, 'x-dudlewebs-timestamp');
		$v2_sig    = (string) wp_remote_retrieve_header($response, 'x-dudlewebs-signature-v2');
		if ($ts_header !== '' && $v2_sig !== '') {
			$ts = (int) $ts_header;
			if ($ts <= 0 || abs(time() - $ts) > 300) {
				return false;
			}
			$expected_v2 = hash_hmac('sha256', $ts_header . '.' . $body_raw, $secret);
			return hash_equals($expected_v2, trim($v2_sig));
		}

		$provided_signature = (string) wp_remote_retrieve_header($response, 'x-dudlewebs-signature');
		if ($provided_signature === '') {
			return false;
		}

		$expected_signature = hash_hmac('sha256', $body_raw, $secret);
		return hash_equals($expected_signature, trim($provided_signature));
	}

	/**
	 * @return array<string, mixed>
	 */
	private function base_payload(): array {
		return array(
			'plugin_slug'    => $this->plugin_slug,
			'plugin_version' => $this->plugin_version,
			'plugin_file'    => $this->plugin_basename,
			'site_url'       => home_url('/'),
			'admin_email'    => sanitize_email((string) get_option('admin_email')),
			'wp_version'     => (string) get_bloginfo('version'),
			'php_version'    => PHP_VERSION,
		);
	}

	/**
	 * Generate request signature for API hardening.
	 *
	 * @param string $body JSON request body.
	 * @return string
	 */
	private function generate_request_signature(string $body): string {
		$secret = defined('DUDLEWEBS_LICENSE_REQUEST_SECRET') ? (string) DUDLEWEBS_LICENSE_REQUEST_SECRET : '';
		if ($secret === '') {
			return '';
		}

		return hash_hmac('sha256', $body, $secret);
	}

	/**
	 * Encrypt locally stored key where possible.
	 *
	 * @param string $key Plain key.
	 * @return string
	 */
	private function encrypt_license_key(string $key): string {
		$key = $this->sanitize_license_key($key);
		if ($key === '') {
			return '';
		}

		if (! function_exists('openssl_encrypt')) {
			return $key;
		}

		$material = defined('DUDLEWEBS_LICENSE_LOCAL_ENCRYPTION_KEY') ? (string) DUDLEWEBS_LICENSE_LOCAL_ENCRYPTION_KEY : wp_salt('auth') . $this->plugin_basename;
		if ($material === '') {
			return $key;
		}

		$enc_key = hash('sha256', $material, true);
		try {
			$iv = random_bytes(12);
		} catch (Exception $exception) {
			return $key;
		}
		$tag     = '';
		$cipher  = openssl_encrypt($key, 'aes-256-gcm', $enc_key, OPENSSL_RAW_DATA, $iv, $tag);
		if (! is_string($cipher) || $cipher === '' || $tag === '') {
			return $key;
		}

		return 'encv1:' . base64_encode($iv . $tag . $cipher);
	}

	/**
	 * Decrypt key from stored option.
	 *
	 * @param string $stored Stored key.
	 * @return string
	 */
	private function decrypt_license_key(string $stored): string {
		if ($stored === '') {
			return '';
		}

		if (strpos($stored, 'encv1:') !== 0) {
			return $stored;
		}

		if (! function_exists('openssl_decrypt')) {
			return '';
		}

		$raw = base64_decode(substr($stored, 6), true);
		if (! is_string($raw) || strlen($raw) < 29) {
			return '';
		}

		$iv     = substr($raw, 0, 12);
		$tag    = substr($raw, 12, 16);
		$cipher = substr($raw, 28);

		$material = defined('DUDLEWEBS_LICENSE_LOCAL_ENCRYPTION_KEY') ? (string) DUDLEWEBS_LICENSE_LOCAL_ENCRYPTION_KEY : wp_salt('auth') . $this->plugin_basename;
		if ($material === '') {
			return '';
		}

		$enc_key = hash('sha256', $material, true);
		$plain   = openssl_decrypt($cipher, 'aes-256-gcm', $enc_key, OPENSSL_RAW_DATA, $iv, $tag);
		return is_string($plain) ? $plain : '';
	}
}
