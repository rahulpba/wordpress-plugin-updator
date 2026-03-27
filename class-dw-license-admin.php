<?php
/**
 * Admin UI for license management.
 *
 * @package DudleWebsLicenseUpdator
 */

if (! defined('ABSPATH')) {
	exit;
}

/**
 * Class DW_License_Admin
 */
class DW_License_Admin {
	/**
	 * Nonce action for settings updates.
	 */
	public const NONCE_ACTION = 'dwlu_license_settings_action';

	/**
	 * License manager.
	 *
	 * @var DW_License_Manager
	 */
	private $license_manager;

	/**
	 * Constructor.
	 *
	 * @param DW_License_Manager $license_manager License manager.
	 */
	public function __construct(DW_License_Manager $license_manager) {
		$this->license_manager = $license_manager;

		add_action('admin_menu', array($this, 'register_page'));
		add_action('admin_init', array($this, 'handle_actions'));
		add_action('admin_notices', array($this, 'render_notice'));
	}

	/**
	 * Register license settings page under Plugins.
	 *
	 * @return void
	 */
	public function register_page() {
		add_plugins_page(
			__('DudleWebs License', 'dudlewebs-license-updator'),
			__('DudleWebs License', 'dudlewebs-license-updator'),
			'manage_options',
			'dwlu-license',
			array($this, 'render_page')
		);
	}

	/**
	 * Handle activate/deactivate/save actions.
	 *
	 * @return void
	 */
	public function handle_actions() {
		if (! is_admin()) {
			return;
		}

		if (! isset($_POST['dwlu_action'])) {
			return;
		}

		if (! current_user_can('manage_options')) {
			wp_die(esc_html__('You are not allowed to manage licenses.', 'dudlewebs-license-updator'));
		}

		check_admin_referer(self::NONCE_ACTION, 'dwlu_nonce');

		$action = sanitize_key(wp_unslash($_POST['dwlu_action']));
		$key    = isset($_POST['dwlu_license_key']) ? sanitize_text_field(wp_unslash($_POST['dwlu_license_key'])) : '';

		switch ($action) {
			case 'activate':
				$result = $this->license_manager->activate($key);
				$this->redirect_with_notice(is_wp_error($result) ? 'activate_failed' : 'activated');
				break;

			case 'deactivate':
				$result = $this->license_manager->deactivate();
				$this->redirect_with_notice(is_wp_error($result) ? 'deactivate_failed' : 'deactivated');
				break;

			case 'refresh':
				$result = $this->license_manager->check_status(true);
				$this->redirect_with_notice(is_wp_error($result) ? 'refresh_failed' : 'refreshed');
				break;
		}
	}

	/**
	 * Redirect back to settings page with message.
	 *
	 * @param string $notice Notice key.
	 *
	 * @return void
	 */
	private function redirect_with_notice($notice) {
		$url = add_query_arg(
			array(
				'page'        => 'dwlu-license',
				'dwlu_notice' => $notice,
			),
			admin_url('plugins.php')
		);
		wp_safe_redirect($url);
		exit;
	}

	/**
	 * Render admin notice.
	 *
	 * @return void
	 */
	public function render_notice() {
		if (! isset($_GET['dwlu_notice'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- notice rendering only.
			return;
		}

		$notice = sanitize_key(wp_unslash($_GET['dwlu_notice'])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice key.
		$type   = 'notice-info';
		$text   = '';

		switch ($notice) {
			case 'activated':
				$type = 'notice-success';
				$text = __('License activated successfully.', 'dudlewebs-license-updator');
				break;
			case 'activate_failed':
				$type = 'notice-error';
				$text = __('License activation failed. Please verify your key and try again.', 'dudlewebs-license-updator');
				break;
			case 'deactivated':
				$type = 'notice-success';
				$text = __('License deactivated successfully.', 'dudlewebs-license-updator');
				break;
			case 'deactivate_failed':
				$type = 'notice-error';
				$text = __('License deactivation failed.', 'dudlewebs-license-updator');
				break;
			case 'refreshed':
				$type = 'notice-success';
				$text = __('License status refreshed successfully.', 'dudlewebs-license-updator');
				break;
			case 'refresh_failed':
				$type = 'notice-error';
				$text = __('License status refresh failed.', 'dudlewebs-license-updator');
				break;
		}

		if ($text) {
			printf('<div class="notice %1$s is-dismissible"><p>%2$s</p></div>', esc_attr($type), esc_html($text));
		}
	}

	/**
	 * Render settings page.
	 *
	 * @return void
	 */
	public function render_page() {
		if (! current_user_can('manage_options')) {
			wp_die(esc_html__('You are not allowed to view this page.', 'dudlewebs-license-updator'));
		}

		$state       = $this->license_manager->get_state();
		$masked_key  = $this->license_manager->get_masked_license_key();
		$status_raw  = isset($state['status']) ? (string) $state['status'] : 'inactive';
		$status_text = ucfirst($status_raw);
		?>
		<div class="wrap">
			<h1><?php echo esc_html__('DudleWebs License', 'dudlewebs-license-updator'); ?></h1>
			<p><?php echo esc_html__('Configure your license to enable secure update checks.', 'dudlewebs-license-updator'); ?></p>

			<table class="widefat striped" style="max-width: 820px; margin-bottom: 20px;">
				<tbody>
				<tr>
					<td style="width: 220px;"><strong><?php echo esc_html__('Status', 'dudlewebs-license-updator'); ?></strong></td>
					<td><?php echo esc_html($status_text); ?></td>
				</tr>
				<tr>
					<td><strong><?php echo esc_html__('Saved key', 'dudlewebs-license-updator'); ?></strong></td>
					<td><?php echo esc_html($masked_key !== '' ? $masked_key : '—'); ?></td>
				</tr>
				<tr>
					<td><strong><?php echo esc_html__('Last validation', 'dudlewebs-license-updator'); ?></strong></td>
					<td><?php echo esc_html(! empty($state['last_checked']) ? gmdate('Y-m-d H:i:s', (int) $state['last_checked']) . ' UTC' : '—'); ?></td>
				</tr>
				<tr>
					<td><strong><?php echo esc_html__('License expiry', 'dudlewebs-license-updator'); ?></strong></td>
					<td><?php echo esc_html(! empty($state['expires_at']) ? gmdate('Y-m-d H:i:s', (int) $state['expires_at']) . ' UTC' : '—'); ?></td>
				</tr>
				<tr>
					<td><strong><?php echo esc_html__('Last error', 'dudlewebs-license-updator'); ?></strong></td>
					<td><?php echo esc_html(! empty($state['last_error']) ? (string) $state['last_error'] : '—'); ?></td>
				</tr>
				</tbody>
			</table>

			<form method="post" action="" style="display:inline-block; margin-right:10px;">
				<?php wp_nonce_field(self::NONCE_ACTION, 'dwlu_nonce'); ?>
				<input type="hidden" name="dwlu_action" value="activate" />
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">
							<label for="dwlu_license_key"><?php echo esc_html__('License key', 'dudlewebs-license-updator'); ?></label>
						</th>
						<td>
							<input
								name="dwlu_license_key"
								type="text"
								id="dwlu_license_key"
								value=""
								class="regular-text"
								autocomplete="off"
								placeholder="<?php echo esc_attr__('Enter license key', 'dudlewebs-license-updator'); ?>"
							/>
							<p class="description"><?php echo esc_html__('The key is transmitted over HTTPS only and stored with masked UI display.', 'dudlewebs-license-updator'); ?></p>
						</td>
					</tr>
				</table>
				<?php submit_button(__('Activate License', 'dudlewebs-license-updator'), 'primary', 'submit', false); ?>
			</form>

			<form method="post" action="" style="display: inline-block; margin-right: 10px;">
				<?php wp_nonce_field(self::NONCE_ACTION, 'dwlu_nonce'); ?>
				<input type="hidden" name="dwlu_action" value="refresh" />
				<?php submit_button(__('Refresh Status', 'dudlewebs-license-updator'), 'secondary', 'submit', false); ?>
			</form>

			<form method="post" action="" style="display: inline-block;">
				<?php wp_nonce_field(self::NONCE_ACTION, 'dwlu_nonce'); ?>
				<input type="hidden" name="dwlu_action" value="deactivate" />
				<?php submit_button(__('Deactivate License', 'dudlewebs-license-updator'), 'secondary', 'submit', false); ?>
			</form>
		</div>
		<?php
	}
}
