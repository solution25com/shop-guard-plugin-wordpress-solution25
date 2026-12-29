<?php
/**
 * Plugin bootstrap: wires every module to WordPress hooks.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Main plugin class.
 */
final class Plugin {

	/**
	 * Daily housekeeping cron hook.
	 */
	const CRON_CLEANUP = 'guard25_daily_cleanup';

	/**
	 * Single instance.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Returns the single instance.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Registers hooks. Runs once, when the main plugin file loads.
	 *
	 * Everything that runs on the site is free: two-factor login, IP
	 * blocking, the firewall, the configuration lock, the activity log, the
	 * weak password check and account notices. A guard25 license adds the
	 * services that run on guard25 cloud (leaked password check, malware and
	 * security scans, email alerts, activity history, cloud file check,
	 * uptime monitoring, vulnerability alerts, IP reputation, off-site log
	 * and alerts, security reports); each runs only if the plan includes it
	 * (Cloud::has()), and the service checks the plan as well.
	 *
	 * Code that extends guard25 starts on the guard25_loaded action.
	 *
	 * @return void
	 */
	public function boot() {
		add_action( 'plugins_loaded', array( Installer::class, 'maybe_upgrade' ), 5 );
		Cloud\Cloud::register();

		( new IP_Blocker() )->register();
		( new Two_Factor_Login() )->register();
		( new Two_Factor_Lock() )->register();

		add_action( 'init', array( $this, 'schedule_events' ) );
		add_action( self::CRON_CLEANUP, array( $this, 'daily_cleanup' ) );
		add_action( 'update_option_' . Settings::OPTION, array( $this, 'log_settings_change' ), 10, 2 );
		add_action( 'admin_init', array( $this, 'add_privacy_policy_content' ) );

		Protections::instance()->boot();

		if ( is_admin() ) {
			( new Admin\Admin() )->register();
			( new Admin\Two_Factor_Page() )->register();
			( new Admin\License_Page() )->register();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::add_command( 'guard25 ip', CLI\IP_Command::class );
			\WP_CLI::add_command( 'guard25 2fa', CLI\Two_Factor_Command::class );
		}

		/**
		 * Fires once guard25 has registered its hooks.
		 *
		 * @param Plugin $plugin The guard25 plugin.
		 */
		do_action( 'guard25_loaded', $this );
	}

	/**
	 * Makes sure the daily cleanup is scheduled.
	 *
	 * @return void
	 */
	public function schedule_events() {
		if ( ! wp_next_scheduled( self::CRON_CLEANUP ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_CLEANUP );
		}
	}

	/**
	 * Removes old log entries and stale IP records.
	 *
	 * @return void
	 */
	public function daily_cleanup() {
		Event_Log::purge_older_than( (int) Settings::get( 'log_retention_days' ) );
		IP_Blocker::purge_stale( 30 );
	}

	/**
	 * Logs which settings changed, with old and new values.
	 *
	 * @param mixed $old_value Previous option value.
	 * @param mixed $new_value New option value.
	 * @return void
	 */
	public function log_settings_change( $old_value, $new_value ) {
		$old_value = wp_parse_args( is_array( $old_value ) ? $old_value : array(), Settings::defaults() );
		$new_value = wp_parse_args( is_array( $new_value ) ? $new_value : array(), Settings::defaults() );

		$changes = array();
		foreach ( Settings::defaults() as $key => $default ) {
			if ( $old_value[ $key ] !== $new_value[ $key ] ) {
				$changes[ $key ] = array(
					'old' => $old_value[ $key ],
					'new' => $new_value[ $key ],
				);
			}
		}

		if ( ! $changes ) {
			return;
		}

		Event_Log::log(
			'settings_changed',
			Event_Log::MEDIUM,
			sprintf(
				/* translators: %s: comma-separated list of setting keys. */
				__( 'Security settings changed: %s.', 'guard25' ),
				implode( ', ', array_keys( $changes ) )
			),
			array( 'context' => array( 'changes' => $changes ) )
		);
	}

	/**
	 * Suggests privacy policy text, because the plugin stores IP addresses.
	 *
	 * @return void
	 */
	public function add_privacy_policy_content() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		$content = '<p>' . esc_html__( 'To protect this site against attacks, we record the IP address, username and browser user agent of login attempts and other security events. Failed login attempts can lead to your IP address being temporarily blocked.', 'guard25' ) . '</p>'
			. '<p>' . sprintf(
				/* translators: %d: number of days. */
				esc_html__( 'Security log entries are kept for %d days and then deleted automatically.', 'guard25' ),
				(int) Settings::get( 'log_retention_days' )
			) . '</p>';

		if ( Two_Factor::is_enabled() ) {
			$content .= '<p>' . esc_html__( 'If you use two-factor login, we store the secret key of your authenticator app (encrypted) and one-way hashes of your recovery codes. The QR code is created in your browser; no data is sent to other services for two-factor login.', 'guard25' ) . '</p>';
		}

		/**
		 * Filters the suggested privacy policy text (HTML), so add-ons can add theirs.
		 *
		 * @param string $content Paragraphs.
		 */
		$content = (string) apply_filters( 'guard25_privacy_policy_content', $content );

		wp_add_privacy_policy_content( 'guard25', wp_kses_post( $content ) );
	}
}
