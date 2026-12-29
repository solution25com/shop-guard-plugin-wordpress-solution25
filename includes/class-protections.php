<?php
/**
 * Site protections beyond login security: firewall, configuration lock,
 * activity log, scans, leaked passwords, alerts, login sessions, alerts for
 * site-critical changes and the admin network allowlist.
 *
 * @package guard25
 */

namespace guard25;

use guard25\Cloud\Cloud;

defined( 'ABSPATH' ) || exit;

/**
 * Wires the site protections to WordPress.
 */
final class Protections {

	/**
	 * Single instance.
	 *
	 * @var Protections|null
	 */
	private static $instance = null;

	/**
	 * Returns the single instance.
	 *
	 * @return Protections
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Registers hooks. Runs once, from Plugin::boot().
	 *
	 * The firewall, the configuration lock, the activity log, the weak
	 * password check and the account notices run on the site and are free.
	 * The leaked password check, the malware and security scans, email
	 * alerts and the activity history run on guard25 cloud and need a plan
	 * that includes them (Cloud::has()).
	 *
	 * @return void
	 */
	public function boot() {
		( new Site_Audit() )->register();
		( new Notifications() )->register();
		( new Config_Lock() )->register();
		Scan\Scanner::register();
		Firewall::register();
		( new Sessions() )->register();
		( new Critical_Changes() )->register();
		( new Admin_Allowlist() )->register();

		$leaked = Cloud::has( 'leaked_passwords' );
		if ( $leaked ) {
			$leaked_passwords = new Leaked_Passwords();
			$leaked_passwords->register();
			( new Password_Lock( $leaked_passwords ) )->register();
		}

		// The firewall before WordPress reads the IP reputation feed from its config: rewrite it when the license changes.
		add_action( 'guard25_license_changed', array( Firewall::class, 'refresh' ) );
		add_action( Plugin::CRON_CLEANUP, array( $this, 'daily_cleanup' ) );

		add_filter( 'guard25_event_types', array( $this, 'event_types' ) );
		add_filter( 'guard25_refused_login_codes', array( $this, 'refused_login_codes' ) );
		add_filter( 'guard25_privacy_policy_content', array( $this, 'privacy_policy_content' ) );
		add_filter( 'guard25_telemetry_counts', array( $this, 'telemetry_counts' ) );
		add_filter( 'guard25_protections_on', array( $this, 'protections_on' ) );
		add_filter( 'guard25_security_report_metrics', array( $this, 'security_report_metrics' ) );
		add_filter( 'guard25_refuse_license_change', array( $this, 'refuse_license_change' ), 10, 2 );

		if ( is_admin() ) {
			( new Admin\Protections_Admin() )->register();
			( new Admin\Scan_Page() )->register();
			( new Admin\Sessions_Section() )->register();
			( new Admin\Scripts_Page() )->register();
			if ( $leaked ) {
				( new Admin\Password_Alert() )->register();
			}
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$scan = new CLI\Scan_Command();
			\WP_CLI::add_command( 'guard25 scan', array( $scan, 'scan' ) );
			\WP_CLI::add_command( 'guard25 findings', array( $scan, 'findings' ) );
			$lock = new CLI\Lock_Command();
			\WP_CLI::add_command( 'guard25 unlock', array( $lock, 'unlock' ) );
			\WP_CLI::add_command( 'guard25 lock', array( $lock, 'lock' ) );
			\WP_CLI::add_command( 'guard25 firewall', CLI\Firewall_Command::class );
			\WP_CLI::add_command( 'guard25 admin-networks', CLI\Admin_Networks_Command::class );
		}
	}

	/**
	 * Removes scan findings that were fixed more than 90 days ago.
	 *
	 * @return void
	 */
	public function daily_cleanup() {
		global $wpdb;
		$findings = Scan\Findings::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$findings} WHERE status = %s AND resolved_gmt < %s", Scan\Findings::FIXED, gmdate( 'Y-m-d H:i:s', time() - 90 * DAY_IN_SECONDS ) ) );
	}

	/**
	 * Labels of the events of the site protections.
	 *
	 * @param array<string, string> $types Label by event type.
	 * @return array<string, string>
	 */
	public function event_types( $types ) {
		return (array) $types + array(
			'leaked_password_login'    => __( 'Leaked password in use', 'guard25' ),
			'leaked_password_rejected' => __( 'Leaked password rejected', 'guard25' ),
			'leaked_password_changed'  => __( 'Leaked password replaced', 'guard25' ),
			'leaked_check_failed'      => __( 'Leaked password check unavailable', 'guard25' ),
			'plugin_installed'         => __( 'Plugin or theme installed or updated', 'guard25' ),
			'plugin_activated'         => __( 'Plugin activated', 'guard25' ),
			'plugin_deactivated'       => __( 'Plugin deactivated', 'guard25' ),
			'plugin_deleted'           => __( 'Plugin deleted', 'guard25' ),
			'theme_switched'           => __( 'Theme switched', 'guard25' ),
			'admin_created'            => __( 'Administrator created', 'guard25' ),
			'role_changed'             => __( 'User role changed', 'guard25' ),
			'password_changed'         => __( 'Password changed', 'guard25' ),
			'core_option_changed'      => __( 'WordPress setting changed', 'guard25' ),
			'new_ip_login'             => __( 'Login from a new IP address', 'guard25' ),
			'scan_finding'             => __( 'Scan found a problem', 'guard25' ),
			'scan_finished'            => __( 'Scan finished', 'guard25' ),
			'firewall_blocked'         => __( 'Blocked before WordPress', 'guard25' ),
			'firewall_changed'         => __( 'Firewall switched on or off', 'guard25' ),
			'lock_blocked'             => __( 'Locked change refused', 'guard25' ),
			'lock_changed'             => __( 'Configuration unlocked or locked', 'guard25' ),
			'session_ended'            => __( 'Login session ended', 'guard25' ),
			'admin_network_blocked'    => __( 'Admin access from outside the admin networks', 'guard25' ),
			'payment_gateway_changed'  => __( 'Payment method changed', 'guard25' ),
			'store_email_changed'      => __( 'Store email setting changed', 'guard25' ),
			'file_edited'              => __( 'File saved in the file editor', 'guard25' ),
			'code_added'               => __( 'Executable code added', 'guard25' ),
			'virtual_patch_blocked'    => __( 'Attack stopped by a virtual patch', 'guard25' ),
			'virtual_patch_error'      => __( 'Virtual patch skipped', 'guard25' ),
			'alert_channels_changed'   => __( 'Alert channels changed', 'guard25' ),
			'scripts_approved'         => __( 'Scripts approved', 'guard25' ),
			'scripts_unapproved'       => __( 'Script approval removed', 'guard25' ),
		);
	}

	/**
	 * A login of a locked account (leaked password) had the right password:
	 * it is no guessing attempt.
	 *
	 * @param string[] $codes Error codes.
	 * @return string[]
	 */
	public function refused_login_codes( $codes ) {
		$codes   = (array) $codes;
		$codes[] = Password_Lock::ERROR_CODE;
		return $codes;
	}

	/**
	 * Privacy policy text about the leaked password check.
	 *
	 * @param string $content Paragraphs.
	 * @return string
	 */
	public function privacy_policy_content( $content ) {
		if ( Leaked_Passwords::is_enabled() ) {
			$content .= '<p>' . esc_html__( 'When you log in, register, or change or reset your password, we check whether the password has appeared in a known data breach, using the guard25 cloud service of Solution25. Only the first five characters of a one-way hash (SHA-1) of the password are sent; the password itself, your username and your email address are never sent.', 'guard25' ) . '</p>';
		}
		if ( Cloud::has( 'script_monitoring' ) ) {
			$content .= '<p>' . esc_html__( 'To detect card skimmers, the addresses of the scripts on our home, cart, checkout, account and login pages and fingerprints of their inline scripts are sent to the guard25 cloud service of Solution25. No visitor or customer data is sent.', 'guard25' ) . '</p>';
		}
		return $content;
	}

	/**
	 * Open scan findings for the hourly check-in.
	 *
	 * @param array<string, int> $counts Counts.
	 * @return array<string, int>
	 */
	public function telemetry_counts( $counts ) {
		if ( Scan\Scanner::available() ) {
			$counts['open_findings'] = max( 0, (int) Scan\Findings::counts()['total'] );
		}
		return $counts;
	}

	/**
	 * Which site protections are switched on, for the hourly check-in.
	 *
	 * @param array<string, bool> $on Protections.
	 * @return array<string, bool>
	 */
	public function protections_on( $on ) {
		return (array) $on + array(
			'leaked_passwords' => Leaked_Passwords::is_enabled(),
			'activity_log'     => true,
			'malware_scan'     => Cloud::has( 'malware_scan' ) && (bool) Settings::get( 'scan_auto' ),
			'security_scan'    => Cloud::has( 'security_scan' ),
			'firewall'         => Firewall::is_active(),
			'email_alerts'     => Cloud::has( 'email_alerts' ),
			'config_lock'      => Config_Lock::is_locked(),
			'cloud_check'      => Cloud::has( 'cloud_check' ),
		);
	}

	/**
	 * Scan and leaked password figures for the daily security report.
	 *
	 * @param array<string, int> $metrics Figures.
	 * @return array<string, int>
	 */
	public function security_report_metrics( $metrics ) {
		global $wpdb;
		$metrics = (array) $metrics;

		if ( Scan\Scanner::available() ) {
			$counts = Scan\Findings::counts();
			foreach ( array( 'critical', 'high', 'medium' ) as $severity ) {
				$metrics[ 'open_findings_' . $severity ] = (int) $counts[ $severity ];
			}
			$last = Scan\Scanner::last();
			if ( $last && ! empty( $last['finished'] ) ) {
				$metrics['scan_age_hours'] = (int) floor( max( 0, time() - (int) $last['finished'] ) / HOUR_IN_SECONDS );
				if ( Cloud::has( 'security_scan' ) ) {
					$table = Scan\Findings::table();
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name; values are prepared.
					$metrics['weak_passwords'] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE status = %s AND check_id = %s", Scan\Findings::OPEN, 'passwords' ) );
				}
			}
		}

		if ( Leaked_Passwords::is_enabled() ) {
			$metrics['leaked_passwords'] = (int) Leaked_Passwords::flagged_users( 1 )['total'];
		}
		return $metrics;
	}

	/**
	 * Refuses license and connection changes while the configuration is locked.
	 *
	 * @param string $refused Message so far; empty allows the change.
	 * @param string $what    What was attempted.
	 * @return string
	 */
	public function refuse_license_change( $refused, $what ) {
		if ( '' !== (string) $refused || ! Config_Lock::is_locked() ) {
			return (string) $refused;
		}
		Event_Log::log(
			'lock_blocked',
			Event_Log::CRITICAL,
			/* translators: %s: what was attempted. */
			sprintf( __( 'Refused while the configuration is locked: %s.', 'guard25' ), $what )
		);
		return Config_Lock::message();
	}
}
