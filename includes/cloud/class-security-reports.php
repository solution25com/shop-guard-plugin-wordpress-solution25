<?php
/**
 * Security reports: once a day the site sends its figures of
 * the day to the license service (POST /v1/reports/snapshot), which emails
 * a weekly report to the site's alert recipients. Only counts, no personal
 * data; a figure guard25 cannot work out on this site is left out.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;
use guard25\Two_Factor;

defined( 'ABSPATH' ) || exit;

/**
 * Daily figures for the security report.
 */
final class Security_Reports {

	/**
	 * Daily cron hook.
	 */
	const CRON = 'guard25_security_report';

	/**
	 * Option with the last figures sent (not autoloaded).
	 */
	const OPTION = 'guard25_security_report';

	/**
	 * Highest figure the service takes.
	 */
	const MAX = 1000000000;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON, array( self::class, 'send' ) );
	}

	/**
	 * Sends today's figures (cron). A failure is tried again an hour later.
	 *
	 * @return void
	 */
	public static function send() {
		if ( ! Cloud::is_licensed() || ! Cloud::has( 'security_reports' ) ) {
			return;
		}
		$metrics = self::metrics();
		if ( ! $metrics ) {
			return;
		}
		$day      = wp_date( 'Y-m-d' );
		$response = Services::call(
			'security_reports',
			'/v1/reports/snapshot',
			array(
				'day'     => $day,
				'metrics' => $metrics,
			)
		);
		if ( ! in_array( $response['status'], array( 200, 204 ), true ) ) {
			Services::failed( 'security_reports', $response );
			if ( Cloud::has( 'security_reports' ) ) {
				Services::retry_later( self::CRON );
			}
			return;
		}
		Services::succeeded( 'security_reports' );
		update_option(
			self::OPTION,
			array(
				'day'     => $day,
				'sent_at' => time(),
				'metrics' => $metrics,
			),
			false
		);
	}

	/**
	 * The figures of the day, as the service names them.
	 *
	 * @return array<string, int>
	 */
	public static function metrics() {
		$metrics = array();

		// Failed logins are counted by IP blocking.
		if ( Cloud::has( 'ip_blocking' ) ) {
			$failed     = Event_Log::count_recent( 'login_failed', DAY_IN_SECONDS );
			$storefront = self::storefront_failures();
			if ( class_exists( 'WooCommerce' ) ) {
				$metrics['failed_customer_logins'] = $storefront;
			}
			$metrics['failed_admin_logins'] = max( 0, $failed - $storefront );
			$metrics['blocked_ips']         = Event_Log::count_recent( 'ip_blocked', DAY_IN_SECONDS ) + Event_Log::count_recent( 'ip_blocked_manual', DAY_IN_SECONDS );
		}

		$admins            = self::admin_ids();
		$metrics['admins'] = count( $admins );
		if ( Two_Factor::is_enabled() ) {
			$without = 0;
			foreach ( $admins as $admin_id ) {
				if ( ! Two_Factor::is_active_for( $admin_id ) ) {
					++$without;
				}
			}
			$metrics['admins_without_2fa'] = $without;
		}

		/**
		 * Filters the figures of the day. Add-ons add their own, such as open
		 * scan findings and leaked passwords.
		 *
		 * @param array<string, int> $metrics Figures, as the service names them.
		 */
		$metrics = (array) apply_filters( 'guard25_security_report_metrics', $metrics );

		foreach ( $metrics as $key => $value ) {
			$metrics[ $key ] = min( self::MAX, max( 0, (int) $value ) );
		}
		return $metrics;
	}

	/**
	 * Failed logins of the last 24 hours on the WooCommerce login form.
	 *
	 * @return int
	 */
	private static function storefront_failures() {
		global $wpdb;
		$table = Event_Log::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name; values are prepared.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_type = %s AND created_at_gmt >= %s AND context LIKE %s", 'login_failed', gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ), '%' . $wpdb->esc_like( '"channel":"storefront"' ) . '%' ) );
	}

	/**
	 * IDs of the administrators.
	 *
	 * @return int[]
	 */
	private static function admin_ids() {
		$ids = get_users(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
				'number' => 5000,
			)
		);
		return array_map( 'intval', (array) $ids );
	}
}
