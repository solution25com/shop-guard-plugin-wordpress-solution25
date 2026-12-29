<?php
/**
 * Security event log stored in a custom table.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Event log.
 */
final class Event_Log {

	const INFO     = 'info';
	const LOW      = 'low';
	const MEDIUM   = 'medium';
	const HIGH     = 'high';
	const CRITICAL = 'critical';

	/**
	 * Table name for the current site.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'guard25_events';
	}

	/**
	 * Severity labels, lowest first.
	 *
	 * @return array<string, string>
	 */
	public static function severities() {
		return array(
			self::INFO     => __( 'Info', 'guard25' ),
			self::LOW      => __( 'Low', 'guard25' ),
			self::MEDIUM   => __( 'Medium', 'guard25' ),
			self::HIGH     => __( 'High', 'guard25' ),
			self::CRITICAL => __( 'Critical', 'guard25' ),
		);
	}

	/**
	 * Event type labels.
	 *
	 * @return array<string, string>
	 */
	public static function event_types() {
		$types = array(
			'login_success'           => __( 'Login', 'guard25' ),
			'login_failed'            => __( 'Failed login', 'guard25' ),
			'ip_blocked'              => __( 'IP blocked automatically', 'guard25' ),
			'ip_blocked_manual'       => __( 'IP blocked manually', 'guard25' ),
			'ip_unblocked'            => __( 'IP unblocked', 'guard25' ),
			'settings_changed'        => __( 'Settings changed', 'guard25' ),
			'twofa_enabled'           => __( 'Two-factor turned on', 'guard25' ),
			'twofa_disabled'          => __( 'Two-factor turned off', 'guard25' ),
			'twofa_reset'             => __( 'Two-factor removed by admin', 'guard25' ),
			'twofa_failed'            => __( 'Wrong two-factor code', 'guard25' ),
			'twofa_paused'            => __( 'Two-factor logins paused', 'guard25' ),
			'twofa_recovery_used'     => __( 'Recovery code used', 'guard25' ),
			'twofa_codes_regenerated' => __( 'New recovery codes', 'guard25' ),
			'twofa_refused'           => __( 'Password login refused (two-factor)', 'guard25' ),
			'twofa_session_ended'     => __( 'Unverified session logged out', 'guard25' ),
			'cloud_connected'         => __( 'License installed', 'guard25' ),
			'cloud_disconnected'      => __( 'License disconnected', 'guard25' ),
			'license_replaced'        => __( 'License replaced', 'guard25' ),
			'license_status_changed'  => __( 'License status changed', 'guard25' ),
			'vulnerability_found'     => __( 'Vulnerable plugin, theme or core', 'guard25' ),
			'cloud_service_failed'    => __( 'guard25 cloud service unavailable', 'guard25' ),
			'offsite_event_refused'   => __( 'Event refused by guard25 cloud', 'guard25' ),
		);

		/**
		 * Filters the event type labels. Add-ons add the events they log.
		 *
		 * @param array<string, string> $types Label by event type.
		 */
		return (array) apply_filters( 'guard25_event_types', $types );
	}

	/**
	 * Writes an event.
	 *
	 * @param string $type     Event type key.
	 * @param string $severity One of the severity constants.
	 * @param string $message  Human-readable message.
	 * @param array  $args     {
	 *     Optional.
	 *
	 *     @type int    $user_id  User ID. Defaults to the current user.
	 *     @type string $username Username. Defaults to the user's login.
	 *     @type string $ip       IP address. Defaults to the visitor IP.
	 *     @type array  $context  Extra data, stored as JSON.
	 * }
	 * @return int|false Event ID, or false on failure.
	 */
	public static function log( $type, $severity, $message, $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'user_id'  => get_current_user_id(),
				'username' => '',
				'ip'       => Request::client_ip(),
				'context'  => array(),
			)
		);

		if ( '' === $args['username'] && $args['user_id'] ) {
			$user             = get_userdata( (int) $args['user_id'] );
			$args['username'] = $user ? $user->user_login : '';
		}

		$context = (array) $args['context'];
		if ( Request::is_cli() ) {
			$context['source'] = 'wp-cli';
			if ( '' === $args['username'] ) {
				$args['username'] = 'WP-CLI';
			}
		} elseif ( ! isset( $context['user_agent'] ) ) {
			$context['user_agent'] = Request::user_agent();
		}

		if ( ! array_key_exists( $severity, self::severities() ) ) {
			$severity = self::INFO;
		}

		$row     = array(
			'event_type'     => substr( sanitize_key( $type ), 0, 64 ),
			'severity'       => $severity,
			'user_id'        => (int) $args['user_id'],
			'username'       => substr( (string) $args['username'], 0, 60 ),
			'ip'             => (string) $args['ip'],
			'message'        => (string) $message,
			'context'        => wp_json_encode( $context ),
			'created_at_gmt' => gmdate( 'Y-m-d H:i:s' ),
		);
		$formats = array( '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' );
		$offsite = Installer::has_offsite_column() ? Cloud\Offsite_Log::flag_for( (string) $type, $context ) : Cloud\Offsite_Log::NONE;

		$inserted = false;
		if ( Cloud\Offsite_Log::NONE !== $offsite ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$inserted = $wpdb->insert( self::table(), $row + array( 'offsite' => $offsite ), array_merge( $formats, array( '%d' ) ) );
		}
		if ( false === $inserted ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$inserted = $wpdb->insert( self::table(), $row, $formats );
		}

		if ( false === $inserted ) {
			return false;
		}

		$event_id = (int) $wpdb->insert_id;

		/**
		 * Fires after a security event was logged.
		 *
		 * @param int    $event_id Event ID.
		 * @param string $type     Event type.
		 * @param string $severity Severity.
		 * @param string $message  Message.
		 * @param array  $args     User, IP and context data.
		 */
		do_action( 'guard25_event_logged', $event_id, $type, $severity, $message, $args );

		return $event_id;
	}

	/**
	 * Queries events for the activity log screen.
	 *
	 * @param array $args Filters: severity, event_type, ip, search, orderby, order, per_page, page.
	 * @return array{items: object[], total: int}
	 */
	public static function query( $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'severity'   => '',
				'event_type' => '',
				'ip'         => '',
				'search'     => '',
				'orderby'    => 'created_at_gmt',
				'order'      => 'DESC',
				'per_page'   => 50,
				'page'       => 1,
			)
		);

		$where  = array( '1=1' );
		$params = array();

		if ( '' !== $args['severity'] ) {
			$where[]  = 'severity = %s';
			$params[] = $args['severity'];
		}
		if ( '' !== $args['event_type'] ) {
			$where[]  = 'event_type = %s';
			$params[] = $args['event_type'];
		}
		if ( '' !== $args['ip'] ) {
			$where[]  = 'ip = %s';
			$params[] = $args['ip'];
		}
		if ( '' !== $args['search'] ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(message LIKE %s OR username LIKE %s OR ip LIKE %s)';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}

		$orderby  = in_array( $args['orderby'], array( 'created_at_gmt', 'severity', 'event_type', 'ip', 'username' ), true ) ? $args['orderby'] : 'created_at_gmt';
		$order    = 'ASC' === strtoupper( $args['order'] ) ? 'ASC' : 'DESC';
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = ( max( 1, (int) $args['page'] ) - 1 ) * $per_page;
		$table    = self::table();
		$where    = implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE is built from placeholders only; table name and ORDER BY are whitelisted above; values are prepared.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE {$where}", array_merge( array( $table ), $params ) ) );

		$items = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE {$where} ORDER BY {$orderby} {$order}, id {$order} LIMIT %d OFFSET %d",
				array_merge( $params, array( $per_page, $offset ) )
			)
		);
		// phpcs:enable

		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Counts events of one type in the last N seconds.
	 *
	 * @param string $type    Event type.
	 * @param int    $seconds Period.
	 * @return int
	 */
	public static function count_recent( $type, $seconds ) {
		global $wpdb;
		$table = self::table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_type = %s AND created_at_gmt >= %s", $type, gmdate( 'Y-m-d H:i:s', time() - (int) $seconds ) ) );
	}

	/**
	 * Deletes events older than N days.
	 *
	 * @param int $days Retention in days.
	 * @return int Rows deleted.
	 */
	public static function purge_older_than( $days ) {
		global $wpdb;
		$table = self::table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at_gmt < %s", gmdate( 'Y-m-d H:i:s', time() - max( 1, (int) $days ) * DAY_IN_SECONDS ) ) );
	}
}
