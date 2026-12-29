<?php
/**
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;
use guard25\Installer;
use guard25\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Upload of the activity log.
 */
final class Offsite_Log {

	const CRON = 'guard25_offsite_upload';

	const OPTION = 'guard25_offsite_log';

	const OPTION_GENERATION = 'guard25_offsite_generation';

	const SETTING = 'offsite_log';

	const BATCH = 200;

	const BATCHES_PER_RUN = 5;

	const MAX_BYTES = 524288;

	const NONE    = 0;
	const PENDING = 1;
	const SENT    = 2;
	const FAILED  = 3;

	const MAX_KEYS   = 32;
	const MAX_STRING = 2000;

	const PRIVATE_KEYS = array( 'user_agent' );

	const PROTECTION_SWITCHES = array( 'ip_blocking_enabled', 'leaked_enabled', 'twofa_enabled', 'scan_auto', 'offsite_log' );

	const SENSITIVE_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' );

	/**
	 * @var array<int, string>
	 */
	private static $logins = array();

	/**
	 * @var bool
	 */
	private static $without_log = false;

	/**
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON, array( self::class, 'upload' ) );
		add_action( Cloud::CRON, array( self::class, 'upload' ), 20 );
		if ( self::allowed() ) {
			add_action( 'guard25_event_logged', array( self::class, 'on_event' ), 20, 5 );
		}
	}

	/**
	 * @return bool
	 */
	public static function allowed() {
		return Cloud::has( 'offsite_log' ) || Cloud::has( 'activity_log' );
	}

	/**
	 * @return string
	 */
	public static function feature() {
		return Cloud::has( 'offsite_log' ) ? 'offsite_log' : 'activity_log';
	}

	/**
	 * @return bool
	 */
	public static function is_enabled() {
		return self::allowed() && (bool) Settings::get( self::SETTING );
	}

	/**
	 * @param string               $type
	 * @param array<string, mixed> $context
	 * @return int
	 */
	public static function flag_for( $type, array $context ) {
		if ( ! self::allowed() ) {
			return self::NONE;
		}
		$switch = 'settings_changed' === $type && isset( $context['changes'][ self::SETTING ] ) && is_array( $context['changes'][ self::SETTING ] );
		return $switch || (bool) Settings::get( self::SETTING ) ? self::PENDING : self::NONE;
	}

	/**
	 * @param int    $event_id
	 * @param string $type
	 * @param string $severity
	 * @param string $message
	 * @param array  $args
	 * @return void
	 */
	public static function on_event( $event_id, $type, $severity, $message, $args ) {
		if ( (int) $event_id <= 0 ) {
			return;
		}
		$context = isset( $args['context'] ) && is_array( $args['context'] ) ? $args['context'] : array();
		if ( self::PENDING !== self::flag_for( (string) $type, $context ) ) {
			return;
		}
		if ( ! Services::waiting( self::feature() ) && ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CRON );
		}
	}

	/**
	 * @return void
	 */
	public static function upload() {
		if ( ! Cloud::is_licensed() || ! self::allowed() || ! Installer::has_offsite_column() ) {
			return;
		}
		$more = self::run(
			static function ( array $body ) {
				return Services::call( self::feature(), '/v1/activity', $body );
			}
		);
		if ( $more && ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CRON );
		}
	}

	/**
	 * @param callable $post
	 * @return bool
	 */
	public static function run( callable $post ) {
		$after = 0;
		for ( $run = 0; $run < self::BATCHES_PER_RUN; $run++ ) {
			$rows = self::pending_rows( $after, self::BATCH );
			if ( ! $rows ) {
				return false;
			}
			$last = self::send( self::fit( $rows ), $post );
			if ( null === $last ) {
				return false;
			}
			$state             = self::state();
			$state['uploaded'] = time();
			self::save( $state );
			$after = $last;
			if ( count( $rows ) < self::BATCH && $after >= (int) end( $rows )->id ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * @param array<int, array<string, mixed>> $events
	 * @param callable                         $post
	 * @return int|null
	 */
	private static function send( array $events, callable $post ) {
		$with_log = ! self::$without_log;
		while ( true ) {
			$ids      = array_map( 'intval', array_column( $events, 'id' ) );
			$request  = array( 'events' => $events );
			if ( $with_log ) {
				$request = array( 'log' => self::generation() ) + $request;
			}
			$response = $post( $request );
			$status   = (int) ( $response['status'] ?? 0 );
			$body     = isset( $response['body'] ) && is_array( $response['body'] ) ? $response['body'] : array();
			if ( 200 === $status ) {
				self::$without_log = ! $with_log;
				return self::apply_receipt( $ids, $body ) ? max( $ids ) : null;
			}
			if ( 400 === $status && $with_log ) {
				$with_log = false;
				continue;
			}
			if ( 413 === $status && count( $events ) > 1 ) {
				$events = array_slice( $events, 0, intdiv( count( $events ), 2 ) );
				continue;
			}
			if ( 413 === $status ) {
				self::mark_failed( array( $ids[0] => 'payload_too_large' ) );
				return $ids[0];
			}
			Services::failed(
				self::feature(),
				array(
					'status' => $status,
					'body'   => $body,
				)
			);
			return null;
		}
	}

	/**
	 * @param int[]                $ids
	 * @param array<string, mixed> $body
	 * @return bool
	 */
	private static function apply_receipt( array $ids, array $body ) {
		if ( ! isset( $body['received'] ) || ! is_array( $body['received'] ) ) {
			$receipt = $body['lastId'] ?? null;
			if ( ! is_int( $receipt ) || $receipt < max( $ids ) ) {
				Services::failed(
					self::feature(),
					array(
						'status' => 502,
						'body'   => array(),
					)
				);
				return false;
			}
			self::mark_sent( $ids );
			Services::succeeded( self::feature() );
			return true;
		}
		$received = array_values( array_intersect( $ids, self::id_list( $body['received'] ) ) );
		$rejected = array();
		foreach ( isset( $body['rejected'] ) && is_array( $body['rejected'] ) ? $body['rejected'] : array() as $item ) {
			$id = is_array( $item ) ? self::id_of( $item['id'] ?? null ) : 0;
			if ( $id > 0 && in_array( $id, $ids, true ) && ! in_array( $id, $received, true ) ) {
				$rejected[ $id ] = self::reason( $item['reason'] ?? '' );
			}
		}
		self::mark_sent( $received );
		self::mark_failed( $rejected );
		Services::succeeded( self::feature() );
		return true;
	}

	/**
	 * @param mixed $list
	 * @return int[]
	 */
	private static function id_list( $list ) {
		$ids = array();
		foreach ( (array) $list as $value ) {
			$id = self::id_of( $value );
			if ( $id > 0 ) {
				$ids[] = $id;
			}
		}
		return $ids;
	}

	/**
	 * @param mixed $value
	 * @return int
	 */
	private static function id_of( $value ) {
		if ( is_int( $value ) ) {
			return max( 0, $value );
		}
		return is_string( $value ) && ctype_digit( $value ) ? (int) $value : 0;
	}

	/**
	 * @param mixed $reason
	 * @return string
	 */
	private static function reason( $reason ) {
		$reason = is_string( $reason ) ? substr( sanitize_text_field( $reason ), 0, 100 ) : '';
		return '' !== $reason ? $reason : 'rejected';
	}

	/**
	 * @param array<int, array<string, mixed>> $rows
	 * @return array<int, array<string, mixed>>
	 */
	private static function fit( array $rows ) {
		$events = array();
		$bytes  = 0;
		foreach ( $rows as $row ) {
			$event = self::map( $row );
			$size  = strlen( (string) wp_json_encode( $event ) ) + 1;
			if ( $events && $bytes + $size > self::MAX_BYTES ) {
				break;
			}
			$events[] = $event;
			$bytes   += $size;
		}
		return $events;
	}

	/**
	 * @param int[] $ids
	 * @return void
	 */
	private static function mark_sent( array $ids ) {
		global $wpdb;
		$ids = array_values( array_unique( array_map( 'intval', $ids ) ) );
		if ( ! $ids ) {
			return;
		}
		$table        = Event_Log::table();
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET offsite = %d WHERE offsite = %d AND id IN ({$placeholders})", array_merge( array( self::SENT, self::PENDING ), $ids ) ) );
	}

	/**
	 * @param array<int, string> $reasons
	 * @return void
	 */
	private static function mark_failed( array $reasons ) {
		global $wpdb;
		if ( ! $reasons ) {
			return;
		}
		$table  = Event_Log::table();
		$marked = array();
		foreach ( $reasons as $id => $reason ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
			$changed = $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET offsite = %d, offsite_error = %s WHERE offsite = %d AND id = %d", self::FAILED, $reason, self::PENDING, (int) $id ) );
			if ( $changed ) {
				$marked[ (int) $id ] = $reason;
			}
		}
		self::report_failed( $marked );
	}

	/**
	 * @param array<int, string> $reasons
	 * @return void
	 */
	private static function report_failed( array $reasons ) {
		global $wpdb;
		if ( ! $reasons ) {
			return;
		}
		$table        = Event_Log::table();
		$ids          = array_keys( $reasons );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$own = (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE event_type = %s AND id IN ({$placeholders})", array_merge( array( 'offsite_event_refused' ), $ids ) ) );
		$ids = array_values( array_diff( $ids, array_map( 'intval', $own ) ) );
		if ( ! $ids ) {
			return;
		}
		$shown = array();
		foreach ( array_slice( $ids, 0, 20 ) as $id ) {
			$shown[] = '#' . $id;
		}
		Event_Log::log(
			'offsite_event_refused',
			Event_Log::MEDIUM,
			sprintf(
				/* translators: 1: number of events, 2: event IDs, 3: reason given by the service. */
				_n( 'guard25 cloud refused event %2$s (%3$s), so it is missing from the off-site copy. It stays in this log and is not sent again.', 'guard25 cloud refused %1$d events (%2$s; %3$s), so they are missing from the off-site copy. They stay in this log and are not sent again.', count( $ids ), 'guard25' ),
				count( $ids ),
				implode( ', ', $shown ),
				$reasons[ $ids[0] ]
			),
			array(
				'user_id'  => 0,
				'username' => 'guard25',
				'ip'       => '',
				'context'  => array(
					'event_id'  => $ids[0],
					'event_ids' => implode( ',', array_slice( $ids, 0, 50 ) ),
					'reason'    => $reasons[ $ids[0] ],
				),
			)
		);
	}

	/**
	 * @return array{pending: int, failed: int}
	 */
	public static function counts() {
		global $wpdb;
		$counts = array(
			'pending' => 0,
			'failed'  => 0,
		);
		if ( ! Installer::has_offsite_column() ) {
			return $counts;
		}
		$table = Event_Log::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT offsite, COUNT(*) AS n FROM {$table} WHERE offsite IN (%d, %d) GROUP BY offsite", self::PENDING, self::FAILED ) );
		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$counts[ self::PENDING === (int) $row->offsite ? 'pending' : 'failed' ] = (int) $row->n;
		}
		return $counts;
	}

	/**
	 * @return void
	 */
	public static function adopt_legacy_cursor() {
		global $wpdb;
		$legacy = get_option( self::OPTION, array() );
		if ( ! is_array( $legacy ) || ! isset( $legacy['cursor'] ) ) {
			return;
		}
		$cursor = max( 0, (int) $legacy['cursor'] );
		$final  = max( 0, (int) ( $legacy['final'] ?? 0 ) );
		$resume = max( 0, (int) ( $legacy['resume'] ?? 0 ) );
		$ranges = array();
		if ( $final > $cursor ) {
			$ranges[] = array( $cursor + 1, $final );
		}
		if ( (bool) Settings::get( self::SETTING ) ) {
			$from = $final > $cursor ? $resume : $cursor + 1;
			if ( $from > 0 ) {
				$ranges[] = array( $from, PHP_INT_MAX );
			}
		}
		$gaps = array();
		foreach ( isset( $legacy['gaps'] ) && is_array( $legacy['gaps'] ) ? array_keys( $legacy['gaps'] ) : array() as $id ) {
			if ( (int) $id > 0 && count( $gaps ) < 2000 ) {
				$gaps[] = (int) $id;
			}
		}

		$table = Event_Log::table();
		$done  = true;
		foreach ( $ranges as $range ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
			$done = false !== $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET offsite = %d WHERE offsite = %d AND id >= %d AND id <= %d", self::PENDING, self::NONE, $range[0], $range[1] ) ) && $done;
		}
		if ( $gaps ) {
			$placeholders = implode( ',', array_fill( 0, count( $gaps ), '%d' ) );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
			$done = false !== $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET offsite = %d WHERE offsite = %d AND id IN ({$placeholders})", array_merge( array( self::PENDING, self::NONE ), $gaps ) ) ) && $done;
		}
		if ( $done ) {
			self::save( array( 'uploaded' => (int) ( $legacy['uploaded'] ?? 0 ) ) );
		}
	}

	/**
	 * @return void
	 */
	public static function forget() {
		global $wpdb;
		if ( ! Installer::has_offsite_column() ) {
			return;
		}
		$table = Event_Log::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET offsite = %d WHERE offsite = %d", self::NONE, self::PENDING ) );
	}

	/**
	 * @param int $after
	 * @param int $limit
	 * @return object[]
	 */
	private static function pending_rows( $after, $limit ) {
		global $wpdb;
		$table = Event_Log::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, event_type, severity, user_id, username, ip, context, created_at_gmt FROM {$table} WHERE offsite = %d AND id > %d ORDER BY id ASC LIMIT %d", self::PENDING, (int) $after, max( 1, min( self::BATCH, (int) $limit ) ) ) );
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * One event as the service takes it, with the agreed event name and the
	 * summary fields the service shows in its alerts (actor, target, role,
	 * setting, extension, client_ip, severity, count, result).
	 *
	 * @param object $row Event row.
	 * @return array<string, mixed>
	 */
	public static function map( $row ) {
		$type    = (string) $row->event_type;
		$stored  = json_decode( (string) $row->context, true );
		$stored  = is_array( $stored ) ? $stored : array();
		$event   = null;
		$summary = array(
			'actor'     => (string) $row->username,
			'client_ip' => (string) $row->ip,
			'severity'  => (string) $row->severity,
		);

		switch ( $type ) {
			case 'admin_created':
				$event             = 'admin.user_created';
				$summary['target'] = self::login( $stored['new_user_id'] ?? 0 );
				$summary['role']   = 'administrator';
				break;

			case 'role_changed':
				$new   = isset( $stored['new_role'] ) ? (string) $stored['new_role'] : '';
				$old   = isset( $stored['old_roles'] ) ? self::roles( $stored['old_roles'] ) : array();
				$admin = self::is_admin_role( $new ) || (bool) array_filter( $old, array( self::class, 'is_admin_role' ) );
				if ( '' === $new && ! $old ) {
					// Logged before the roles were stored.
					$admin = Event_Log::HIGH === (string) $row->severity || user_can( (int) ( $stored['target_user_id'] ?? 0 ), 'manage_options' );
				}
				$event             = $admin ? 'admin.role_assigned' : 'user.role_changed';
				$summary['target'] = self::login( $stored['target_user_id'] ?? 0 );
				$summary['role']   = $new;
				break;

			case 'password_changed':
				$roles = isset( $stored['roles'] ) ? self::roles( $stored['roles'] ) : null;
				$admin = null === $roles ? user_can( (int) $row->user_id, 'manage_options' ) : (bool) array_filter( $roles, array( self::class, 'is_admin_role' ) );
				$by    = (int) ( $stored['changed_by'] ?? 0 );
				$event = $admin ? 'admin.user_password_changed' : 'user.password_changed';

				$summary['target'] = (string) $row->username;
				if ( $by > 0 && (int) $row->user_id !== $by ) {
					$summary['actor'] = self::login( $by );
				}
				break;

			case 'twofa_disabled':
				$event             = 'two_factor.disabled';
				$summary['target'] = (string) $row->username;
				break;

			case 'twofa_reset':
				$event             = 'cli' === ( $stored['by'] ?? '' ) ? 'two_factor.cli_reset' : 'two_factor.admin_reset';
				$summary['target'] = self::login( $stored['target_user_id'] ?? 0 );
				break;

			case 'lock_changed':
				$action = isset( $stored['action'] ) ? (string) $stored['action'] : ( Event_Log::HIGH === (string) $row->severity ? 'unlock' : 'lock' );
				$names  = array(
					'unlock'  => 'config_lock.temporary_unlock',
					'disable' => 'config_lock.disabled',
					'lock'    => 'config_lock.enabled',
				);
				$event  = $names[ $action ] ?? 'config_lock.enabled';
				if ( isset( $stored['minutes'] ) ) {
					// For the service's alert emails, which are in English.
					$summary['result'] = 'unlocked for ' . (int) $stored['minutes'] . ' minutes';
				}
				break;

			case 'lock_blocked':
				$summary['result'] = 'refused';
				if ( ! empty( $stored['lifecycle'] ) ) {
					$event                = 'plugin.lifecycle_blocked';
					$summary['extension'] = (string) ( $stored['extension'] ?? '' );
				} else {
					$event = 'config_lock.blocked';
					$keys  = isset( $stored['changes'] ) && is_array( $stored['changes'] ) ? array_keys( $stored['changes'] ) : array();
					if ( $keys ) {
						$summary['setting'] = ( empty( $stored['core'] ) ? 'guard25.' : 'wordpress.' ) . $keys[0]; // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Machine name, lowercase on purpose.
					}
				}
				break;

			case 'cloud_disconnected':
				$event = 'license.deactivated';
				break;

			case 'license_replaced':
				$event = 'license.replaced';
				break;

			case 'scan_finding':
			case 'scan_finished':
				$serious = 'scan_finding' === $type ? 1 : 0;
				if ( 'scan_finished' === $type && isset( $stored['new'] ) && is_array( $stored['new'] ) ) {
					foreach ( $stored['new'] as $finding ) {
						if ( is_array( $finding ) && in_array( $finding['severity'] ?? '', array( 'critical', 'high' ), true ) ) {
							++$serious;
						}
					}
				}
				if ( $serious && in_array( (string) $row->severity, array( Event_Log::CRITICAL, Event_Log::HIGH ), true ) ) {
					$event            = 'scan.new_findings';
					$summary['count'] = $serious;
				}
				break;

			case 'vulnerability_found':
				$event                = 'update.security_advisory';
				$summary['extension'] = (string) ( $stored['package'] ?? '' );
				break;

			case 'ip_blocked':
				if ( 'admin' === ( $stored['channel'] ?? '' ) ) {
					$event = 'admin_login.ip_locked';
					if ( isset( $stored['attempts'] ) ) {
						$summary['count'] = (int) $stored['attempts'];
					}
				}
				break;

			case 'settings_changed':
				$event   = 'configuration.changed';
				$changes = isset( $stored['changes'] ) && is_array( $stored['changes'] ) ? $stored['changes'] : array();
				$key     = isset( $changes[ self::SETTING ] ) ? self::SETTING : '';
				$off     = false;
				foreach ( $changes as $name => $change ) {
					if ( self::switches_off( (string) $name, $change ) ) {
						$off = true;
						$key = '' === $key ? (string) $name : $key;
					}
				}
				if ( '' === $key ) {
					$key = $changes ? (string) array_key_first( $changes ) : 'findings';
				}
				$summary['setting'] = 'guard25.' . $key;
				if ( isset( $changes[ $key ] ) && is_array( $changes[ $key ] ) && is_bool( $changes[ $key ]['new'] ?? null ) ) {
					$summary['result'] = $changes[ $key ]['new'] ? 'on' : 'off';
				}
				if ( count( $changes ) > 1 ) {
					$stored['settings'] = implode( ', ', array_map( 'strval', array_keys( $changes ) ) );
				}
				if ( $off ) {
					$summary['severity'] = Event_Log::HIGH;
				}
				break;

			case 'core_option_changed':
				$option = isset( $stored['option'] ) ? (string) $stored['option'] : '';
				$event  = 'configuration.changed';
				// phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Machine name, lowercase on purpose.
				$summary['setting'] = 'wordpress.' . ( '' !== $option ? $option : 'option' );
				if ( in_array( $option, self::SENSITIVE_OPTIONS, true ) && Event_Log::CRITICAL !== (string) $row->severity ) {
					$summary['severity'] = Event_Log::HIGH;
				}
				break;

			case 'plugin_installed':
				// The log's "plugin_installed" also covers updates: those are
				// plugin.updated, theme.updated and core.updated, not alerts.
				$kind                 = in_array( $stored['type'] ?? '', array( 'plugin', 'theme', 'core' ), true ) ? (string) $stored['type'] : 'plugin';
				$install              = 'install' === ( $stored['action'] ?? 'install' );
				$event                = $install ? 'plugin.installed' : $kind . '.updated';
				$summary['extension'] = (string) ( $stored['extension'] ?? '' );
				$summary['result']    = $install ? ( 'theme' === $kind ? 'theme installed' : 'installed' ) : 'updated';
				break;

			case 'plugin_activated':
			case 'plugin_deactivated':
			case 'plugin_deleted':
				$event                = 'plugin.' . substr( $type, 7 );
				$summary['extension'] = isset( $stored['extension'] ) ? (string) $stored['extension'] : self::plugin_slug( (string) ( $stored['plugin'] ?? '' ) );
				break;

			case 'theme_switched':
				$event                = 'theme.switched';
				$summary['extension'] = (string) ( $stored['theme'] ?? '' );
				break;
		}

		$event = null === $event ? self::default_name( $type ) : $event;
		$item  = array(
			'id'         => (int) $row->id,
			'event'      => $event,
			'occurredAt' => self::iso_time( (string) $row->created_at_gmt ),
		);

		$context = self::context( $summary, $stored );
		if ( $context ) {
			$item['context'] = $context;
		}
		return $item;
	}

	/**
	 * The event name for types without an agreed one: the first "_" becomes
	 * "." (login_failed → login.failed).
	 *
	 * @param string $type Event type.
	 * @return string
	 */
	private static function default_name( $type ) {
		$name = (string) preg_replace( '/_/', '.', strtolower( $type ), 1 );
		$name = (string) preg_replace( '/[^a-z0-9_.]/', '_', $name );
		$name = substr( $name, 0, 100 );
		return preg_match( '/^[a-z0-9_.]{1,100}$/', $name ) ? $name : 'event.unknown';
	}

	/**
	 * Context of an event: the summary fields first, then what was stored
	 * with it (plain values only; never the browser user agent).
	 *
	 * @param array<string, mixed> $summary Summary fields.
	 * @param array<string, mixed> $stored  Stored context.
	 * @return array<string, mixed>
	 */
	private static function context( array $summary, array $stored ) {
		$context = array();
		foreach ( $summary as $key => $value ) {
			if ( '' !== $value && null !== $value ) {
				$context[ $key ] = $value;
			}
		}
		foreach ( $stored as $key => $value ) {
			if ( count( $context ) >= self::MAX_KEYS ) {
				break;
			}
			if ( ! is_string( $key ) || isset( $context[ $key ] ) || in_array( $key, self::PRIVATE_KEYS, true ) || ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/', $key ) ) {
				continue;
			}
			if ( is_array( $value ) || is_object( $value ) || ( is_float( $value ) && ! is_finite( $value ) ) ) {
				continue;
			}
			$context[ $key ] = $value;
		}
		foreach ( $context as $key => $value ) {
			if ( is_string( $value ) ) {
				$context[ $key ] = mb_substr( wp_check_invalid_utf8( $value, true ), 0, self::MAX_STRING );
			}
		}
		return array_slice( $context, 0, self::MAX_KEYS, true );
	}

	/**
	 * Whether a settings change switches a protection off.
	 *
	 * @param string $key    Setting.
	 * @param mixed  $change Old and new value.
	 * @return bool
	 */
	private static function switches_off( $key, $change ) {
		if ( ! is_array( $change ) ) {
			return false;
		}
		if ( in_array( $key, self::PROTECTION_SWITCHES, true ) ) {
			return ! empty( $change['old'] ) && empty( $change['new'] );
		}
		return 'twofa_mode' === $key && 'optional' === ( $change['new'] ?? '' ) && 'optional' !== ( $change['old'] ?? '' );
	}

	/**
	 * Whether a role is administrator or can manage the site.
	 *
	 * @param string $role Role.
	 * @return bool
	 */
	private static function is_admin_role( $role ) {
		if ( 'administrator' === $role ) {
			return true;
		}
		$object = '' !== (string) $role ? get_role( (string) $role ) : null;
		return $object instanceof \WP_Role && $object->has_cap( 'manage_options' );
	}

	/**
	 * Roles stored with an event ("editor,author").
	 *
	 * @param mixed $roles Comma-separated roles, or a list.
	 * @return string[]
	 */
	private static function roles( $roles ) {
		$roles = is_array( $roles ) ? $roles : explode( ',', (string) $roles );
		return array_values( array_filter( array_map( 'trim', array_map( 'strval', $roles ) ) ) );
	}

	/**
	 * Login of a user, or "#ID" when the user is gone.
	 *
	 * @param mixed $user_id User ID.
	 * @return string
	 */
	private static function login( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return '';
		}
		if ( ! isset( self::$logins[ $user_id ] ) ) {
			$user                     = get_userdata( $user_id );
			self::$logins[ $user_id ] = $user ? (string) $user->user_login : '#' . $user_id;
		}
		return self::$logins[ $user_id ];
	}

	/**
	 * Slug of a plugin file: its folder, or the file name for single-file plugins.
	 *
	 * @param string $file Plugin file, e.g. "akismet/akismet.php".
	 * @return string
	 */
	private static function plugin_slug( $file ) {
		if ( '' === $file ) {
			return '';
		}
		return false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' );
	}

	/**
	 * ISO 8601 time of a GMT datetime.
	 *
	 * @param string $gmt Datetime in GMT.
	 * @return string
	 */
	private static function iso_time( $gmt ) {
		$time = strtotime( $gmt . ' UTC' );
		return gmdate( 'Y-m-d\TH:i:s\Z', false === $time ? time() : $time );
	}

	/**
	 * @return string
	 */
	public static function generation() {
		$id = (string) get_option( self::OPTION_GENERATION, '' );
		if ( preg_match( '/^[0-9a-f]{32}$/', $id ) ) {
			return $id;
		}
		$new = bin2hex( random_bytes( 16 ) );
		if ( add_option( self::OPTION_GENERATION, $new, '', false ) ) {
			return $new;
		}
		$id = (string) get_option( self::OPTION_GENERATION, '' );
		if ( preg_match( '/^[0-9a-f]{32}$/', $id ) ) {
			return $id;
		}
		update_option( self::OPTION_GENERATION, $new, false );
		return $new;
	}

	/**
	 * @return array{uploaded: int}
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'uploaded' => (int) ( $state['uploaded'] ?? 0 ),
		);
	}

	/**
	 * @param array<string, mixed> $state
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, false );
	}
}
