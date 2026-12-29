<?php
/**
 * IP reputation feed: POST /v1/ip-reputation once an hour.
 *
 * - Sends the addresses this site banned since the last sync, with why:
 *   admin_login (lockout after failed logins on wp-login.php, XML-RPC or
 *   application passwords), storefront_login (lockout after failed logins
 *   on the WooCommerce login form) or manual (blocked by an administrator).
 *   IPv6 addresses are sent as their /64 network, as the Shopware plugin
 *   does, so reports of both match. Private and reserved addresses are
 *   never sent. No other visitor data is sent.
 * - Stores the list of known attackers the service returns (addresses and
 *   networks), with its version; an unchanged list is not sent again.
 * - IP blocking keeps these addresses away from the login, inside
 *   WordPress (IP_Blocker) and in the firewall before WordPress.
 * - The feed never applies to private or reserved addresses, nor to
 *   addresses administrators used (remembered at login and in wp-admin), nor
 *   to the allowlist.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;
use guard25\IP_Blocker;
use guard25\Request;

defined( 'ABSPATH' ) || exit;

/**
 * IP reputation feed.
 */
final class Ip_Reputation {

	/**
	 * Hourly cron hook.
	 */
	const CRON = 'guard25_ip_reputation_sync';

	/**
	 * Option with the feed, its version and the report cursor (not autoloaded: it can be large).
	 */
	const OPTION = 'guard25_ip_reputation';

	/**
	 * Option with the addresses administrators used recently (small, autoloaded:
	 * read in wp-admin).
	 */
	const OPTION_ADMIN_IPS = 'guard25_admin_ips';

	/**
	 * Most reports per request (the service accepts 500).
	 */
	const MAX_REPORTS = 500;

	/**
	 * Most entries kept from the feed.
	 */
	const MAX_ENTRIES = 100000;

	/**
	 * Administrator addresses kept, and for how long.
	 */
	const MAX_ADMIN_IPS = 10;
	const ADMIN_IP_DAYS = 30;

	/**
	 * Shortest network prefix accepted from the feed (as the service checks).
	 */
	const MIN_PREFIX_V4 = 8;
	const MIN_PREFIX_V6 = 19;

	/**
	 * Networks that are not public although PHP's filter lets them through
	 * (shared carrier NAT, IETF protocol assignments, benchmarking, IPv6
	 * unique local and link-local).
	 */
	const NOT_PUBLIC = array( '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', 'fc00::/7', 'fe80::/10' );

	/**
	 * The feed without administrator addresses, for this request.
	 *
	 * @var array<string, int>|null
	 */
	private static $feed = null;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON, array( self::class, 'sync' ) );
		if ( Cloud::has( 'ip_reputation' ) ) {
			add_action( 'wp_login', array( self::class, 'remember_admin_login' ), 40, 2 );
			add_action( 'admin_init', array( self::class, 'remember_admin' ) );
		}
	}

	/*
	 * ---------------------------------------------------------------------
	 * Sync
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Sends new bans and fetches the feed (cron).
	 *
	 * @return void
	 */
	public static function sync() {
		if ( ! Cloud::is_licensed() || ! Cloud::has( 'ip_reputation' ) ) {
			return;
		}
		$state   = self::state();
		$reports = self::reports( $state );
		$body    = array(
			'version' => '' !== $state['version'] ? $state['version'] : null,
			'reports' => $reports['reports'],
		);

		$response = Services::call( 'ip_reputation', '/v1/ip-reputation', $body );
		if ( 200 !== $response['status'] ) {
			Services::failed( 'ip_reputation', $response );
			return;
		}
		Services::succeeded( 'ip_reputation' );

		$answer  = $response['body'];
		$version = isset( $answer['version'] ) && is_string( $answer['version'] ) && preg_match( '/^[A-Za-z0-9._:-]{0,64}$/', $answer['version'] ) ? $answer['version'] : '';
		$state   = self::state();
		$before  = $state['entries'];

		$state['cursor']    = max( $state['cursor'], $reports['last_id'] );
		$state['synced_at'] = time();
		$state['reported']  = count( $reports['reports'] );
		if ( empty( $answer['unchanged'] ) ) {
			$state['entries'] = self::clean_entries( isset( $answer['entries'] ) && is_array( $answer['entries'] ) ? $answer['entries'] : array() );
			$state['version'] = $version;
		} elseif ( '' !== $version ) {
			$state['version'] = $version;
		}
		update_option( self::OPTION, $state, false );

		if ( $state['entries'] !== $before ) {
			self::flush();
			// The firewall before WordPress reads the feed from its config file.
			do_action( 'guard25_ip_blocks_changed' );
		}
	}

	/**
	 * Bans since the last sync, oldest first. The first sync sends those of
	 * the last day.
	 *
	 * @param array<string, mixed> $state Stored state.
	 * @return array{reports: list<array{ip: string, reason: string, at: string}>, last_id: int}
	 */
	private static function reports( array $state ) {
		global $wpdb;
		$table  = Event_Log::table();
		$cursor = (int) $state['cursor'];
		$since  = $cursor > 0 || $state['synced_at'] > 0 ? '1970-01-01 00:00:00' : gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name; values are prepared.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, event_type, ip, context, created_at_gmt FROM {$table} WHERE id > %d AND event_type IN ('ip_blocked', 'ip_blocked_manual') AND created_at_gmt >= %s ORDER BY id ASC LIMIT %d", $cursor, $since, self::MAX_REPORTS ) );

		$reports = array();
		$last_id = $cursor;
		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$last_id = max( $last_id, (int) $row->id );
			$context = json_decode( (string) $row->context, true );
			$context = is_array( $context ) ? $context : array();
			if ( 'ip_blocked_manual' === $row->event_type ) {
				$ip     = (string) ( $context['blocked_ip'] ?? '' );
				$reason = 'manual';
			} else {
				$ip       = (string) $row->ip;
				$channels = array(
					'storefront' => 'storefront_login',
					'probe'      => 'probe',
				);
				$reason   = $channels[ $context['channel'] ?? '' ] ?? 'admin_login';
			}
			$ip = Request::normalize( $ip );
			if ( '' === $ip || ! self::is_public( $ip ) || IP_Blocker::is_allowlisted( $ip ) ) {
				continue;
			}
			$network = self::network( $ip );
			$time    = strtotime( $row->created_at_gmt . ' UTC' );

			$reports[ $network . '|' . $reason ] = array(
				'ip'     => $network,
				'reason' => $reason,
				'at'     => gmdate( 'Y-m-d\TH:i:s\Z', false === $time ? time() : $time ),
			);
		}
		return array(
			'reports' => array_values( $reports ),
			'last_id' => $last_id,
		);
	}

	/**
	 * What is reported for a banned address: the address, or the /64
	 * network of an IPv6 address.
	 *
	 * @param string $ip Normalized address.
	 * @return string
	 */
	private static function network( $ip ) {
		if ( false === strpos( $ip, ':' ) ) {
			return $ip;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return $ip;
		}
		$base = inet_ntop( substr( $packed, 0, 8 ) . str_repeat( "\0", 8 ) );
		return false === $base ? $ip : $base . '/64';
	}

	/**
	 * Feed entries checked and normalized: public addresses and networks
	 * with a sensible prefix.
	 *
	 * @param array<int, mixed> $entries Entries from the service.
	 * @return list<string>
	 */
	private static function clean_entries( array $entries ) {
		$clean = array();
		foreach ( $entries as $entry ) {
			if ( count( $clean ) >= self::MAX_ENTRIES ) {
				break;
			}
			if ( ! is_string( $entry ) || strlen( $entry ) > 64 ) {
				continue;
			}
			$entry = Request::normalize_range( $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( false !== strpos( $entry, '/' ) ) {
				list( $base, $bits ) = explode( '/', $entry, 2 );
				$v6                  = false !== strpos( $base, ':' );
				$bits                = (int) $bits;
				if ( $bits < ( $v6 ? self::MIN_PREFIX_V6 : self::MIN_PREFIX_V4 ) || ! self::is_public( $base ) ) {
					continue;
				}
				if ( ( $v6 ? 128 : 32 ) === $bits ) {
					$entry = $base;
				}
			} elseif ( ! self::is_public( $entry ) ) {
				continue;
			}
			$clean[ $entry ] = true;
		}
		$clean = array_keys( $clean );
		sort( $clean );
		return $clean;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Feed
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Known attackers: address or network => 1. Empty without the feature.
	 * Never contains addresses administrators used.
	 *
	 * @return array<string, int>
	 */
	public static function feed() {
		if ( ! Cloud::has( 'ip_reputation' ) ) {
			return array();
		}
		if ( null !== self::$feed ) {
			return self::$feed;
		}
		$admins = array_keys( self::admin_ips() );
		$feed   = array();
		foreach ( self::state()['entries'] as $entry ) {
			if ( $admins && self::covers_any( $entry, $admins ) ) {
				continue;
			}
			$feed[ $entry ] = 1;
		}
		self::$feed = $feed;
		return $feed;
	}

	/**
	 * Whether the feed lists an address. Private and reserved addresses and
	 * addresses administrators used are never listed.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function lists( $ip ) {
		$ip = Request::normalize( $ip );
		if ( '' === $ip || ! self::is_public( $ip ) ) {
			return false;
		}
		$feed = self::feed();
		if ( ! $feed ) {
			return false;
		}
		if ( isset( $feed[ $ip ] ) ) {
			return true;
		}
		foreach ( $feed as $entry => $listed ) {
			if ( false !== strpos( $entry, '/' ) && Request::ip_in_range( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Forgets the feed of this request (after it changed).
	 *
	 * @return void
	 */
	public static function flush() {
		self::$feed = null;
	}

	/**
	 * Whether an address is public: not private, reserved, shared or local.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_public( $ip ) {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		return ! Request::ip_in_ranges( $ip, self::NOT_PUBLIC );
	}

	/**
	 * Whether a feed entry covers one of the addresses.
	 *
	 * @param string   $entry Address or network.
	 * @param string[] $ips   Addresses.
	 * @return bool
	 */
	private static function covers_any( $entry, array $ips ) {
		if ( false === strpos( $entry, '/' ) ) {
			return in_array( $entry, $ips, true );
		}
		foreach ( $ips as $ip ) {
			if ( Request::ip_in_range( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Administrator addresses
	 * ---------------------------------------------------------------------
	 */

	/**
	 * An administrator logged in: the feed never applies to this address.
	 *
	 * @param string   $login User login.
	 * @param \WP_User $user  User.
	 * @return void
	 */
	public static function remember_admin_login( $login, $user ) {
		if ( $user instanceof \WP_User && user_can( $user, 'manage_options' ) ) {
			self::remember( Request::client_ip() );
		}
	}

	/**
	 * An administrator uses wp-admin: the feed never applies to this address.
	 *
	 * @return void
	 */
	public static function remember_admin() {
		if ( current_user_can( 'manage_options' ) ) {
			self::remember( Request::client_ip() );
		}
	}

	/**
	 * Remembers an administrator address (at most once a day per address).
	 *
	 * @param string $ip Address.
	 * @return void
	 */
	private static function remember( $ip ) {
		$ip = Request::normalize( $ip );
		if ( '' === $ip ) {
			return;
		}
		$ips = self::admin_ips();
		if ( isset( $ips[ $ip ] ) && $ips[ $ip ] > time() - DAY_IN_SECONDS ) {
			return;
		}
		$known      = isset( $ips[ $ip ] );
		$ips[ $ip ] = time();
		arsort( $ips );
		update_option( self::OPTION_ADMIN_IPS, array_slice( $ips, 0, self::MAX_ADMIN_IPS, true ), true );
		if ( ! $known && self::covers_listed( $ip ) ) {
			// The feed listed this address: take it out of the firewall's config too.
			self::flush();
			do_action( 'guard25_ip_blocks_changed' );
		}
	}

	/**
	 * Addresses administrators used in the last 30 days: address => time.
	 *
	 * @return array<string, int>
	 */
	public static function admin_ips() {
		$ips   = get_option( self::OPTION_ADMIN_IPS, array() );
		$ips   = is_array( $ips ) ? $ips : array();
		$after = time() - self::ADMIN_IP_DAYS * DAY_IN_SECONDS;
		$keep  = array();
		foreach ( $ips as $ip => $time ) {
			if ( is_string( $ip ) && '' !== Request::normalize( $ip ) && (int) $time > $after ) {
				$keep[ $ip ] = (int) $time;
			}
		}
		return $keep;
	}

	/**
	 * Whether the stored feed covers an address (administrators not taken out).
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	private static function covers_listed( $ip ) {
		foreach ( self::state()['entries'] as $entry ) {
			if ( self::covers_any( $entry, array( $ip ) ) ) {
				return true;
			}
		}
		return false;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Storage
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Stored feed and report cursor.
	 *
	 * @return array{version: string, entries: list<string>, cursor: int, synced_at: int, reported: int}
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'version'   => isset( $state['version'] ) ? (string) $state['version'] : '',
			'entries'   => isset( $state['entries'] ) && is_array( $state['entries'] ) ? array_values( array_filter( $state['entries'], 'is_string' ) ) : array(),
			'cursor'    => max( 0, (int) ( $state['cursor'] ?? 0 ) ),
			'synced_at' => (int) ( $state['synced_at'] ?? 0 ),
			'reported'  => (int) ( $state['reported'] ?? 0 ),
		);
	}
}
