<?php
/**
 * License of this site, from the guard25 license service (guard25-backend).
 *
 * The same service and contract as the Shopware plugin (the backend's
 * docs/API.md):
 *
 * - POST /v1/licenses/activate    connects this site with a license key
 * - POST /v1/licenses/check-in    hourly; renews the signed access token
 * - POST /v1/licenses/deactivate  disconnects this site and frees its slot
 * - POST /v1/threat-check         cloud check of file fingerprints,
 *                                  used by the scan (Scan\Threat_Check)
 * - the server features (leaked password ranges, file and site checks of the
 *   scan, email alerts, activity history, off-site activity log, IP
 *   reputation feed, security reports, vulnerability alerts, status): see
 *   Services.
 *
 * Everything that runs on the site is free (FREE, and the activity log, weak
 * password check and account notices, which have no feature ID). The guard25
 * cloud services need a license: which of them
 * start is decided by the "feat" list
 * of the access token, which the service signs with Ed25519. The token is
 * verified on every request against the public key built into this plugin,
 * so editing the database cannot unlock a plan. Without a valid, unexpired
 * token only the free features run.
 *
 * Nothing is sent until an administrator installs a license key and agrees to
 * what is sent. Licenses are bought and managed on my.solution25.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;
use guard25\Settings;
use guard25\Two_Factor;

defined( 'ABSPATH' ) || exit;

/**
 * License state and calls to the license service.
 */
final class Cloud {

	/**
	 * Address of the license service (the same as the Shopware plugin's).
	 * On a local or development site it can be overridden with the
	 * GUARD25_API_URL constant in wp-config.php.
	 */
	const DEFAULT_API_URL = 'https://be25guard.solution25.com';

	/**
	 * Public key of the license service: base64 of the 32 raw Ed25519 bytes
	 * ("npm run keys -- --from-env" on the service). Built in, so the service
	 * cannot hand the site another key. On a local or development site it can
	 * be overridden with the GUARD25_API_PUBLIC_KEY constant.
	 */
	const DEFAULT_PUBLIC_KEY = 'atrqWkyJ3fJYpQ0b5bi/xuRWzyluoyoCCVps0aMjEpo=';

	/**
	 * The my.solution25 portal: licenses are bought and managed there.
	 */
	const PORTAL_URL = 'https://my.solution25.com/';

	/**
	 * Platform name sent to the license service.
	 */
	const PLATFORM = 'wordpress';

	/**
	 * Product ID sent to the license service: keys of guard25 for Shopware
	 * are refused with wrong_platform.
	 */
	const PRODUCT = 'guard25-wordpress';

	/**
	 * Hourly check-in cron hook.
	 */
	const CRON = 'guard25_license_check';

	/**
	 * Option with the license (autoloaded: it is checked on every request).
	 */
	const OPTION = 'guard25_license';

	/**
	 * Option with this installation's random ID.
	 */
	const OPTION_INSTALL_ID = 'guard25_install_id';

	/**
	 * Options of the earlier guard25 cloud connection, removed on the first load.
	 */
	const LEGACY_OPTIONS = array( 'guard25_cloud', 'guard25_vulnerabilities', 'guard25_ip_feed', 'guard25_offsite_cursor' );

	/*
	 * License states, as in the Shopware plugin.
	 */
	const STATE_NOT_CONFIGURED = 'not_configured';
	const STATE_NOT_ACTIVATED  = 'not_activated';
	const STATE_ACTIVE         = 'active';
	const STATE_GRACE          = 'grace';
	const STATE_UNREACHABLE    = 'unreachable';
	const STATE_INACTIVE       = 'inactive';
	const STATE_REPLACED       = 'replaced';
	const STATE_INVALID        = 'invalid';
	const STATE_DISCONNECTED   = 'disconnected';
	const STATE_SHOP_LIMIT     = 'shop_limit_reached';
	const STATE_MOVED          = 'moved';

	/**
	 * States in which guard25 runs.
	 */
	const USABLE = array( self::STATE_ACTIVE, self::STATE_GRACE );

	/**
	 * States in which a check-in without a valid token connects again with the stored key.
	 */
	const RETRY_BY_ACTIVATION = array( self::STATE_ACTIVE, self::STATE_GRACE, self::STATE_INACTIVE, self::STATE_SHOP_LIMIT );

	/**
	 * A token closer than this to its end is renewed before it is used.
	 */
	const REFRESH_BEFORE = DAY_IN_SECONDS;

	/**
	 * License keys without dashes: S25WP plus 24 characters.
	 */
	const KEY_PATTERN = '/^S25WP[0-9A-Z]{24}$/';

	/**
	 * License keys of guard25 on another platform (S25SW… for Shopware):
	 * refused with wrong_platform instead of "not a valid license key".
	 */
	const FOREIGN_KEY_PATTERN = '/^S25(?!WP)[A-Z][0-9A-Z]{25}$/';

	/**
	 * Name of the MySQL lock around a check-in.
	 */
	const LOCK = 'guard25_license';

	/**
	 * Features a plan can contain, as the license service names them.
	 */
	const FEATURES = array( 'ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports', 'config_lock', 'cloud_check', 'offsite_log', 'offsite_alerts', 'ip_reputation', 'uptime_monitoring', 'domain_monitoring', 'blocklist_monitoring', 'alert_channels', 'script_monitoring', 'virtual_patching' );

	/**
	 * Features this plugin runs today (the others show "Coming soon"), as in the Shopware plugin.
	 */
	const AVAILABLE = array( 'ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports', 'config_lock', 'cloud_check', 'offsite_log', 'offsite_alerts', 'ip_reputation', 'uptime_monitoring', 'domain_monitoring', 'blocklist_monitoring', 'alert_channels', 'script_monitoring', 'virtual_patching' );

	/**
	 * Features of the free plugin: they run on every site, with or without a
	 * license.
	 */
	const FREE = array( 'ip_blocking', 'two_factor', 'firewall', 'config_lock' );

	/**
	 * What the license allows, worked out once per request.
	 *
	 * @var array<string, mixed>|null
	 */
	private static $entitlement = null;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON, array( self::class, 'cron_check_in' ) );
		add_action( 'init', array( self::class, 'schedule' ) );
		add_action( 'init', array( self::class, 'remove_legacy' ), 1 );
		Services::register();
	}

	/**
	 * Keeps the hourly check-in scheduled while a license is installed.
	 *
	 * @return void
	 */
	public static function schedule() {
		$scheduled = wp_next_scheduled( self::CRON );
		if ( self::is_connected() && ! $scheduled ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CRON );
		} elseif ( ! self::is_connected() && $scheduled ) {
			wp_clear_scheduled_hook( self::CRON );
		}
	}

	/**
	 * Removes what the earlier guard25 cloud connection stored. Its keys
	 * (G25-…) do not work with the license service; the site installs an
	 * S25-WP key once.
	 *
	 * @return void
	 */
	public static function remove_legacy() {
		if ( false === get_option( 'guard25_cloud' ) ) {
			return;
		}
		foreach ( self::LEGACY_OPTIONS as $option ) {
			delete_option( $option );
		}
		wp_clear_scheduled_hook( 'guard25_cloud_sync' );
		self::$entitlement = null;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Settings
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Whether the service address and key may be overridden: only on a local
	 * or development site, never in production.
	 *
	 * @return bool
	 */
	public static function overrides_allowed() {
		return in_array( wp_get_environment_type(), array( 'local', 'development' ), true );
	}

	/**
	 * Address of the license service, without a trailing slash.
	 *
	 * @return string
	 */
	public static function api_url() {
		$url = self::overrides_allowed() && defined( 'GUARD25_API_URL' ) ? (string) GUARD25_API_URL : self::DEFAULT_API_URL;
		return untrailingslashit( trim( $url ) );
	}

	/**
	 * Public key of the license service (base64).
	 *
	 * @return string
	 */
	public static function public_key() {
		return trim( self::overrides_allowed() && defined( 'GUARD25_API_PUBLIC_KEY' ) ? (string) GUARD25_API_PUBLIC_KEY : self::DEFAULT_PUBLIC_KEY );
	}

	/**
	 * Whether the service address and its public key are set.
	 *
	 * @return bool
	 */
	public static function is_configured() {
		$key = base64_decode( self::public_key(), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key, not code.
		return (bool) preg_match( '#^https?://#', self::api_url() ) && false !== $key && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $key );
	}

	/**
	 * The my.solution25 portal, where licenses are bought and managed. On a local or
	 * development site it can be overridden with the GUARD25_PORTAL_URL
	 * constant, e.g. a local my.solution25 sign-in page for a demo.
	 *
	 * @return string
	 */
	public static function url() {
		$url = self::overrides_allowed() && defined( 'GUARD25_PORTAL_URL' ) ? trim( (string) GUARD25_PORTAL_URL ) : '';
		return preg_match( '#^https?://#', $url ) ? $url : self::PORTAL_URL;
	}

	/**
	 * @return string
	 */
	public static function registration_link() {
		return add_query_arg(
			array(
				'plugin'   => 'guard25',
				'platform' => self::PLATFORM,
				'return'   => rawurlencode( admin_url( 'admin.php?page=guard25-license' ) ),
			),
			self::url()
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * State
	 * ---------------------------------------------------------------------
	 */

	/**
	 * The stored license, or an empty array when none is installed.
	 *
	 * @return array<string, mixed>
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		return is_array( $state ) && ! empty( $state['license_key'] ) ? $state : array();
	}

	/**
	 * Saves the license.
	 *
	 * @param array<string, mixed> $state License.
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, true );
		self::$entitlement = null;
	}

	/**
	 * Changes fields of the stored license, if it is still the one with this key.
	 *
	 * @param array<string, mixed> $fields     Fields.
	 * @param string               $sealed_key The stored (sealed) key the change belongs to.
	 * @return bool Whether the license was changed.
	 */
	private static function update( array $fields, $sealed_key ) {
		$state = self::state();
		if ( ! $state || ! hash_equals( (string) $state['license_key'], (string) $sealed_key ) ) {
			return false;
		}
		self::save( $fields + $state );
		return true;
	}

	/**
	 * Whether a license is installed on this site (working or not).
	 *
	 * @return bool
	 */
	public static function is_connected() {
		return (bool) self::state();
	}

	/**
	 * What the license allows right now, from the stored access token.
	 *
	 * - active:   whether guard25 may run at all (license active or on a
	 *             renewed key's grace period, signature valid, not expired).
	 * - features: the features of the plan; empty when not active.
	 * - until:    when the token ends; guard25 stops then unless a check-in
	 *             renewed it.
	 *
	 * @return array{active: bool, plan: string, state: string, features: list<string>, offline: bool, until: int, reason: string}
	 */
	public static function entitlement() {
		if ( null !== self::$entitlement ) {
			return self::$entitlement;
		}
		$none  = array(
			'active'   => false,
			'plan'     => 'none',
			'state'    => 'none',
			'features' => array(),
			'offline'  => false,
			'until'    => 0,
			'reason'   => 'not_connected',
		);
		$state = self::state();
		if ( ! $state ) {
			self::$entitlement = $none;
			return self::$entitlement;
		}
		$payload = self::verified_payload( $state );
		if ( null === $payload ) {
			self::$entitlement = array( 'reason' => (string) $state['status'] ) + $none;
			return self::$entitlement;
		}
		self::$entitlement = array(
			'active'   => true,
			'plan'     => $payload['pln'],
			'state'    => $payload['st'],
			'features' => array_values( array_intersect( self::FEATURES, $payload['feat'] ) ),
			'offline'  => false,
			'until'    => $payload['exp'],
			'reason'   => '',
		);
		return self::$entitlement;
	}

	/**
	 * Whether a license lets guard25 run on this site.
	 *
	 * @return bool
	 */
	public static function is_licensed() {
		return self::entitlement()['active'];
	}

	/**
	 * Whether a feature may run: always for the free features (see FREE),
	 * otherwise when the plan includes it (see FEATURES).
	 *
	 * @param string $feature Feature ID.
	 * @return bool
	 */
	public static function has( $feature ) {
		return in_array( $feature, self::FREE, true ) || in_array( $feature, self::entitlement()['features'], true );
	}

	/**
	 * Readable names of the features, as on the Shopware license page.
	 *
	 * @return array<string, string>
	 */
	public static function feature_names() {
		return array(
			'ip_blocking'          => __( 'IP blocking', 'guard25' ),
			'leaked_passwords'     => __( 'Leaked password protection', 'guard25' ),
			'activity_log'         => __( 'Activity history on guard25 cloud', 'guard25' ),
			'malware_scan'         => __( 'File and malware scan on guard25 cloud', 'guard25' ),
			'two_factor'           => __( 'Two-factor login', 'guard25' ),
			'security_scan'        => __( 'Security scan', 'guard25' ),
			'firewall'             => __( 'Firewall', 'guard25' ),
			'email_alerts'         => __( 'Email alerts from guard25 cloud', 'guard25' ),
			'vulnerability_alerts' => __( 'Vulnerability alerts', 'guard25' ),
			'security_reports'     => __( 'Security reports', 'guard25' ),
			'config_lock'          => __( 'Configuration lock', 'guard25' ),
			'cloud_check'          => __( 'Cloud check of suspicious files', 'guard25' ),
			'offsite_log'          => __( 'Off-site activity log', 'guard25' ),
			'offsite_alerts'       => __( 'Off-site alerts', 'guard25' ),
			'ip_reputation'        => __( 'IP reputation feed', 'guard25' ),
			'uptime_monitoring'    => __( 'Uptime monitoring', 'guard25' ),
			'domain_monitoring'    => __( 'Domain and certificate monitoring', 'guard25' ),
			'blocklist_monitoring' => __( 'Blocklist monitoring', 'guard25' ),
			'alert_channels'       => __( 'Alerts to Slack, Teams and webhooks', 'guard25' ),
			'script_monitoring'    => __( 'Payment page script monitoring', 'guard25' ),
			'virtual_patching'     => __( 'Virtual patches', 'guard25' ),
		);
	}

	/**
	 * The license as shown on the License page.
	 *
	 * @return array<string, mixed>
	 */
	public static function license() {
		$state = self::state();
		if ( ! self::is_configured() ) {
			$status = self::STATE_NOT_CONFIGURED;
		} elseif ( ! $state ) {
			$status = self::STATE_NOT_ACTIVATED;
		} else {
			$status = (string) $state['status'];
			if ( in_array( $status, self::USABLE, true ) && self::moved( $state ) ) {
				$status = self::STATE_MOVED;
			} elseif ( in_array( $status, self::USABLE, true ) && null === self::verified_payload( $state ) ) {
				$status = self::STATE_UNREACHABLE;
			}
		}
		$e    = self::entitlement();
		$plan = isset( $state['plan_id'] ) ? (string) $state['plan_id'] : '';
		return array(
			'state'         => $status,
			'active'        => $e['active'],
			'plan'          => '' !== $plan ? $plan : $e['plan'],
			'plan_name'     => isset( $state['plan_name'] ) ? (string) $state['plan_name'] : '',
			'shop_limit'    => isset( $state['shop_limit'] ) ? (int) $state['shop_limit'] : 0,
			'shops_used'    => isset( $state['shops_used'] ) ? (int) $state['shops_used'] : 0,
			'features'      => $e['features'],
			'plan_features' => isset( $state['features'] ) && is_array( $state['features'] ) ? $state['features'] : array(),
			'key_hint'      => isset( $state['key_hint'] ) ? (string) $state['key_hint'] : '',
			'licensed_to'   => isset( $state['licensed_to'] ) ? (string) $state['licensed_to'] : '',
			'instance_id'   => (string) ( self::instance_id() ?? ( $state['instance_id'] ?? '' ) ),
			'paid_until'    => isset( $state['paid_until'] ) ? (int) $state['paid_until'] : 0,
			'grace_until'   => isset( $state['grace_until'] ) ? (int) $state['grace_until'] : 0,
			'until'         => isset( $state['token_expires_at'] ) ? (int) $state['token_expires_at'] : 0,
			'checked_at'    => isset( $state['last_checked_at'] ) ? (int) $state['last_checked_at'] : 0,
			'error'         => isset( $state['last_error'] ) ? (string) $state['last_error'] : '',
		);
	}

	/**
	 * Random ID of this installation; created once.
	 *
	 * @return string
	 */
	public static function install_id() {
		$id = (string) get_option( self::OPTION_INSTALL_ID, '' );
		if ( ! preg_match( '/^[A-Za-z0-9]{32}$/', $id ) ) {
			$id = wp_generate_password( 32, false, false );
			update_option( self::OPTION_INSTALL_ID, $id, false );
		}
		return $id;
	}

	/**
	 * ID of this site at the license service: the installation ID plus the
	 * site's host. A copy on another domain, or this site after a domain
	 * change, counts as a new shop, as in the Shopware plugin.
	 *
	 * @return string|null Null when the site address has no host.
	 */
	public static function instance_id() {
		$host = self::host();
		return null === $host ? null : self::install_id() . '-' . substr( hash( 'sha256', $host ), 0, 12 );
	}

	/**
	 * Host of the site address, lowercase.
	 *
	 * @return string|null
	 */
	public static function host() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		return is_string( $host ) && '' !== $host ? strtolower( rtrim( $host, '.' ) ) : null;
	}

	/**
	 * Home address of the site.
	 *
	 * @return string
	 */
	public static function site_url() {
		return untrailingslashit( home_url() );
	}

	/**
	 * A license key in its standard form S25-WP-XXXXXX-XXXXXX-XXXXXX-XXXXXX,
	 * or null when it is not one. Spaces, dashes and case do not matter.
	 *
	 * @param string $key Key as typed.
	 * @return string|null
	 */
	public static function normalize_key( $key ) {
		$compact = strtoupper( (string) preg_replace( '/[\s-]+/', '', (string) $key ) );
		if ( ! preg_match( self::KEY_PATTERN, $compact ) ) {
			return null;
		}
		return 'S25-WP-' . implode( '-', str_split( substr( $compact, 5 ), 6 ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Activate, check in, disconnect
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Installs a license key: connects this site at the license service. A
	 * different key installed before is released there.
	 *
	 * @param string $key     License key.
	 * @param bool   $consent Whether the administrator agreed to the usage data.
	 * @return true|\WP_Error
	 */
	public static function connect( $key, $consent = true ) {
		$typed = $key;
		$key   = self::normalize_key( $typed );
		if ( null === $key ) {
			$compact = strtoupper( (string) preg_replace( '/[\s-]+/', '', (string) $typed ) );
			return self::error( preg_match( self::FOREIGN_KEY_PATTERN, $compact ) ? 'wrong_platform' : 'invalid_license_key' );
		}
		if ( ! self::is_configured() ) {
			return self::error( self::STATE_NOT_CONFIGURED );
		}
		$instance_id = self::instance_id();
		if ( null === $instance_id ) {
			return self::error( 'shop_id_unavailable' );
		}

		$response = Client::post( '/v1/licenses/activate', self::activation_body( $key, $instance_id ) );
		if ( 200 !== $response['status'] ) {
			return self::error( self::error_code( $response ) );
		}
		$token   = isset( $response['body']['token'] ) ? (string) $response['body']['token'] : '';
		$payload = self::verify( $token, $instance_id );
		if ( null === $payload ) {
			return self::error( 'invalid_token' );
		}

		$previous     = self::state();
		$previous_key = $previous ? Secret_Box::open( (string) $previous['license_key'] ) : null;
		$replaced     = null !== $previous_key && ! hash_equals( $previous_key, $key );
		if ( $replaced ) {
			Client::post(
				'/v1/licenses/deactivate',
				array(
					'licenseKey' => $previous_key,
					'instanceId' => (string) $previous['instance_id'],
					'product'    => self::PRODUCT,
				)
			);
		}
		self::save(
			array(
				'license_key'       => Secret_Box::seal( $key ),
				'instance_id'       => $instance_id,
				'telemetry_consent' => (bool) $consent,
				'activated_at'      => time(),
			) + self::license_fields( $response['body'], $token, $payload, self::hint( $key ) )
		);
		self::schedule();
		self::changed();
		if ( $replaced ) {
			Event_Log::log(
				'license_replaced',
				Event_Log::HIGH,
				/* translators: 1: old key hint, 2: new key hint. */
				sprintf( __( 'License %1$s replaced with %2$s.', 'guard25' ), self::hint( $previous_key ), self::hint( $key ) )
			);
		} else {
			Event_Log::log(
				'cloud_connected',
				Event_Log::MEDIUM,
				/* translators: %s: key hint. */
				sprintf( __( 'guard25 license installed (%s).', 'guard25' ), self::hint( $key ) )
			);
		}
		return true;
	}

	/**
	 * Check now: renews the access token and the license details.
	 *
	 * @param bool $reconnect Also connect again after the site was disconnected on my.solution25.
	 * @return string The license state afterwards.
	 */
	public static function check_in( $reconnect = false ) {
		if ( ! self::lock() ) {
			$state = self::state();
			return $state ? (string) $state['status'] : self::STATE_NOT_ACTIVATED;
		}
		try {
			return self::check_in_locked( (bool) $reconnect );
		} finally {
			self::unlock();
			self::$entitlement = null;
			self::changed();
		}
	}

	/**
	 * Cron: checks in once an hour, and at once after a domain change. Then
	 * reads the status of the server features for the License page.
	 *
	 * @return void
	 */
	public static function cron_check_in() {
		$state = self::state();
		if ( ! $state || ! self::is_configured() ) {
			return;
		}
		if ( in_array( (string) $state['status'], self::RETRY_BY_ACTIVATION, true ) || self::moved( $state ) ) {
			self::check_in();
		}
		if ( self::is_licensed() ) {
			Services::refresh_status();
		}
	}

	/**
	 * Disconnects the site: releases it at the license service, then removes
	 * the license here. Refused when the service cannot confirm it, unless the
	 * key no longer works there anyway.
	 *
	 * @return true|\WP_Error
	 */
	public static function disconnect() {
		$state = self::state();
		if ( ! $state ) {
			return true;
		}
		$response = self::deactivate_request( $state, 10 );
		if ( null !== $response ) {
			if ( ! in_array( $response['status'], array( 204, 404 ), true )
				&& ! in_array( (string) $state['status'], array( self::STATE_DISCONNECTED, self::STATE_REPLACED, self::STATE_INVALID ), true ) ) {
				return self::error( self::error_code( $response ) );
			}
		}
		self::forget();
		self::changed();
		Event_Log::log(
			'cloud_disconnected',
			in_array( (string) $state['status'], self::USABLE, true ) ? Event_Log::HIGH : Event_Log::MEDIUM,
			/* translators: %s: key hint. */
			sprintf( __( 'License %s disconnected from this site by an administrator.', 'guard25' ), (string) $state['key_hint'] )
		);
		return true;
	}

	/**
	 * @param int $timeout
	 * @return bool
	 */
	public static function release_seat( $timeout = 3 ) {
		$state = self::state();
		if ( ! $state || null === self::instance_id() || self::moved( $state ) ) {
			return false;
		}
		$response = self::deactivate_request( $state, $timeout );
		return null !== $response && in_array( $response['status'], array( 204, 404 ), true );
	}

	/**
	 * @param array<string, mixed> $state
	 * @param int                  $timeout
	 * @return array{status: int, body: array<string, mixed>}|null
	 */
	private static function deactivate_request( array $state, $timeout ) {
		$key = Secret_Box::open( (string) $state['license_key'] );
		if ( null === $key || ! self::is_configured() ) {
			return null;
		}
		return Client::post(
			'/v1/licenses/deactivate',
			array(
				'licenseKey' => $key,
				'instanceId' => (string) $state['instance_id'],
				'product'    => self::PRODUCT,
			),
			null,
			$timeout
		);
	}

	/**
	 * Tells the protections that the license changed (installed, checked,
	 * removed). The firewall before WordPress rewrites its config then (IP
	 * reputation feed).
	 *
	 * @return void
	 */
	private static function changed() {
		/**
		 * Fires after the license was installed, checked or removed.
		 */
		do_action( 'guard25_license_changed' );
	}

	/**
	 * Check-in while holding the lock. Mirrors the Shopware plugin.
	 *
	 * @param bool $reconnect Connect again after a disconnect.
	 * @return string State afterwards.
	 */
	private static function check_in_locked( $reconnect ) {
		$state = self::state();
		if ( ! $state ) {
			return self::STATE_NOT_ACTIVATED;
		}
		$previous    = (string) $state['status'];
		$sealed_key  = (string) $state['license_key'];
		$instance_id = self::instance_id();
		if ( ! self::is_configured() || null === $instance_id ) {
			return $previous;
		}

		if ( null !== self::verified_payload( $state ) ) {
			$response = Client::post( '/v1/licenses/check-in', self::check_in_body( $state ), (string) $state['token'] );
		} elseif ( in_array( $previous, self::RETRY_BY_ACTIVATION, true ) || $reconnect ) {
			$key = Secret_Box::open( $sealed_key );
			if ( null === $key ) {
				$updated = self::update(
					array(
						'status'           => self::STATE_INVALID,
						'token'            => '',
						'token_expires_at' => 0,
						'last_error'       => 'license_key_unreadable',
						'last_checked_at'  => time(),
					),
					$sealed_key
				);
				return self::record_change( $state, self::STATE_INVALID, $updated );
			}
			$response = Client::post( '/v1/licenses/activate', self::activation_body( $key, $instance_id ) );
		} else {
			return $previous;
		}

		if ( 200 === $response['status'] ) {
			$token   = isset( $response['body']['token'] ) ? (string) $response['body']['token'] : '';
			$payload = self::verify( $token, $instance_id );
			if ( null === $payload ) {
				self::update(
					array(
						'last_checked_at' => time(),
						'last_error'      => 'invalid_token',
					),
					$sealed_key
				);
				return $previous;
			}
			$updated = self::update( array( 'instance_id' => $instance_id ) + self::license_fields( $response['body'], $token, $payload, (string) $state['key_hint'] ), $sealed_key );
			return self::record_change( $state, $payload['st'], $updated );
		}

		$code   = self::error_code( $response );
		$status = null;
		if ( 401 === $response['status'] && 'invalid_token' === ( $response['body']['error']['code'] ?? null ) ) {
			// Only the license service's own refusal disconnects; an empty 401 from a proxy is retried.
			$status = self::STATE_DISCONNECTED;
		} elseif ( 'license_inactive' === $code ) {
			$status = self::STATE_INACTIVE;
		} elseif ( 'license_key_replaced' === $code ) {
			$status = self::STATE_REPLACED;
		} elseif ( 'license_not_found' === $code || 'wrong_platform' === $code ) {
			$status = self::STATE_INVALID;
		} elseif ( 'shop_limit_reached' === $code ) {
			$status = self::STATE_SHOP_LIMIT;
		}
		if ( null === $status ) {
			self::update(
				array(
					'last_checked_at' => time(),
					'last_error'      => $code,
				),
				$sealed_key
			);
			return $previous;
		}
		$updated = self::update(
			array(
				'status'           => $status,
				'token'            => '',
				'token_expires_at' => 0,
				'last_checked_at'  => time(),
				'last_error'       => $code,
			),
			$sealed_key
		);
		return self::record_change( $state, $status, $updated );
	}

	/**
	 * Logs a change of the license state.
	 *
	 * @param array<string, mixed> $state   License before.
	 * @param string               $status  New state.
	 * @param bool                 $updated Whether it was stored.
	 * @return string The new state.
	 */
	private static function record_change( array $state, $status, $updated ) {
		$previous = (string) $state['status'];
		if ( $updated && $status !== $previous ) {
			$labels = self::state_labels();
			Event_Log::log(
				'license_status_changed',
				in_array( $status, self::USABLE, true ) ? Event_Log::LOW : Event_Log::HIGH,
				/* translators: 1: key hint, 2: old state, 3: new state. */
				sprintf( __( 'License %1$s: %2$s → %3$s.', 'guard25' ), (string) $state['key_hint'], $labels[ $previous ] ?? $previous, $labels[ $status ] ?? $status )
			);
		}
		return $status;
	}

	/**
	 * Removes the license here (the installation ID stays).
	 *
	 * @return void
	 */
	private static function forget() {
		delete_option( self::OPTION );
		wp_clear_scheduled_hook( self::CRON );
		self::$entitlement = null;
		Services::forget();
	}

	/**
	 * A valid access token, renewed first when it ends within a day.
	 *
	 * @param bool $force Renew even when the stored one is still fine.
	 * @return string|null
	 */
	public static function access_token( $force = false ) {
		if ( ! self::is_configured() ) {
			return null;
		}
		$state = self::state();
		if ( ! $state ) {
			return null;
		}
		$payload = $force ? null : self::verified_payload( $state );
		if ( null !== $payload && $payload['exp'] - time() > self::REFRESH_BEFORE ) {
			return (string) $state['token'];
		}
		self::check_in();
		$state = self::state();
		return $state && null !== self::verified_payload( $state ) ? (string) $state['token'] : null;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Cloud check
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Known vulnerabilities in this site's versions, from the last daily
	 * check (Vulnerabilities). Keys: type (core, plugin, theme), slug, name,
	 * version, title, severity, fixedIn, cve, link. Empty without the plan's
	 * vulnerability alerts.
	 *
	 * @return list<array<string, string>>
	 */
	public static function vulnerabilities() {
		return Vulnerabilities::affected();
	}

	/**
	 * Addresses and networks (CIDR) of the IP reputation feed, from the last
	 * hourly sync (Ip_Reputation): entry => 1. Never addresses administrators
	 * used. Empty without the plan's IP reputation feed.
	 *
	 * @return array<string, int>
	 */
	public static function ip_feed() {
		return Ip_Reputation::feed();
	}

	/*
	 * ---------------------------------------------------------------------
	 * Requests
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Body of an activation: key, site ID and versions.
	 *
	 * @param string $key         License key.
	 * @param string $instance_id Site ID.
	 * @return array<string, string>
	 */
	private static function activation_body( $key, $instance_id ) {
		return array(
			'licenseKey' => $key,
			'instanceId' => $instance_id,
			'platform'   => self::PLATFORM,
			'product'    => self::PRODUCT,
		) + self::environment();
	}

	/**
	 * Body of a check-in: versions, the address for uptime checks, the alert
	 * recipients (Services::check_in_fields()), and usage data with the
	 * administrator's consent.
	 *
	 * @param array<string, mixed> $state License.
	 * @return array<string, mixed>
	 */
	private static function check_in_body( array $state ) {
		$body = self::environment() + Services::check_in_fields();
		if ( ! empty( $state['telemetry_consent'] ) ) {
			$body['telemetry'] = self::telemetry();
		}
		return $body;
	}

	/**
	 * WordPress and guard25 versions and the site's domain.
	 *
	 * @return array<string, string>
	 */
	private static function environment() {
		return array_filter(
			array(
				'platformVersion' => substr( (string) get_bloginfo( 'version' ), 0, 255 ),
				'pluginVersion'   => substr( (string) GUARD25_VERSION, 0, 255 ),
				'domain'          => (string) self::host(),
			),
			'strlen'
		);
	}

	/**
	 * Usage data: exactly what the consent text on the License page lists.
	 *
	 * @return array<string, mixed>
	 */
	private static function telemetry() {
		$versions = array( 'php' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION );
		if ( defined( 'WC_VERSION' ) ) {
			$versions['woocommerce'] = substr( (string) WC_VERSION, 0, 64 );
		}
		$counts = array(
			'failed_logins_7d' => max( 0, (int) Event_Log::count_recent( 'login_failed', WEEK_IN_SECONDS ) ),
			'blocked_ips_7d'   => max( 0, (int) Event_Log::count_recent( 'ip_blocked', WEEK_IN_SECONDS ) ),
		);
		/**
		 * Filters the counts sent with the hourly check-in (see the consent
		 * text on the License page). Add-ons add their own, such as open scan
		 * findings.
		 *
		 * @param array<string, int> $counts Counts.
		 */
		$counts    = (array) apply_filters( 'guard25_telemetry_counts', $counts );
		$telemetry = array(
			'versions'    => $versions,
			'protections' => self::protections_on(),
			'counts'      => $counts,
		);
		$language  = str_replace( '_', '-', (string) get_locale() );
		if ( preg_match( '/^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $language ) && strlen( $language ) <= 35 ) {
			$telemetry['language'] = $language;
		}
		return $telemetry;
	}

	/**
	 * Which protections are switched on.
	 *
	 * @return list<string>
	 */
	private static function protections_on() {
		$on = array(
			'ip_blocking' => self::has( 'ip_blocking' ) && Settings::get( 'ip_blocking_enabled' ),
			'two_factor'  => Two_Factor::is_enabled(),
		);

		/**
		 * Filters which protections are switched on (feature => bool), as sent
		 * with the hourly check-in. Add-ons add their own.
		 *
		 * @param array<string, bool> $on Protections.
		 */
		$on = (array) apply_filters( 'guard25_protections_on', $on );
		return array_keys( array_filter( $on ) );
	}

	/**
	 * License fields from an activation or check-in answer.
	 *
	 * @param array<string, mixed> $body          Answer.
	 * @param string               $token         Access token.
	 * @param array<string, mixed> $payload       Its verified payload.
	 * @param string               $fallback_hint Key hint when the answer has none.
	 * @return array<string, mixed>
	 */
	private static function license_fields( array $body, $token, array $payload, $fallback_hint ) {
		$license  = isset( $body['license'] ) && is_array( $body['license'] ) ? $body['license'] : array();
		$plan     = isset( $license['plan'] ) && is_array( $license['plan'] ) ? $license['plan'] : array();
		$features = isset( $plan['features'] ) && is_array( $plan['features'] ) ? $plan['features'] : $payload['feat'];
		$features = array_values(
			array_filter(
				$features,
				static function ( $feature ) {
					return is_string( $feature ) && preg_match( '/^[a-z][a-z0-9_]{0,63}$/', $feature );
				}
			)
		);
		return array(
			'key_hint'         => self::text( $license['keyHint'] ?? null, 64 ) ?? $fallback_hint,
			'status'           => $payload['st'],
			'plan_id'          => self::text( $plan['id'] ?? $payload['pln'], 32 ) ?? '',
			'plan_name'        => self::text( $plan['name'] ?? null, 64 ) ?? '',
			'shop_limit'       => isset( $plan['shopLimit'] ) && is_int( $plan['shopLimit'] ) ? max( 0, $plan['shopLimit'] ) : 0,
			'shops_used'       => isset( $license['shopsUsed'] ) && is_int( $license['shopsUsed'] ) ? max( 0, $license['shopsUsed'] ) : 0,
			'features'         => $features,
			'licensed_to'      => self::text( $license['licensedTo'] ?? null, 255 ) ?? '',
			'paid_until'       => self::unix_time( $license['paidUntil'] ?? null ),
			'grace_until'      => self::unix_time( $license['graceUntil'] ?? null ),
			'token'            => (string) $token,
			'token_expires_at' => (int) $payload['exp'],
			'last_checked_at'  => time(),
			'last_error'       => '',
		);
	}

	/**
	 * The verified token payload of the stored license, or null.
	 *
	 * @param array<string, mixed> $state License.
	 * @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}|null
	 */
	private static function verified_payload( array $state ) {
		if ( empty( $state['token'] ) || ! in_array( (string) ( $state['status'] ?? '' ), self::USABLE, true ) ) {
			return null;
		}
		$instance_id = self::instance_id();
		if ( null === $instance_id || ! hash_equals( $instance_id, (string) $state['instance_id'] ) ) {
			return null;
		}
		return self::verify( (string) $state['token'], $instance_id );
	}

	/**
	 * Whether the site now runs at another address than the license was connected with.
	 *
	 * @param array<string, mixed> $state License.
	 * @return bool
	 */
	private static function moved( array $state ) {
		$instance_id = self::instance_id();
		return null !== $instance_id && ! hash_equals( $instance_id, (string) $state['instance_id'] );
	}

	/**
	 * Verifies an access token "v1.<payload>.<signature>" (Ed25519) against
	 * the service's public key; it must be for this site and not expired.
	 *
	 * @param string $token       Token.
	 * @param string $instance_id Site ID it must be for.
	 * @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}|null
	 */
	public static function verify( $token, $instance_id ) {
		$parts = explode( '.', (string) $token );
		if ( 3 !== count( $parts ) || 'v1' !== $parts[0] || '' === (string) $instance_id ) {
			return null;
		}
		$key       = base64_decode( self::public_key(), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key, not code.
		$signature = self::b64url_decode( $parts[2] );
		$json      = self::b64url_decode( $parts[1] );
		if ( false === $key || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $key ) || null === $signature || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) || null === $json ) {
			return null;
		}
		try {
			$ok = sodium_crypto_sign_verify_detached( $signature, $parts[0] . '.' . $parts[1], $key );
		} catch ( \Throwable $e ) {
			$ok = false;
		}
		if ( ! $ok ) {
			return null;
		}
		$payload = json_decode( $json, true );
		if ( ! is_array( $payload ) || 1 !== ( $payload['v'] ?? null ) || self::PRODUCT !== ( $payload['prd'] ?? null ) || ! is_string( $payload['sid'] ?? null )
			|| ! hash_equals( (string) $instance_id, $payload['sid'] ) || ! is_int( $payload['exp'] ?? null ) || $payload['exp'] <= time()
			|| ! in_array( $payload['st'] ?? null, self::USABLE, true ) || ! is_string( $payload['pln'] ?? null ) || ! is_array( $payload['feat'] ?? null ) ) {
			return null;
		}
		return array(
			'sid'  => $payload['sid'],
			'st'   => $payload['st'],
			'pln'  => sanitize_key( $payload['pln'] ),
			'feat' => array_values( array_filter( $payload['feat'], 'is_string' ) ),
			'exp'  => $payload['exp'],
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Messages
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Readable license states, as on the Shopware license page.
	 *
	 * @return array<string, string>
	 */
	public static function state_labels() {
		return array(
			self::STATE_NOT_CONFIGURED => __( 'Not available on this installation', 'guard25' ),
			self::STATE_NOT_ACTIVATED  => __( 'No license', 'guard25' ),
			self::STATE_ACTIVE         => __( 'Active', 'guard25' ),
			self::STATE_GRACE          => __( 'Old key, replace it soon', 'guard25' ),
			self::STATE_UNREACHABLE    => __( 'License service unreachable', 'guard25' ),
			self::STATE_INACTIVE       => __( 'Subscription ended or unpaid', 'guard25' ),
			self::STATE_REPLACED       => __( 'Key was replaced', 'guard25' ),
			self::STATE_INVALID        => __( 'Key revoked or unknown', 'guard25' ),
			self::STATE_DISCONNECTED   => __( 'Disconnected on my.solution25', 'guard25' ),
			self::STATE_SHOP_LIMIT     => __( 'Shop limit reached', 'guard25' ),
			self::STATE_MOVED          => __( 'Site address changed', 'guard25' ),
		);
	}

	/**
	 * An error for the administrator, by the service's error code.
	 *
	 * @param string $code Error code.
	 * @return \WP_Error
	 */
	public static function error( $code ) {
		$messages = array(
			'invalid_license_key'  => __( 'This is not a valid license key. It looks like S25-WP-XXXXXX-XXXXXX-XXXXXX-XXXXXX.', 'guard25' ),
			'license_not_found'    => __( 'No license exists with this key.', 'guard25' ),
			'wrong_platform'       => __( 'This key is for guard25 on another platform, such as Shopware. Use a guard25 for WordPress key from my.solution25.', 'guard25' ),
			'license_inactive'     => __( 'This license is not active. Check the subscription on my.solution25.', 'guard25' ),
			'license_key_replaced' => __( 'This key was replaced by a new one. Use the new key from my.solution25.', 'guard25' ),
			'shop_limit_reached'   => __( 'This license already protects another site, and one license covers one site. Disconnect that site on my.solution25 or get a license for this one.', 'guard25' ),
			'feature_not_in_plan'  => __( 'This feature is not in your plan.', 'guard25' ),
			'rate_limited'         => __( 'Too many attempts. Try again in a few minutes.', 'guard25' ),
			'quota_exceeded'       => __( 'The monthly limit of cloud checks is used up. It resets at the start of next month.', 'guard25' ),
			'unavailable'          => __( 'The license service could not be reached. Try again later.', 'guard25' ),
			'not_configured'       => __( 'Licensing is not available on this installation.', 'guard25' ),
			'shop_id_unavailable'  => __( 'The site address has no host name, so the site cannot be identified.', 'guard25' ),
			'invalid_token'        => __( 'The license service sent an invalid answer.', 'guard25' ),
			'invalid_request'      => __( 'The license service refused the request.', 'guard25' ),
		);
		return new \WP_Error( $code, $messages[ $code ] ?? $messages['unavailable'] );
	}

	/**
	 * Error code of a failed answer.
	 *
	 * @param array{status: int, body: array<string, mixed>} $response Answer.
	 * @return string
	 */
	public static function error_code( array $response ) {
		$code = $response['body']['error']['code'] ?? null;
		if ( is_string( $code ) && preg_match( '/^[a-z][a-z0-9_]{0,63}$/', $code ) ) {
			return $code;
		}
		$by_status = array(
			400 => 'invalid_license_key',
			401 => 'invalid_token',
			403 => 'license_inactive',
			404 => 'license_not_found',
			409 => 'shop_limit_reached',
			429 => 'rate_limited',
		);
		return $by_status[ $response['status'] ] ?? 'unavailable';
	}

	/**
	 * @return string
	 */
	public static function license_label() {
		return self::is_licensed() ? __( 'Licensed', 'guard25' ) : __( 'No license', 'guard25' );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Helpers
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Masked key: S25-WP-ABCDEF-******-******-******.
	 *
	 * @param string $key Key in standard form.
	 * @return string
	 */
	private static function hint( $key ) {
		return substr( (string) $key, 0, 13 ) . '-******-******-******';
	}

	/**
	 * A MySQL lock, so two check-ins never run at once.
	 *
	 * @return bool
	 */
	private static function lock() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Named lock, nothing to cache.
		return 1 === (int) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $wpdb->prefix . self::LOCK ) );
	}

	/**
	 * Releases the lock.
	 *
	 * @return void
	 */
	private static function unlock() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Named lock, nothing to cache.
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $wpdb->prefix . self::LOCK ) );
	}

	/**
	 * Trimmed text up to a length, or null when empty.
	 *
	 * @param mixed $value Value.
	 * @param int   $max   Length.
	 * @return string|null
	 */
	private static function text( $value, $max ) {
		if ( ! is_string( $value ) || '' === trim( $value ) ) {
			return null;
		}
		return sanitize_text_field( mb_substr( trim( $value ), 0, $max ) );
	}

	/**
	 * Unix time of an ISO 8601 date, or 0.
	 *
	 * @param mixed $value Date.
	 * @return int
	 */
	private static function unix_time( $value ) {
		if ( ! is_string( $value ) || '' === $value ) {
			return 0;
		}
		$time = strtotime( $value );
		return false === $time ? 0 : $time;
	}

	/**
	 * Decodes base64url; null when malformed.
	 *
	 * @param string $text Text.
	 * @return string|null
	 */
	private static function b64url_decode( $text ) {
		if ( '' === $text || ! preg_match( '/^[A-Za-z0-9_-]+$/', $text ) ) {
			return null;
		}
		$raw = base64_decode( strtr( $text, '-_', '+/' ) . str_repeat( '=', ( 4 - strlen( $text ) % 4 ) % 4 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Signed token, not code.
		return false === $raw ? null : $raw;
	}
}
