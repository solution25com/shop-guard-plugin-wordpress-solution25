<?php
/**
 * Plugin settings: defaults, access and sanitization.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Settings stored in one option array.
 */
final class Settings {

	/**
	 * Option name.
	 */
	const OPTION = 'guard25_settings';

	/**
	 * Settings that belong to one feature. The settings screen shows them
	 * only when the feature may run (Settings::shown()). Visitor IP
	 * detection, trusted proxies and how long the log is kept are used by
	 * every feature and always shown.
	 */
	const FEATURE_KEYS = array(
		'ip_blocking'      => array( 'ip_blocking_enabled', 'max_login_attempts', 'attempt_window', 'lockout_duration', 'block_scope', 'allowlist' ),
		'leaked_passwords' => array( 'leaked_enabled', 'leaked_force_roles' ),
		'two_factor'       => array( 'twofa_enabled', 'twofa_mode', 'twofa_grace_days' ),
		'offsite_log'      => array( 'offsite_log' ),
		'email_alerts'     => array( 'notify_min_severity', 'notify_cooldown', 'notify_recipients' ),
	);

	/**
	 * Whether the settings of a feature are on the settings screen: the
	 * feature may run (free, or in the plan). The switch for sending the
	 * activity log to guard25 cloud belongs to the activity history and the
	 * off-site log.
	 *
	 * @param string $feature Feature ID (see FEATURE_KEYS).
	 * @return bool
	 */
	public static function shown( $feature ) {
		if ( 'offsite_log' === $feature ) {
			return Cloud\Cloud::has( 'offsite_log' ) || Cloud\Cloud::has( 'activity_log' );
		}
		return Cloud\Cloud::has( $feature );
	}

	/**
	 * Email addresses for guard25's alerts: Settings → Email notifications,
	 * else the site's admin email.
	 *
	 * @return string[]
	 */
	public static function alert_recipients() {
		$list = array_filter( (array) self::get( 'notify_recipients' ), 'is_email' );
		if ( ! $list ) {
			$list = array( (string) get_option( 'admin_email' ) );
		}
		return array_values( array_filter( $list, 'is_email' ) );
	}

	/**
	 * Default values.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults() {
		return array(
			'ip_blocking_enabled' => true,
			'max_login_attempts'  => 3,
			'attempt_window'      => 15,
			'lockout_duration'    => 60,
			'block_scope'         => 'site',
			'allowlist'           => array(),
			'admin_networks'      => array(),
			'ip_source'           => 'REMOTE_ADDR',
			'trusted_proxies'     => array(),
			'log_retention_days'  => 90,
			'offsite_log'         => true,
			'leaked_enabled'      => true,
			'leaked_force_roles'  => array( 'administrator', 'shop_manager', 'editor' ),
			'twofa_enabled'       => true,
			'twofa_mode'          => 'admins',
			'twofa_grace_days'    => 3,
			'scan_auto'           => true,
			'notify_min_severity' => 'high',
			'notify_cooldown'     => 30,
			'notify_users'        => true,
			'notify_recipients'   => array(),
		);
	}

	/**
	 * Lowest severity that sends an email.
	 *
	 * @return array<string, string>
	 */
	public static function notify_severity_choices() {
		return array(
			'critical' => __( 'Critical only', 'guard25' ),
			'high'     => __( 'High and critical', 'guard25' ),
			'medium'   => __( 'Medium and above', 'guard25' ),
			'low'      => __( 'Low and above (a lot of email)', 'guard25' ),
		);
	}

	/**
	 * Minutes between two emails about the same kind of event.
	 *
	 * @return array<int, string>
	 */
	public static function notify_cooldown_choices() {
		return array(
			5   => __( '5 minutes', 'guard25' ),
			15  => __( '15 minutes', 'guard25' ),
			30  => __( '30 minutes', 'guard25' ),
			60  => __( '1 hour', 'guard25' ),
			240 => __( '4 hours', 'guard25' ),
		);
	}

	/**
	 * Who must use two-factor login.
	 *
	 * @return array<string, string>
	 */
	public static function twofa_mode_choices() {
		return array(
			'optional' => __( 'Optional: every user decides for their own account', 'guard25' ),
			'admins'   => __( 'Required for administrators', 'guard25' ),
			'staff'    => __( 'Required for all staff: administrators, shop managers, editors, authors and contributors', 'guard25' ),
		);
	}

	/**
	 * Role choices (key => translated name).
	 *
	 * @return array<string, string>
	 */
	public static function role_choices() {
		$roles = array();
		foreach ( wp_roles()->get_names() as $role => $name ) {
			$roles[ $role ] = translate_user_role( $name );
		}
		return $roles;
	}

	/**
	 * All settings merged over the defaults.
	 *
	 * @return array<string, mixed>
	 */
	public static function all() {
		$saved = get_option( self::OPTION, array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
	}

	/**
	 * One setting.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Choices for "count failures over" in minutes.
	 *
	 * @return array<int, string>
	 */
	public static function attempt_window_choices() {
		return array(
			5    => __( '5 minutes', 'guard25' ),
			15   => __( '15 minutes', 'guard25' ),
			30   => __( '30 minutes', 'guard25' ),
			60   => __( '1 hour', 'guard25' ),
			240  => __( '4 hours', 'guard25' ),
			1440 => __( '24 hours', 'guard25' ),
		);
	}

	/**
	 * Choices for block duration in minutes. 0 means permanent.
	 *
	 * @return array<int, string>
	 */
	public static function lockout_duration_choices() {
		return array(
			5     => __( '5 minutes', 'guard25' ),
			15    => __( '15 minutes', 'guard25' ),
			30    => __( '30 minutes', 'guard25' ),
			60    => __( '1 hour', 'guard25' ),
			240   => __( '4 hours', 'guard25' ),
			1440  => __( '24 hours', 'guard25' ),
			10080 => __( '7 days', 'guard25' ),
			43200 => __( '30 days', 'guard25' ),
			0     => __( 'Permanently', 'guard25' ),
		);
	}

	/**
	 * Choices for what a block covers.
	 *
	 * @return array<string, string>
	 */
	public static function block_scope_choices() {
		return array(
			'site'  => __( 'The entire site', 'guard25' ),
			'login' => __( 'Login only (wp-login, My Account login, XML-RPC, application passwords)', 'guard25' ),
		);
	}

	/**
	 * Choices for where the visitor IP address is read from.
	 *
	 * @return array<string, string>
	 */
	public static function ip_source_choices() {
		return array(
			'REMOTE_ADDR'           => __( 'Direct connection (REMOTE_ADDR) – recommended', 'guard25' ),
			'HTTP_X_FORWARDED_FOR'  => __( 'X-Forwarded-For header (behind a proxy or load balancer)', 'guard25' ),
			'HTTP_CF_CONNECTING_IP' => __( 'CF-Connecting-IP header (behind Cloudflare)', 'guard25' ),
			'HTTP_X_REAL_IP'        => __( 'X-Real-IP header (behind nginx proxy)', 'guard25' ),
		);
	}

	/**
	 * Sanitizes the settings array. Must be idempotent: WordPress can run it
	 * twice on the first save.
	 *
	 * @param mixed $input Raw input.
	 * @return array<string, mixed>
	 */
	public static function sanitize( $input ) {
		$input    = is_array( $input ) ? $input : array();
		$defaults = self::defaults();
		$clean    = array();

		$clean['ip_blocking_enabled'] = ! empty( $input['ip_blocking_enabled'] );

		$clean['max_login_attempts'] = isset( $input['max_login_attempts'] )
			? min( 50, max( 1, absint( $input['max_login_attempts'] ) ) )
			: $defaults['max_login_attempts'];

		$clean['attempt_window'] = self::pick_int( $input, 'attempt_window', self::attempt_window_choices(), $defaults['attempt_window'] );

		$clean['lockout_duration'] = self::pick_int( $input, 'lockout_duration', self::lockout_duration_choices(), $defaults['lockout_duration'] );

		$clean['block_scope'] = ( isset( $input['block_scope'] ) && array_key_exists( $input['block_scope'], self::block_scope_choices() ) )
			? $input['block_scope']
			: $defaults['block_scope'];

		$clean['ip_source'] = ( isset( $input['ip_source'] ) && array_key_exists( $input['ip_source'], self::ip_source_choices() ) )
			? $input['ip_source']
			: $defaults['ip_source'];

		$clean['allowlist']       = self::sanitize_ip_list( isset( $input['allowlist'] ) ? $input['allowlist'] : array(), 'allowlist' );
		$clean['trusted_proxies'] = self::sanitize_ip_list( isset( $input['trusted_proxies'] ) ? $input['trusted_proxies'] : array(), 'trusted_proxies' );
		$clean['admin_networks']  = array_key_exists( 'admin_networks', (array) $input ) ? self::sanitize_admin_networks( $input['admin_networks'] ) : array_values( (array) self::get( 'admin_networks' ) );

		$clean['log_retention_days'] = isset( $input['log_retention_days'] )
			? min( 365, max( 7, absint( $input['log_retention_days'] ) ) )
			: $defaults['log_retention_days'];

		$clean['offsite_log'] = ! empty( $input['offsite_log'] );

		$clean['leaked_enabled'] = ! empty( $input['leaked_enabled'] );

		$roles                       = isset( $input['leaked_force_roles'] ) ? (array) $input['leaked_force_roles'] : array();
		$clean['leaked_force_roles'] = array_values( array_intersect( array_map( 'sanitize_key', $roles ), array_keys( self::role_choices() ) ) );

		$clean['twofa_enabled'] = ! empty( $input['twofa_enabled'] );

		$clean['twofa_mode'] = ( isset( $input['twofa_mode'] ) && array_key_exists( $input['twofa_mode'], self::twofa_mode_choices() ) )
			? $input['twofa_mode']
			: $defaults['twofa_mode'];

		$clean['twofa_grace_days'] = isset( $input['twofa_grace_days'] )
			? min( 30, max( 0, (int) $input['twofa_grace_days'] ) )
			: $defaults['twofa_grace_days'];

		$clean['scan_auto'] = ! empty( $input['scan_auto'] );

		$clean['notify_min_severity'] = ( isset( $input['notify_min_severity'] ) && array_key_exists( $input['notify_min_severity'], self::notify_severity_choices() ) )
			? $input['notify_min_severity']
			: $defaults['notify_min_severity'];

		$clean['notify_cooldown'] = self::pick_int( $input, 'notify_cooldown', self::notify_cooldown_choices(), $defaults['notify_cooldown'] );
		$clean['notify_users']    = ! empty( $input['notify_users'] );

		$emails                     = isset( $input['notify_recipients'] ) ? ( is_array( $input['notify_recipients'] ) ? $input['notify_recipients'] : preg_split( '/[\s,;]+/', (string) $input['notify_recipients'] ) ) : array();
		$clean['notify_recipients'] = array_slice( array_values( array_unique( array_filter( array_map( 'sanitize_email', (array) $emails ), 'is_email' ) ) ), 0, 10 );

		// Fields of features that are not on the form: keep what is saved.
		$saved = self::all();
		foreach ( self::FEATURE_KEYS as $feature => $keys ) {
			if ( ! self::shown( $feature ) ) {
				foreach ( $keys as $key ) {
					$clean[ $key ] = $saved[ $key ];
				}
			}
		}

		return $clean;
	}

	/**
	 * Returns the submitted integer if it is one of the allowed choices.
	 *
	 * @param array  $input    Raw input.
	 * @param string $key      Key.
	 * @param array  $choices  Allowed values as keys.
	 * @param int    $fallback Fallback.
	 * @return int
	 */
	private static function pick_int( $input, $key, $choices, $fallback ) {
		if ( ! isset( $input[ $key ] ) ) {
			return $fallback;
		}
		$value = absint( $input[ $key ] );
		return array_key_exists( $value, $choices ) ? $value : $fallback;
	}

	/**
	 * The admin network allowlist. A list that does not contain the address
	 * of the administrator who saves it is refused (the saved list stays),
	 * so nobody locks themselves out from the browser. WP-CLI has no address
	 * and is not checked.
	 *
	 * @param string|array $raw Raw value.
	 * @return string[]
	 */
	private static function sanitize_admin_networks( $raw ) {
		$networks = self::sanitize_ip_list( $raw, 'admin_networks' );
		if ( ! $networks || Request::is_cli() ) {
			return $networks;
		}
		$own = Request::client_ip();
		if ( '' !== $own && Request::ip_in_ranges( $own, $networks ) ) {
			return $networks;
		}
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error(
				self::OPTION,
				'guard25_admin_networks_own_ip',
				'' === $own
					? __( 'The admin networks were not saved: guard25 cannot tell your IP address, so the list could lock you out.', 'guard25' )
					/* translators: %s: IP address. */
					: sprintf( __( 'The admin networks were not saved: your own IP address %s is not in the list, so saving it would lock you out. Add your address or network.', 'guard25' ), $own )
			);
		}
		$saved = self::get( 'admin_networks' );
		return is_array( $saved ) ? array_values( $saved ) : array();
	}

	/**
	 * Turns a textarea (one entry per line) or an array into a list of valid
	 * IP addresses and CIDR ranges. Invalid entries are dropped with a notice.
	 *
	 * @param string|array $raw   Raw value.
	 * @param string       $field Field key, for the error notice.
	 * @return string[]
	 */
	private static function sanitize_ip_list( $raw, $field ) {
		$lines   = is_array( $raw ) ? $raw : preg_split( '/[\r\n,]+/', (string) $raw );
		$valid   = array();
		$invalid = array();

		foreach ( $lines as $line ) {
			$line = trim( sanitize_text_field( (string) $line ) );
			if ( '' === $line ) {
				continue;
			}
			$normalized = Request::normalize_range( $line );
			if ( '' === $normalized ) {
				$invalid[] = $line;
				continue;
			}
			$valid[] = $normalized;
		}

		if ( $invalid && function_exists( 'add_settings_error' ) ) {
			add_settings_error(
				self::OPTION,
				'guard25_invalid_' . $field,
				sprintf(
					/* translators: %s: comma-separated list of invalid entries. */
					__( 'These entries are not valid IP addresses or ranges and were removed: %s', 'guard25' ),
					implode( ', ', $invalid )
				)
			);
		}

		return array_values( array_unique( $valid ) );
	}
}
