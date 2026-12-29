<?php
/**
 * Admin network allowlist: the login page, the dashboard and every login of
 * an administrator only from the networks listed in Settings → IP
 * addresses → Admin networks.
 *
 * - wp-login.php and wp-admin refuse other addresses (except password
 *   protected posts, logout and privacy confirmations on wp-login.php, and
 *   admin-ajax.php and admin-post.php, which public forms and the shop use).
 * - Users who can manage the site (manage_options) cannot log in from other
 *   addresses, by form, XML-RPC or the REST API (application passwords),
 *   and an existing session counts as logged out there.
 * - Trusted proxies decide the visitor address as everywhere in guard25;
 *   the IP blocking allowlist does not open the admin.
 *
 * Way out: define( 'GUARD25_ADMIN_ALLOWLIST_DISABLE', true ); in
 * wp-config.php, or wp guard25 admin-networks clear. WP-CLI, cron and
 * installs are never restricted.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Admin network allowlist.
 */
final class Admin_Allowlist {

	/**
	 * WP_Error code of a refused login.
	 */
	const ERROR_CODE = 'guard25_admin_network';

	/**
	 * wp-login.php actions that stay open: password protected posts, logout
	 * and privacy request confirmations.
	 */
	const OPEN_LOGIN_ACTIONS = array( 'postpass', 'logout', 'confirmaction' );

	/**
	 * wp-admin scripts that stay open: public forms and the shop use them.
	 */
	const OPEN_ADMIN_SCRIPTS = array( 'admin-ajax.php', 'admin-post.php' );

	/**
	 * Refusals waiting to be logged at the end of the request (logging while
	 * WordPress works out the current user would ask for it again).
	 *
	 * @var array<int, array{0: string, 1: string, 2: array<string, mixed>}>
	 */
	private $pending = array();

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'init', array( $this, 'guard_admin' ), -9998 );
		add_action( 'login_init', array( $this, 'guard_login_page' ), 0 );
		add_filter( 'authenticate', array( $this, 'filter_authenticate' ), 10001 );
		add_action( 'wp_authenticate_application_password_errors', array( $this, 'filter_application_password' ), 10, 2 );
		add_filter( 'determine_current_user', array( $this, 'filter_current_user' ), 9999 );
		add_action( 'shutdown', array( $this, 'flush' ), 0 );
	}

	/**
	 * Whether a user can manage the site, from the roles alone: no
	 * capability filter runs while WordPress works out the current user.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function is_manager( \WP_User $user ) {
		return ! empty( $user->allcaps['manage_options'] ) || ( is_multisite() && is_super_admin( $user->ID ) );
	}

	/**
	 * The listed networks.
	 *
	 * @return string[]
	 */
	public static function networks() {
		return array_values( array_filter( array_map( 'strval', (array) Settings::get( 'admin_networks' ) ) ) );
	}

	/**
	 * Whether the allowlist is switched off with the constant.
	 *
	 * @return bool
	 */
	public static function is_disabled_by_constant() {
		return defined( 'GUARD25_ADMIN_ALLOWLIST_DISABLE' ) && GUARD25_ADMIN_ALLOWLIST_DISABLE;
	}

	/**
	 * Whether the allowlist applies to this request.
	 *
	 * @return bool
	 */
	public static function applies() {
		return ! self::is_disabled_by_constant() && ! Request::is_cli() && ! wp_doing_cron() && ! wp_installing() && (bool) self::networks();
	}

	/**
	 * Whether an address is in one of the networks. An unknown address is not.
	 *
	 * @param string   $ip       IP address.
	 * @param string[] $networks Networks.
	 * @return bool
	 */
	public static function allows( $ip, array $networks ) {
		return '' !== (string) $ip && Request::ip_in_ranges( (string) $ip, $networks );
	}

	/**
	 * Whether the visitor is outside the networks.
	 *
	 * @return bool
	 */
	private static function outside() {
		return self::applies() && ! self::allows( Request::client_ip(), self::networks() );
	}

	/**
	 * Whether a wp-login.php action stays open.
	 *
	 * @param string $action Action.
	 * @return bool
	 */
	public static function login_action_open( $action ) {
		return in_array( (string) $action, self::OPEN_LOGIN_ACTIONS, true );
	}

	/**
	 * Whether a wp-admin script stays open.
	 *
	 * @param string $script Script file name.
	 * @return bool
	 */
	public static function admin_script_open( $script ) {
		return in_array( basename( (string) $script ), self::OPEN_ADMIN_SCRIPTS, true );
	}

	/**
	 * Refuses wp-admin from outside the networks.
	 *
	 * @return void
	 */
	public function guard_admin() {
		if ( ! is_admin() || ! self::outside() ) {
			return;
		}
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		if ( self::admin_script_open( $script ) ) {
			return;
		}
		$this->deny( 'admin' );
	}

	/**
	 * Refuses wp-login.php from outside the networks.
	 *
	 * @return void
	 */
	public function guard_login_page() {
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only reads which page is asked for.
		if ( self::login_action_open( $action ) || ! self::outside() ) {
			return;
		}
		$this->deny( 'login' );
	}

	/**
	 * Refuses logins of site managers from outside the networks (login
	 * forms, XML-RPC, anything that calls wp_authenticate()).
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public function filter_authenticate( $user ) {
		if ( ! $user instanceof \WP_User || ! self::is_manager( $user ) || ! self::outside() ) {
			return $user;
		}
		$this->log_refused( $user, 'login' );
		return new \WP_Error( self::ERROR_CODE, self::message() );
	}

	/**
	 * Refuses application passwords of site managers from outside the networks.
	 *
	 * @param \WP_Error $error Errors so far.
	 * @param \WP_User  $user  User.
	 * @return void
	 */
	public function filter_application_password( $error, $user = null ) {
		if ( ! $error instanceof \WP_Error || ! $user instanceof \WP_User || ! self::is_manager( $user ) || ! self::outside() ) {
			return;
		}
		$this->log_refused( $user, 'application_password' );
		$error->add( self::ERROR_CODE, self::message() );
	}

	/**
	 * A session of a site manager from outside the networks counts as logged
	 * out (cookies, application passwords and other ways of logging in).
	 *
	 * @param int|false $user_id User so far.
	 * @return int|false
	 */
	public function filter_current_user( $user_id ) {
		if ( ! $user_id || ! self::applies() ) {
			return $user_id;
		}
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! self::is_manager( $user ) || self::allows( Request::client_ip(), self::networks() ) ) {
			return $user_id;
		}
		$this->log_refused( $user, 'session' );
		return 0;
	}

	/**
	 * Message for a refused visitor.
	 *
	 * @return string
	 */
	public static function message() {
		$ip = Request::client_ip();
		return sprintf(
			/* translators: %s: IP address. */
			__( 'ACCESS DENIED. The administration of this site can only be used from approved networks, and your IP address %s is not one of them. This incident has been logged.', 'guard25' ),
			'' !== $ip ? $ip : __( 'unknown', 'guard25' )
		);
	}

	/**
	 * Stops the request with 403.
	 *
	 * @param string $where admin or login.
	 * @return void
	 */
	private function deny( $where ) {
		$ip     = Request::client_ip();
		$bucket = 'guard25_anb_' . md5( $ip . '|' . $where );
		if ( ! get_transient( $bucket ) ) {
			set_transient( $bucket, 1, 10 * MINUTE_IN_SECONDS );
			$this->pending[] = array(
				Event_Log::LOW,
				'admin' === $where
					/* translators: %s: IP address. */
					? sprintf( __( 'The dashboard was opened from %s, outside the admin networks, and refused.', 'guard25' ), '' !== $ip ? $ip : __( 'an unknown address', 'guard25' ) )
					/* translators: %s: IP address. */
					: sprintf( __( 'The login page was opened from %s, outside the admin networks, and refused.', 'guard25' ), '' !== $ip ? $ip : __( 'an unknown address', 'guard25' ) ),
				array(
					'user_id'  => 0,
					'username' => '',
					'context'  => array( 'where' => $where ),
				),
			);
		}
		nocache_headers();
		wp_die(
			'<h1>' . esc_html__( '403 – Access denied', 'guard25' ) . '</h1><p>' . esc_html( self::message() ) . '</p>',
			esc_html__( '403 – Access denied', 'guard25' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Logs a refused login or session of a site manager, at most once per
	 * user and address every 10 minutes.
	 *
	 * @param \WP_User $user User.
	 * @param string   $how  login, application_password or session.
	 * @return void
	 */
	private function log_refused( \WP_User $user, $how ) {
		$ip     = Request::client_ip();
		$bucket = 'guard25_anr_' . md5( $user->ID . '|' . $ip . '|' . $how );
		if ( get_transient( $bucket ) ) {
			return;
		}
		set_transient( $bucket, 1, 10 * MINUTE_IN_SECONDS );
		$texts = array(
			/* translators: 1: user login, 2: IP address. */
			'login'                => __( 'Login of %1$s from %2$s refused: the address is outside the admin networks.', 'guard25' ),
			/* translators: 1: user login, 2: IP address. */
			'application_password' => __( 'Application password of %1$s used from %2$s and refused: the address is outside the admin networks.', 'guard25' ),
			/* translators: 1: user login, 2: IP address. */
			'session'              => __( 'Session of %1$s used from %2$s and treated as logged out: the address is outside the admin networks.', 'guard25' ),
		);
		$this->pending[] = array(
			Event_Log::HIGH,
			sprintf( $texts[ $how ], $user->user_login, '' !== $ip ? $ip : __( 'an unknown address', 'guard25' ) ),
			array(
				'user_id'  => (int) $user->ID,
				'username' => $user->user_login,
				'context'  => array( 'where' => $how ),
			),
		);
	}

	/**
	 * Logs the refusals of this request.
	 *
	 * @return void
	 */
	public function flush() {
		for ( $round = 0; $this->pending && $round < 3; $round++ ) {
			$pending       = $this->pending;
			$this->pending = array();
			foreach ( $pending as $entry ) {
				Event_Log::log( 'admin_network_blocked', $entry[0], $entry[1], $entry[2] );
			}
		}
	}
}
