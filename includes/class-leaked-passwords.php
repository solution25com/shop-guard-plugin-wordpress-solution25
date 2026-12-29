<?php
/**
 * Leaked password protection.
 *
 * - Rejects passwords found in data breaches wherever a password is set.
 * - Checks existing passwords at login (WordPress only stores hashes, so
 *   login is the only moment the password can be checked) and flags users.
 * - Flagged users in the chosen roles must set a new password before they
 *   can use the dashboard; everyone else is warned.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Leaked passwords.
 */
final class Leaked_Passwords {

	/**
	 * User meta: set while the user's current password is known to be leaked.
	 * Value: array( 'count' => int, 'detected' => timestamp ).
	 */
	const META_FLAG = 'guard25_leaked_password';

	/**
	 * User meta: last check of the current password, to check at most once a day.
	 * Value: array( 'hash' => fingerprint of the stored hash, 'checked' => timestamp, 'count' => int ).
	 */
	const META_CHECK = 'guard25_password_check';

	/**
	 * Error code added to WP_Error objects.
	 */
	const ERROR_CODE = 'guard25_leaked_password';

	/**
	 * Passwords that passed validation in this request, by user ID. Lets
	 * profile_update re-check the new password without another HTTP request.
	 *
	 * @var array<int, string>
	 */
	private $validated = array();

	/**
	 * Times seen of the last password rejected in this request, 0 if none.
	 * Lets the profile screens open the alert after a rejected save.
	 *
	 * @var int
	 */
	private static $last_rejected = 0;

	/**
	 * Times seen of the last password rejected in this request.
	 *
	 * @return int
	 */
	public static function last_rejected_count() {
		return self::$last_rejected;
	}

	/**
	 * Whether the feature is on.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		return Cloud\Cloud::has( 'leaked_passwords' ) && Settings::get( 'leaked_enabled' );
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( ! self::is_enabled() ) {
			return;
		}

		// Reject leaked passwords when they are set.
		add_action( 'user_profile_update_errors', array( $this, 'check_profile_update' ), 10, 3 );
		add_action( 'validate_password_reset', array( $this, 'check_password_reset' ), 10, 2 );
		add_filter( 'rest_request_before_callbacks', array( $this, 'check_rest_request' ), 10, 3 );
		add_filter( 'woocommerce_registration_errors', array( $this, 'check_wc_registration' ), 10, 1 );
		add_action( 'woocommerce_after_checkout_validation', array( $this, 'check_wc_checkout' ), 10, 2 );
		add_action( 'woocommerce_save_account_details_errors', array( $this, 'check_wc_account_details' ), 10, 2 );

		// Check the current password at login.
		add_filter( 'authenticate', array( $this, 'check_on_login' ), 50, 3 );
		add_filter( 'login_redirect', array( $this, 'filter_login_redirect' ), 100, 3 );
		add_filter( 'woocommerce_login_redirect', array( $this, 'filter_wc_login_redirect' ), 100, 2 );

		// Keep the flag in sync when the password changes.
		add_action( 'wp_set_password', array( $this, 'on_set_password' ), 10, 2 );
		add_action( 'profile_update', array( $this, 'on_profile_update' ), 10, 2 );

		// Alert users who are not locked (locked users only see the lock screen, see Password_Lock).
		add_action( 'admin_notices', array( $this, 'render_admin_notice' ) );
		add_action( 'woocommerce_account_content', array( $this, 'render_wc_account_notice' ), 1 );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Rejecting leaked passwords
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Profile, user-edit and user-new screens.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param bool      $update Whether an existing user is updated.
	 * @param \stdClass $user   User data; user_pass holds the new plain-text password, if any.
	 * @return void
	 */
	public function check_profile_update( $errors, $update, $user ) {
		if ( empty( $user->user_pass ) ) {
			return;
		}
		$this->validate_password( $errors, (string) $user->user_pass, $update && isset( $user->ID ) ? (int) $user->ID : 0, 'profile' );
	}

	/**
	 * Password reset forms of WordPress (pass1) and WooCommerce (password_1).
	 * Both verify the reset key before this hook runs.
	 *
	 * @param \WP_Error         $errors Errors.
	 * @param \WP_User|\WP_Error $user  User.
	 * @return void
	 */
	public function check_password_reset( $errors, $user ) {
		if ( ! $errors instanceof \WP_Error || ! $user instanceof \WP_User ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The reset key is verified by core/WooCommerce; passwords must not be altered by sanitizing.
		$password = '';
		if ( isset( $_POST['pass1'] ) ) {
			$password = (string) wp_unslash( $_POST['pass1'] );
		} elseif ( isset( $_POST['password_1'] ) ) {
			$password = (string) wp_unslash( $_POST['password_1'] );
		}
		// phpcs:enable

		if ( '' !== $password ) {
			$this->validate_password( $errors, $password, $user->ID, 'password_reset' );
		}
	}

	/**
	 * REST API: creating or updating a user with a password
	 * (/wp/v2/users, /wp/v2/users/<id>, /wp/v2/users/me).
	 *
	 * Core ignores errors returned from rest_pre_insert_user, so the request
	 * is stopped before its callback runs. Only for logged-in users, so
	 * anonymous requests cannot trigger lookups.
	 *
	 * @param mixed            $response Response so far.
	 * @param array            $handler  Route handler.
	 * @param \WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public function check_rest_request( $response, $handler, $request ) {
		if ( is_wp_error( $response ) || ! $request instanceof \WP_REST_Request || ! is_user_logged_in() ) {
			return $response;
		}
		if ( ! in_array( $request->get_method(), array( 'POST', 'PUT', 'PATCH' ), true )
			|| ! preg_match( '#^/wp/v2/users(?:/(\d+|me))?$#', $request->get_route(), $matches ) ) {
			return $response;
		}

		$password = $request->get_param( 'password' );
		if ( ! is_string( $password ) || '' === $password ) {
			return $response;
		}

		$user_id = 0;
		if ( isset( $matches[1] ) ) {
			$user_id = 'me' === $matches[1] ? get_current_user_id() : (int) $matches[1];
		}

		$errors = new \WP_Error();
		if ( ! $this->validate_password( $errors, $password, $user_id, 'rest_api' ) ) {
			$errors->add_data( array( 'status' => 400 ) );
			return $errors;
		}
		return $response;
	}

	/**
	 * WooCommerce My Account registration (when customers choose a password).
	 *
	 * @param \WP_Error $errors Errors.
	 * @return \WP_Error
	 */
	public function check_wc_registration( $errors ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WooCommerce verifies the nonce; passwords must not be altered by sanitizing.
		$password = isset( $_POST['password'] ) ? (string) wp_unslash( $_POST['password'] ) : '';
		// phpcs:enable

		if ( '' !== $password && $errors instanceof \WP_Error ) {
			$this->validate_password( $errors, $password, 0, 'registration' );
		}
		return $errors;
	}

	/**
	 * WooCommerce checkout with "create an account".
	 *
	 * @param array     $data   Posted checkout data.
	 * @param \WP_Error $errors Errors.
	 * @return void
	 */
	public function check_wc_checkout( $data, $errors ) {
		if ( empty( $data['createaccount'] ) || empty( $data['account_password'] ) || ! $errors instanceof \WP_Error ) {
			return;
		}
		$this->validate_password( $errors, (string) $data['account_password'], 0, 'checkout' );
	}

	/**
	 * WooCommerce My Account → Account details.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param \stdClass $user   User data; user_pass holds the new plain-text password, if any.
	 * @return void
	 */
	public function check_wc_account_details( $errors, $user ) {
		if ( empty( $user->user_pass ) || ! $errors instanceof \WP_Error ) {
			return;
		}
		$this->validate_password( $errors, (string) $user->user_pass, isset( $user->ID ) ? (int) $user->ID : 0, 'account_details' );
	}

	/**
	 * Adds an error when the password is leaked.
	 *
	 * @param \WP_Error $errors   Errors to add to.
	 * @param string    $password Plain-text password.
	 * @param int       $user_id  User ID, 0 for new users.
	 * @param string    $where    Where the password was set, for the log.
	 * @return bool True if the password may be used.
	 */
	public function validate_password( $errors, $password, $user_id, $where ) {
		$count = Pwned_Passwords::times_seen( $password );

		if ( ! $count ) {
			// Not leaked, or the service is down (fail open).
			if ( $user_id && 0 === $count ) {
				$this->validated[ $user_id ] = $password;
			}
			return true;
		}

		self::$last_rejected = (int) $count;
		$errors->add( self::ERROR_CODE, self::rejection_message( $count ), array( 'form-field' => 'pass1' ) );

		Event_Log::log(
			'leaked_password_rejected',
			Event_Log::LOW,
			sprintf(
				/* translators: 1: number of data breaches, 2: where the password was entered (internal key). */
				__( 'A password found %1$s times in data breaches was rejected (%2$s).', 'guard25' ),
				number_format_i18n( $count ),
				$where
			),
			array(
				'user_id' => $user_id,
				'context' => array(
					'where'       => $where,
					'times_found' => $count,
				),
			)
		);

		return false;
	}

	/**
	 * Message shown when a leaked password is rejected.
	 *
	 * @param int $count Times seen in breaches.
	 * @return string
	 */
	public static function rejection_message( $count ) {
		return sprintf(
			/* translators: %s: number of times the password was found. */
			_n(
				'Rejected: this password is compromised. It appears %s time in leaked password lists, and attackers try these first. Choose a different password.',
				'Rejected: this password is compromised. It appears %s times in leaked password lists, and attackers try these first. Choose a different password.',
				$count,
				'guard25'
			),
			number_format_i18n( $count )
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Checking existing passwords
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Checks the password after it was verified. Never blocks the login.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username.
	 * @param string                  $password Plain-text password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function check_on_login( $user, $username, $password ) {
		if ( ! $user instanceof \WP_User || '' === (string) $password ) {
			return $user;
		}

		$this->evaluate( $user, (string) $password );

		// XML-RPC has no screen to show the lock on: refuse the leaked password outright.
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && self::must_change( $user ) ) {
			return new \WP_Error( Password_Lock::ERROR_CODE, __( 'This account is locked because its password is compromised. Log in on the website and set a new password.', 'guard25' ) );
		}

		return $user;
	}

	/**
	 * A password was set with wp_set_password() (reset, rehash on login, WP-CLI, other plugins).
	 *
	 * @param string $password Plain-text password.
	 * @param int    $user_id  User ID.
	 * @return void
	 */
	public function on_set_password( $password, $user_id ) {
		// Rehash during login: check_on_login() runs right after with the new hash.
		if ( doing_filter( 'authenticate' ) ) {
			return;
		}

		clean_user_cache( (int) $user_id );
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}

		$this->password_replaced( $user, (string) $password );
	}

	/**
	 * A profile was saved; re-check if the password changed.
	 *
	 * @param int      $user_id       User ID.
	 * @param \WP_User $old_user_data User before the update.
	 * @return void
	 */
	public function on_profile_update( $user_id, $old_user_data ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! $old_user_data instanceof \WP_User || $user->user_pass === $old_user_data->user_pass ) {
			return;
		}

		$this->password_replaced( $user, isset( $this->validated[ $user->ID ] ) ? $this->validated[ $user->ID ] : null );
	}

	/**
	 * Updates the state after a password change.
	 *
	 * If the new password passed validation in this request it is recorded
	 * as clean. Otherwise it is not checked now (the user's roles may not be
	 * set yet, for example while a user is being created); the next login
	 * checks it.
	 *
	 * @param \WP_User    $user     User, with the new password hash.
	 * @param string|null $password New plain-text password, if known.
	 * @return void
	 */
	private function password_replaced( $user, $password ) {
		if ( null !== $password && isset( $this->validated[ $user->ID ] ) && hash_equals( $this->validated[ $user->ID ], $password ) ) {
			$this->evaluate( $user, $password ); // Cached result from validation, no HTTP request.
			return;
		}

		delete_user_meta( $user->ID, self::META_CHECK );
		$this->clear_flag( $user );
	}

	/**
	 * Checks a user's current password (at most once a day while it is
	 * unchanged) and sets or clears the flag.
	 *
	 * @param \WP_User $user     User, with the current password hash.
	 * @param string   $password The user's current plain-text password.
	 * @return void
	 */
	private function evaluate( $user, $password ) {
		$fingerprint = wp_hash( $user->user_pass );
		$check       = get_user_meta( $user->ID, self::META_CHECK, true );

		if ( is_array( $check ) && isset( $check['hash'], $check['checked'], $check['count'] )
			&& hash_equals( (string) $check['hash'], $fingerprint )
			&& time() - (int) $check['checked'] < DAY_IN_SECONDS ) {
			$count = (int) $check['count'];
		} else {
			$count = Pwned_Passwords::times_seen( $password );
			if ( null === $count ) {
				return; // Service unavailable: keep the current state.
			}
			update_user_meta(
				$user->ID,
				self::META_CHECK,
				array(
					'hash'    => $fingerprint,
					'checked' => time(),
					'count'   => $count,
				)
			);
		}

		if ( $count > 0 ) {
			$this->set_flag( $user, $count );
		} else {
			$this->clear_flag( $user );
		}
	}

	/**
	 * Flags a user whose current password is leaked.
	 *
	 * @param \WP_User $user  User.
	 * @param int      $count Times seen in breaches.
	 * @return void
	 */
	private function set_flag( $user, $count ) {
		if ( get_user_meta( $user->ID, self::META_FLAG, true ) ) {
			return;
		}

		update_user_meta(
			$user->ID,
			self::META_FLAG,
			array(
				'count'    => (int) $count,
				'detected' => time(),
			)
		);

		$forced   = self::must_change( $user );
		$severity = Event_Log::MEDIUM;
		if ( $forced ) {
			$severity = user_can( $user, 'manage_options' ) ? Event_Log::CRITICAL : Event_Log::HIGH;
		}

		Event_Log::log(
			'leaked_password_login',
			$severity,
			sprintf(
				/* translators: 1: username, 2: number of times the password was found. */
				__( '%1$s uses a password found %2$s times in data breaches.', 'guard25' ),
				$user->user_login,
				number_format_i18n( $count )
			),
			array(
				'user_id' => $user->ID,
				'context' => array(
					'times_found' => (int) $count,
					'must_change' => $forced,
					'roles'       => array_values( (array) $user->roles ),
				),
			)
		);

		/**
		 * Fires when a user's current password is found in a data breach.
		 *
		 * @param int  $user_id User ID.
		 * @param int  $count   Times the password was found.
		 * @param bool $forced  Whether the user must change it before using the dashboard.
		 */
		do_action( 'guard25_leaked_password_detected', $user->ID, (int) $count, $forced );
	}

	/**
	 * Removes the flag after the password was replaced.
	 *
	 * @param \WP_User $user User.
	 * @return void
	 */
	private function clear_flag( $user ) {
		if ( ! get_user_meta( $user->ID, self::META_FLAG, true ) ) {
			return;
		}
		delete_user_meta( $user->ID, self::META_FLAG );

		Event_Log::log(
			'leaked_password_changed',
			Event_Log::INFO,
			sprintf(
				/* translators: %s: username. */
				__( '%s replaced a leaked password.', 'guard25' ),
				$user->user_login
			),
			array( 'user_id' => $user->ID )
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Forcing the change
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Whether the user is flagged.
	 *
	 * @param \WP_User $user User.
	 * @return array|false Flag data, or false.
	 */
	public static function get_flag( $user ) {
		$flag = $user instanceof \WP_User && $user->exists() ? get_user_meta( $user->ID, self::META_FLAG, true ) : false;
		return is_array( $flag ) ? $flag : false;
	}

	/**
	 * Whether the user is locked when the password is leaked.
	 *
	 * Anyone who can manage the site (administrators, super admins) is always
	 * locked; the setting adds more roles.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function in_forced_role( $user ) {
		if ( ! $user instanceof \WP_User || ! $user->exists() ) {
			return false;
		}
		if ( is_super_admin( $user->ID ) || user_can( $user, 'manage_options' ) ) {
			return true;
		}
		return (bool) array_intersect( (array) $user->roles, (array) Settings::get( 'leaked_force_roles' ) );
	}

	/**
	 * Whether the user is flagged and locked until the password is changed.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function must_change( $user ) {
		return self::get_flag( $user ) && self::in_forced_role( $user );
	}

	/**
	 * Where locked users land: every admin URL shows the lock screen.
	 *
	 * @return string
	 */
	public static function change_url() {
		return admin_url();
	}

	/**
	 * Sends locked users straight to the lock screen after logging in.
	 *
	 * @param string             $redirect_to Destination.
	 * @param string             $requested   Requested destination.
	 * @param \WP_User|\WP_Error $user        User.
	 * @return string
	 */
	public function filter_login_redirect( $redirect_to, $requested, $user ) {
		return $user instanceof \WP_User && self::must_change( $user ) ? self::change_url() : $redirect_to;
	}

	/**
	 * Same for the WooCommerce login form.
	 *
	 * @param string   $redirect Destination.
	 * @param \WP_User $user     User.
	 * @return string
	 */
	public function filter_wc_login_redirect( $redirect, $user ) {
		return $user instanceof \WP_User && self::must_change( $user ) ? self::change_url() : $redirect;
	}

	/**
	 * Headline used in alerts.
	 *
	 * @param int $count Times seen in breaches.
	 * @return string
	 */
	public static function alert_text( $count ) {
		return sprintf(
			/* translators: %s: number of times the password was found. */
			_n(
				'Your password is compromised. It appears %s time in leaked password lists that attackers use to break into accounts.',
				'Your password is compromised. It appears %s times in leaked password lists that attackers use to break into accounts.',
				(int) $count,
				'guard25'
			),
			number_format_i18n( (int) $count )
		);
	}

	/**
	 * Alerts flagged users who are not locked, on every dashboard screen.
	 * Locked users never get here: they only see the lock screen.
	 *
	 * @return void
	 */
	public function render_admin_notice() {
		$user = wp_get_current_user();
		$flag = self::get_flag( $user );
		if ( ! $flag || self::in_forced_role( $user ) ) {
			return;
		}

		global $pagenow;
		printf(
			'<div class="notice notice-error guard25-alert"><p><strong>%1$s</strong></p><p>%2$s %3$s</p>%4$s</div>',
			esc_html__( 'SECURITY ALERT', 'guard25' ),
			esc_html( self::alert_text( (int) $flag['count'] ) ),
			esc_html__( 'Anyone can log in as you with it. Change it now.', 'guard25' ),
			'profile.php' === $pagenow ? '' : '<p><a class="button button-primary" href="' . esc_url( admin_url( 'profile.php' ) . '#password' ) . '">' . esc_html__( 'Change my password now', 'guard25' ) . '</a></p>'
		);
	}

	/**
	 * Alerts flagged customers on every WooCommerce My Account page.
	 *
	 * @return void
	 */
	public function render_wc_account_notice() {
		$flag = self::get_flag( wp_get_current_user() );
		if ( ! $flag || ! function_exists( 'wc_print_notice' ) || ! function_exists( 'wc_get_account_endpoint_url' ) ) {
			return;
		}

		wc_print_notice(
			sprintf(
				'<strong>%1$s</strong> %2$s %3$s <a href="%4$s">%5$s</a>',
				esc_html__( 'SECURITY ALERT:', 'guard25' ),
				esc_html( self::alert_text( (int) $flag['count'] ) ),
				esc_html__( 'Anyone can log in to your account and order with it.', 'guard25' ),
				esc_url( wc_get_account_endpoint_url( 'edit-account' ) ),
				esc_html__( 'Change your password now.', 'guard25' )
			),
			'error'
		);
	}

	/**
	 * Users whose current password is flagged.
	 *
	 * @param int $limit How many to return.
	 * @return array{users: \WP_User[], total: int}
	 */
	public static function flagged_users( $limit = 5 ) {
		$query = new \WP_User_Query(
			array(
				'meta_key'    => self::META_FLAG, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Admin dashboard only.
				'number'      => $limit,
				'count_total' => true,
				'orderby'     => 'login',
			)
		);
		return array(
			'users' => $query->get_results(),
			'total' => (int) $query->get_total(),
		);
	}
}
