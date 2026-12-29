<?php
/**
 * Two-factor login step, and server-side enforcement on every request.
 *
 * Flow: the password is checked as usual; for accounts with two-factor login
 * no session is created. Instead a second page asks for the code. Only after
 * the code is accepted is the session created, marked as verified.
 *
 * Every request with a browser session of a two-factor account must carry
 * that mark. A session without it (opened before two-factor was turned on,
 * or by a plugin that logs users in another way) is ended on the spot.
 *
 * Password logins that cannot show the code page (XML-RPC, AJAX and REST
 * logins, for example JWT plugins) are refused. Application passwords are
 * separate credentials, created from a verified session, and keep working.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor login.
 */
final class Two_Factor_Login {

	/**
	 * The wp-login.php action of the code form.
	 */
	const ACTION = 'guard25_2fa';

	/**
	 * Error code: the password was right, but this kind of login cannot ask for the code.
	 */
	const ERROR_REFUSED = 'guard25_2fa_required';

	/**
	 * Error code passed to wp_login_failed for a wrong code.
	 */
	const ERROR_INVALID = 'guard25_2fa_invalid';

	/**
	 * Seconds to enter the code after the password.
	 */
	const CHALLENGE_TTL = 600;

	/**
	 * Wrong codes before the password must be entered again.
	 */
	const MAX_ATTEMPTS = 5;

	/**
	 * Wrong codes for one account (from any IP) before its logins are paused.
	 */
	const ACCOUNT_LIMIT = 10;

	/**
	 * How long logins of that account stay paused, in seconds.
	 */
	const ACCOUNT_PAUSE = 900;

	/**
	 * User whose password was accepted in this request and who still needs the code.
	 *
	 * @var int
	 */
	private $pending_user = 0;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( ! Two_Factor::is_enabled() ) {
			return;
		}

		add_filter( 'authenticate', array( $this, 'filter_authenticate' ), 10000 );
		add_filter( 'send_auth_cookies', array( $this, 'hold_cookies' ), 10, 6 );
		add_action( 'wp_login', array( $this, 'interrupt_login' ), PHP_INT_MIN, 2 );
		add_action( 'login_form_' . self::ACTION, array( $this, 'handle_code' ) );
		add_filter( 'wp_login_errors', array( $this, 'login_errors' ) );

		add_filter( 'attach_session_information', array( Two_Factor::class, 'filter_session_information' ), 10, 2 );
		add_action( 'init', array( $this, 'enforce_verified_session' ), -9998 );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Password step
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Runs after the password was checked (and after IP blocking).
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public function filter_authenticate( $user ) {
		if ( ! $user instanceof \WP_User || ! Two_Factor::is_active_for( $user ) ) {
			return $user;
		}

		// Application passwords are separate credentials; WP-CLI has full access anyway.
		if ( did_action( 'application_password_did_authenticate' ) || Request::is_cli() ) {
			return $user;
		}

		$channel = '';
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			$channel = 'XML-RPC';
		} elseif ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_is_json_request() ) {
			$channel = 'REST API';
		} elseif ( wp_doing_ajax() ) {
			$channel = 'AJAX';
		}

		if ( '' !== $channel ) {
			Event_Log::log(
				'twofa_refused',
				Event_Log::HIGH,
				sprintf(
					/* translators: 1: username, 2: XML-RPC, REST API or AJAX. */
					__( 'The correct password of %1$s was used over %2$s, which cannot ask for the two-factor code. The login was refused.', 'guard25' ),
					$user->user_login,
					$channel
				),
				array(
					'user_id' => $user->ID,
					'context' => array( 'channel' => $channel ),
				)
			);
			return new \WP_Error( self::ERROR_REFUSED, __( 'This account uses two-factor login. Log in on the login page, or use an application password for apps and the API.', 'guard25' ) );
		}

		$this->pending_user = $user->ID;
		return $user;
	}

	/**
	 * Stops WordPress from sending the login cookie before the code is entered,
	 * and ends the session it just created.
	 *
	 * @param bool   $send       Whether to send the cookies.
	 * @param int    $expire     Cookie expiry.
	 * @param int    $expiration Session expiry.
	 * @param int    $user_id    User ID.
	 * @param string $scheme     Cookie scheme.
	 * @param string $token      Session token.
	 * @return bool
	 */
	public function hold_cookies( $send, $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ) {
		if ( ! $this->pending_user || (int) $user_id !== $this->pending_user ) {
			return $send;
		}
		if ( '' !== (string) $token ) {
			\WP_Session_Tokens::get_instance( $this->pending_user )->destroy( $token );
		}
		return false;
	}

	/**
	 * Shows the code page instead of finishing the login.
	 *
	 * @param string   $user_login Username.
	 * @param \WP_User $user       User.
	 * @return void
	 */
	public function interrupt_login( $user_login, $user ) {
		if ( ! $user instanceof \WP_User || $this->pending_user !== $user->ID ) {
			return;
		}

		$token = $this->create_challenge( $user );
		$this->render_code_page( $user, $token, '' );
		exit;
	}

	/**
	 * Stores a one-time token that links the password step to the code step.
	 *
	 * @param \WP_User $user User.
	 * @return string The token, for the form.
	 */
	private function create_challenge( $user ) {
		// phpcs:disable WordPress.Security.NonceVerification -- The login form was verified by WordPress; we only read where to go next.
		$redirect = '';
		if ( isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) {
			$redirect = esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) );
		} elseif ( isset( $_POST['redirect'] ) && is_string( $_POST['redirect'] ) ) {
			$redirect = esc_url_raw( wp_unslash( $_POST['redirect'] ) ); // WooCommerce login form.
		}

		$token = wp_generate_password( 40, false, false );
		update_user_meta(
			$user->ID,
			Two_Factor::META_LOGIN,
			array(
				'hash'     => self::hash_token( $token ),
				'expires'  => time() + self::CHALLENGE_TTL,
				'attempts' => 0,
				'remember' => ! empty( $_POST['rememberme'] ),
				'redirect' => $redirect,
				'source'   => isset( $_POST['woocommerce-login-nonce'] ) ? 'wc' : 'wp',
				'interim'  => ! empty( $_REQUEST['interim-login'] ),
			)
		);
		// phpcs:enable

		return $token;
	}

	/**
	 * Hash of a challenge token, as stored.
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private static function hash_token( $token ) {
		return hash_hmac( 'sha256', (string) $token, wp_salt( 'nonce' ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Code step
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Handles the code form on wp-login.php?action=guard25_2fa.
	 *
	 * @return void
	 */
	public function handle_code() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- The one-time challenge token below does the job of a nonce (the user is not logged in yet).
		$user_id = isset( $_POST['guard25_uid'] ) ? absint( $_POST['guard25_uid'] ) : 0;
		$token   = isset( $_POST['guard25_token'] ) ? sanitize_text_field( wp_unslash( $_POST['guard25_token'] ) ) : '';
		$code    = isset( $_POST['guard25_code'] ) ? sanitize_text_field( wp_unslash( $_POST['guard25_code'] ) ) : '';
		// phpcs:enable

		$user      = $user_id ? get_userdata( $user_id ) : false;
		$challenge = $user ? get_user_meta( $user_id, Two_Factor::META_LOGIN, true ) : null;

		if ( ! $user || ! is_array( $challenge ) || empty( $challenge['hash'] ) || '' === $token
			|| ! hash_equals( (string) $challenge['hash'], self::hash_token( $token ) )
			|| time() > (int) $challenge['expires'] || ! Two_Factor::is_active_for( $user ) ) {
			$this->back_to_login( 'expired' );
		}

		if ( self::is_paused( $user->ID ) ) {
			delete_user_meta( $user->ID, Two_Factor::META_LOGIN );
			$this->back_to_login( 'paused', $challenge );
		}

		if ( '' === trim( $code ) ) {
			$this->render_code_page( $user, $token, __( 'Enter the code.', 'guard25' ) );
			exit;
		}

		$method = Two_Factor::check_code( $user, $code );
		if ( false === $method ) {
			$challenge['attempts'] = (int) $challenge['attempts'] + 1;
			$this->record_wrong_code( $user, $challenge['attempts'] );

			$ip = Request::client_ip();
			if ( '' !== $ip && IP_Blocker::get_active_block( $ip ) ) {
				delete_user_meta( $user->ID, Two_Factor::META_LOGIN );
				wp_safe_redirect( wp_login_url() ); // Shows the block page.
				exit;
			}
			if ( self::is_paused( $user->ID ) ) {
				delete_user_meta( $user->ID, Two_Factor::META_LOGIN );
				$this->back_to_login( 'paused', $challenge );
			}
			if ( $challenge['attempts'] >= self::MAX_ATTEMPTS ) {
				delete_user_meta( $user->ID, Two_Factor::META_LOGIN );
				$this->back_to_login( 'too_many', $challenge );
			}

			update_user_meta( $user->ID, Two_Factor::META_LOGIN, $challenge );
			$left = self::MAX_ATTEMPTS - $challenge['attempts'];
			$this->render_code_page(
				$user,
				$token,
				Two_Factor::wrong_code_message() . ' ' . sprintf(
					/* translators: %d: attempts left. */
					_n( '%d attempt left, then you must enter your password again.', '%d attempts left, then you must enter your password again.', $left, 'guard25' ),
					$left
				)
			);
			exit;
		}

		delete_user_meta( $user->ID, Two_Factor::META_LOGIN );
		delete_transient( self::pause_key( $user->ID ) );
		$this->complete_login( $user, $challenge );
	}

	/**
	 * Logs a wrong code, counts it towards IP blocking and pauses the account
	 * after too many.
	 *
	 * @param \WP_User $user    User.
	 * @param int      $attempt Attempt number for this login.
	 * @return void
	 */
	private function record_wrong_code( $user, $attempt ) {
		Event_Log::log(
			'twofa_failed',
			Event_Log::HIGH,
			sprintf(
				/* translators: 1: username, 2: attempt number. */
				__( 'Wrong two-factor code for %1$s after the correct password (attempt %2$d). If this was not the account owner, the password is known to someone else.', 'guard25' ),
				$user->user_login,
				$attempt
			),
			array( 'user_id' => $user->ID )
		);

		$key   = self::pause_key( $user->ID );
		$fails = (int) get_transient( $key ) + 1;
		set_transient( $key, $fails, self::ACCOUNT_PAUSE );

		if ( self::ACCOUNT_LIMIT === $fails ) {
			Event_Log::log(
				'twofa_paused',
				Event_Log::CRITICAL,
				sprintf(
					/* translators: 1: username, 2: number of wrong codes, 3: minutes. */
					__( 'Logins of %1$s are paused for %3$d minutes after %2$d wrong two-factor codes. Someone who knows the password is guessing codes: change the password of this account now.', 'guard25' ),
					$user->user_login,
					self::ACCOUNT_LIMIT,
					(int) ( self::ACCOUNT_PAUSE / MINUTE_IN_SECONDS )
				),
				array( 'user_id' => $user->ID )
			);
		}

		/** This action is documented in wp-includes/pluggable.php */
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as wp_authenticate() would.
		do_action( 'wp_login_failed', $user->user_login, new \WP_Error( self::ERROR_INVALID, Two_Factor::wrong_code_message() ) );
	}

	/**
	 * Transient key counting wrong codes for an account.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	private static function pause_key( $user_id ) {
		return 'guard25_2fa_fails_' . (int) $user_id;
	}

	/**
	 * Whether logins of the account are paused after too many wrong codes.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private static function is_paused( $user_id ) {
		return (int) get_transient( self::pause_key( $user_id ) ) >= self::ACCOUNT_LIMIT;
	}

	/**
	 * Creates the verified session and sends the user on.
	 *
	 * @param \WP_User $user      User.
	 * @param array    $challenge Stored challenge.
	 * @return void
	 */
	private function complete_login( $user, $challenge ) {
		Two_Factor::trust_request( $user->ID );
		wp_set_auth_cookie( $user->ID, ! empty( $challenge['remember'] ) );
		wp_set_current_user( $user->ID );

		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as wp_signon() would.

		if ( ! empty( $challenge['interim'] ) ) {
			$this->render_interim_success();
			exit;
		}

		wp_safe_redirect( $this->redirect_after_login( $user, $challenge ) );
		exit;
	}

	/**
	 * Where to go after the code, following the rules of wp-login.php.
	 *
	 * @param \WP_User $user      User.
	 * @param array    $challenge Stored challenge.
	 * @return string
	 */
	private function redirect_after_login( $user, $challenge ) {
		$requested = isset( $challenge['redirect'] ) ? (string) $challenge['redirect'] : '';

		if ( isset( $challenge['source'] ) && 'wc' === $challenge['source'] && function_exists( 'wc_get_page_permalink' ) ) {
			$account  = wc_get_page_permalink( 'myaccount' );
			$redirect = apply_filters( 'woocommerce_login_redirect', '' !== $requested ? $requested : $account, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WooCommerce hook.
			return wp_validate_redirect( $redirect, $account );
		}

		$redirect_to = '' !== $requested ? $requested : admin_url();
		/** This filter is documented in wp-login.php */
		$redirect_to = apply_filters( 'login_redirect', $redirect_to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.

		if ( ( '' === $redirect_to || 'wp-admin/' === $redirect_to || admin_url() === $redirect_to ) && ! $user->has_cap( 'edit_posts' ) ) {
			$redirect_to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
		}

		return wp_validate_redirect( $redirect_to, admin_url() );
	}

	/**
	 * Sends the visitor back to the login form with a message.
	 *
	 * @param string     $state     expired, too_many or paused.
	 * @param array|null $challenge Stored challenge, to keep the destination.
	 * @return void
	 */
	private function back_to_login( $state, $challenge = null ) {
		$redirect = is_array( $challenge ) && ! empty( $challenge['redirect'] ) ? (string) $challenge['redirect'] : '';
		wp_safe_redirect( add_query_arg( 'guard25_2fa', $state, wp_login_url( $redirect ) ) );
		exit;
	}

	/**
	 * Shows why the visitor is back on the login form.
	 *
	 * @param \WP_Error $errors Login errors.
	 * @return \WP_Error
	 */
	public function login_errors( $errors ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$state = isset( $_GET['guard25_2fa'] ) ? sanitize_key( wp_unslash( $_GET['guard25_2fa'] ) ) : '';

		$messages = array(
			'expired'  => __( 'Your two-factor login expired or was already used. Log in again.', 'guard25' ),
			'too_many' => __( 'Too many wrong two-factor codes. Log in again with your password.', 'guard25' ),
			'paused'   => sprintf(
				/* translators: %d: minutes. */
				__( 'Too many wrong two-factor codes for this account. Its logins are paused for %d minutes.', 'guard25' ),
				(int) ( self::ACCOUNT_PAUSE / MINUTE_IN_SECONDS )
			),
		);

		if ( isset( $messages[ $state ] ) && $errors instanceof \WP_Error ) {
			$errors->add( 'guard25_2fa_' . $state, $messages[ $state ] );
		}
		return $errors;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Enforcement on every request
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Ends browser sessions of two-factor accounts that were not opened with
	 * the code.
	 *
	 * @return void
	 */
	public function enforce_verified_session() {
		if ( Request::is_cli() ) {
			return;
		}

		$user = wp_get_current_user();
		if ( ! $user->exists() || ! Two_Factor::is_active_for( $user ) ) {
			return;
		}

		// Only browser logins carry a session; application passwords do not.
		$cookie = wp_parse_auth_cookie( '', 'logged_in' );
		if ( ! $cookie || empty( $cookie['token'] ) || $cookie['username'] !== $user->user_login ) {
			return;
		}

		if ( Two_Factor::is_session_verified( $user->ID, $cookie['token'] ) ) {
			Two_Factor::trust_request( $user->ID );
			return;
		}

		\WP_Session_Tokens::get_instance( $user->ID )->destroy( $cookie['token'] );
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );

		Event_Log::log(
			'twofa_session_ended',
			Event_Log::HIGH,
			sprintf(
				/* translators: %s: username. */
				__( 'A session of %s that was not opened with the two-factor code was logged out.', 'guard25' ),
				$user->user_login
			),
			array(
				'user_id'  => $user->ID,
				'username' => $user->user_login,
			)
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Pages
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Prints the code page.
	 *
	 * @param \WP_User $user  User.
	 * @param string   $token Challenge token.
	 * @param string   $error Error message.
	 * @return void
	 */
	private function render_code_page( $user, $token, $error ) {
		$secret_ok = false !== Two_Factor::secret( $user->ID );
		$left      = Two_Factor::recovery_count( $user->ID );

		Screen::render(
			array(
				'title'   => __( 'Two-factor login', 'guard25' ),
				'kicker'  => __( 'Step 2 of 2', 'guard25' ),
				'heading' => __( 'Enter your authentication code', 'guard25' ),
				'icon'    => '#',
				'tone'    => 'neutral',
			),
			function () use ( $user, $token, $error, $secret_ok, $left ) {
				?>
				<p class="g25-lock-lead">
					<?php
					printf(
						/* translators: 1: site name, 2: username. */
						esc_html__( 'Your password was correct. Now open your authenticator app and enter the 6-digit code for %1$s (%2$s).', 'guard25' ),
						'<strong>' . esc_html( Two_Factor::issuer() ) . '</strong>',
						'<strong>' . esc_html( $user->user_login ) . '</strong>'
					);
					?>
				</p>

				<?php if ( ! $secret_ok ) : ?>
					<div class="g25-lock-locked"><?php esc_html_e( 'Codes from the app cannot be checked because the security keys of this site changed. Log in with a recovery code, then set up two-factor login again.', 'guard25' ); ?></div>
				<?php endif; ?>

				<?php if ( '' !== $error ) : ?>
					<div class="g25-lock-error" role="alert"><?php echo esc_html( $error ); ?></div>
				<?php endif; ?>

				<form method="post" action="<?php echo esc_url( site_url( 'wp-login.php?action=' . self::ACTION, 'login_post' ) ); ?>" class="g25-lock-form" autocomplete="off">
					<input type="hidden" name="guard25_uid" value="<?php echo esc_attr( $user->ID ); ?>" />
					<input type="hidden" name="guard25_token" value="<?php echo esc_attr( $token ); ?>" />

					<label for="g25-code"><?php esc_html_e( 'Authentication code', 'guard25' ); ?></label>
					<input type="text" id="g25-code" class="g25-code-input" name="guard25_code" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" maxlength="20" required autofocus />

					<p class="g25-hint">
						<?php
						printf(
							/* translators: %d: number of recovery codes left. */
							esc_html( _n( 'Lost your phone? Enter one of your recovery codes instead (%d left).', 'Lost your phone? Enter one of your recovery codes instead (%d left).', $left, 'guard25' ) ),
							(int) $left
						);
						?>
					</p>

					<button type="submit" class="g25-submit"><?php esc_html_e( 'Verify and log in', 'guard25' ); ?></button>
				</form>

				<p class="g25-lock-logout"><a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( 'Cancel and log in as someone else', 'guard25' ); ?></a></p>
				<?php
			}
		);
	}

	/**
	 * Tells the "session expired" login popup in the dashboard that the login
	 * worked, so it closes (same body class as wp-login.php).
	 *
	 * @return void
	 */
	private function render_interim_success() {
		nocache_headers();
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php bloginfo( 'charset' ); ?>" />
	<title><?php esc_html_e( 'Logged in', 'guard25' ); ?></title>
</head>
<body class="login interim-login interim-login-success">
	<p class="message"><?php esc_html_e( 'You have logged in successfully.', 'guard25' ); ?></p>
</body>
</html>
		<?php
	}
}
