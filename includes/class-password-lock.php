<?php
/**
 * Locks accounts whose password is compromised until a new one is set.
 *
 * A locked user sees one full-screen page on every admin URL, cannot open
 * the front end, admin AJAX or the REST API (cookie login), and can only
 * set a new password or log out.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Password lock screen.
 */
final class Password_Lock {

	/**
	 * Error code for requests refused because the account is locked.
	 */
	const ERROR_CODE = 'guard25_account_locked';

	/**
	 * Form action and nonce action.
	 */
	const ACTION = 'guard25_unlock';

	/**
	 * Minimum length of the new password.
	 */
	const MIN_LENGTH = 12;

	/**
	 * Leaked password checks.
	 *
	 * @var Leaked_Passwords
	 */
	private $leaked;

	/**
	 * Constructor.
	 *
	 * @param Leaked_Passwords $leaked The registered Leaked_Passwords instance.
	 */
	public function __construct( Leaked_Passwords $leaked ) {
		$this->leaked = $leaked;
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( ! Leaked_Passwords::is_enabled() ) {
			return;
		}

		add_action( 'admin_init', array( $this, 'lock_admin' ), 0 );
		add_action( 'template_redirect', array( $this, 'lock_front_end' ), 0 );
		add_filter( 'rest_authentication_errors', array( $this, 'lock_rest' ), 101 );
		add_action( 'admin_notices', array( $this, 'render_unlocked_notice' ) );
	}

	/**
	 * The current user, if locked.
	 *
	 * @return \WP_User|null
	 */
	private static function locked_user() {
		$user = wp_get_current_user();
		return Leaked_Passwords::must_change( $user ) ? $user : null;
	}

	/**
	 * Short explanation used in API and AJAX errors.
	 *
	 * @return string
	 */
	private static function locked_message() {
		return __( 'This account is locked because its password is compromised. Set a new password in the dashboard to unlock it.', 'guard25' );
	}

	/**
	 * Replaces every admin screen with the lock screen.
	 *
	 * @return void
	 */
	public function lock_admin() {
		$user = self::locked_user();
		if ( ! $user ) {
			return;
		}

		if ( wp_doing_ajax() ) {
			wp_send_json_error(
				array(
					'code'    => self::ERROR_CODE,
					'message' => self::locked_message(),
				),
				403
			);
		}

		$error = $this->maybe_unlock( $user );
		$this->render( $user, $error );
		exit;
	}

	/**
	 * Sends locked users from the front end to the lock screen.
	 *
	 * @return void
	 */
	public function lock_front_end() {
		if ( self::locked_user() ) {
			wp_safe_redirect( Leaked_Passwords::change_url() );
			exit;
		}
	}

	/**
	 * Refuses REST API requests made with the browser login of a locked user.
	 * Application passwords are separate credentials and keep working.
	 *
	 * @param \WP_Error|null|true $result Result so far.
	 * @return \WP_Error|null|true
	 */
	public function lock_rest( $result ) {
		if ( is_wp_error( $result ) || ! self::locked_user() ) {
			return $result;
		}
		if ( function_exists( 'rest_get_authenticated_app_password' ) && rest_get_authenticated_app_password() ) {
			return $result;
		}
		return new \WP_Error( self::ERROR_CODE, self::locked_message(), array( 'status' => 403 ) );
	}

	/**
	 * Handles the lock screen form. Redirects on success.
	 *
	 * @param \WP_User $user Locked user.
	 * @return string Error message, or '' when nothing was submitted.
	 */
	private function maybe_unlock( $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The nonce is verified right below.
		if ( ! isset( $_POST['guard25_action'] ) || self::ACTION !== sanitize_key( wp_unslash( $_POST['guard25_action'] ) ) ) {
			return '';
		}

		$nonce = isset( $_POST['_guard25_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_guard25_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, self::ACTION . '_' . $user->ID ) ) {
			return __( 'The form expired. Please enter your new password again.', 'guard25' );
		}

		// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be altered by sanitizing.
		$pass1 = isset( $_POST['guard25_pass1'] ) ? (string) wp_unslash( $_POST['guard25_pass1'] ) : '';
		$pass2 = isset( $_POST['guard25_pass2'] ) ? (string) wp_unslash( $_POST['guard25_pass2'] ) : '';
		// phpcs:enable

		if ( '' === $pass1 ) {
			return __( 'Enter a new password.', 'guard25' );
		}
		if ( $pass1 !== $pass2 ) {
			return __( 'The two passwords do not match.', 'guard25' );
		}
		if ( false !== strpos( $pass1, '\\' ) ) {
			return __( 'Passwords may not contain the character "\\".', 'guard25' );
		}
		$length = function_exists( 'mb_strlen' ) ? mb_strlen( $pass1 ) : strlen( $pass1 );
		if ( $length < self::MIN_LENGTH ) {
			return sprintf(
				/* translators: %d: minimum number of characters. */
				__( 'Too short. Use at least %d characters.', 'guard25' ),
				self::MIN_LENGTH
			);
		}
		if ( wp_check_password( $pass1, $user->user_pass, $user->ID ) ) {
			return __( 'That is your current, compromised password. Choose a different one.', 'guard25' );
		}

		$errors = new \WP_Error();
		if ( ! $this->leaked->validate_password( $errors, $pass1, $user->ID, 'lock_screen' ) ) {
			return $errors->get_error_message();
		}

		$result = wp_update_user(
			array(
				'ID'        => $user->ID,
				'user_pass' => $pass1,
			)
		);
		if ( is_wp_error( $result ) ) {
			return $result->get_error_message();
		}

		// Anyone else who logged in with the compromised password is thrown out.
		\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
		wp_set_auth_cookie( $user->ID, false );

		wp_safe_redirect( add_query_arg( 'guard25_unlocked', '1', admin_url() ) );
		exit;
	}

	/**
	 * Confirms the unlock on the next screen.
	 *
	 * @return void
	 */
	public function render_unlocked_notice() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		if ( empty( $_GET['guard25_unlocked'] ) ) {
			return;
		}
		printf(
			'<div class="notice notice-success is-dismissible"><p><strong>%1$s</strong> %2$s</p></div>',
			esc_html__( 'Account unlocked.', 'guard25' ),
			esc_html__( 'Your new password is set and every other session on this account was logged out.', 'guard25' )
		);
	}

	/**
	 * Prints the full-screen lock page.
	 *
	 * @param \WP_User $user  Locked user.
	 * @param string   $error Error from the last submit.
	 * @return void
	 */
	private function render( $user, $error ) {
		$flag  = Leaked_Passwords::get_flag( $user );
		$count = $flag ? (int) $flag['count'] : 0;

		wp_register_script( 'guard25-lock', GUARD25_URL . 'assets/js/lock-screen.js', array(), GUARD25_VERSION, true );

		Screen::render(
			array(
				'title'   => __( 'Account locked: compromised password', 'guard25' ),
				'kicker'  => __( 'Security lock', 'guard25' ),
				'heading' => __( 'Your password is compromised', 'guard25' ),
				'scripts' => array( 'guard25-lock' ),
			),
			function () use ( $user, $error, $count ) {
				?>
				<p class="g25-lock-lead">
					<?php
					printf(
						/* translators: 1: username, 2: number of times the password was found. */
						esc_html__( 'The password of %1$s appears %2$s times in leaked password lists from data breaches. Attackers run these lists against login pages automatically. Anyone who has this list can log in as you and take over this store.', 'guard25' ),
						'<strong>' . esc_html( $user->user_login ) . '</strong>',
						'<strong>' . esc_html( number_format_i18n( $count ) ) . '</strong>'
					);
					?>
				</p>
				<p class="g25-lock-locked">
					<?php esc_html_e( 'This account is locked. The dashboard, the shop and the API stay closed to it until you set a new password. Setting it also logs out every other session on this account.', 'guard25' ); ?>
				</p>

				<?php if ( '' !== $error ) : ?>
					<div class="g25-lock-error" role="alert"><?php echo esc_html( $error ); ?></div>
				<?php endif; ?>

				<form method="post" action="<?php echo esc_url( admin_url() ); ?>" class="g25-lock-form" autocomplete="off">
					<input type="hidden" name="guard25_action" value="<?php echo esc_attr( self::ACTION ); ?>" />
					<input type="hidden" name="_guard25_nonce" value="<?php echo esc_attr( wp_create_nonce( self::ACTION . '_' . $user->ID ) ); ?>" />
					<input type="text" name="username" value="<?php echo esc_attr( $user->user_login ); ?>" autocomplete="username" hidden />

					<label for="g25-pass1"><?php esc_html_e( 'New password', 'guard25' ); ?></label>
					<div class="g25-pass-row">
						<input type="password" id="g25-pass1" name="guard25_pass1" autocomplete="new-password" spellcheck="false" required minlength="<?php echo esc_attr( self::MIN_LENGTH ); ?>" />
						<button type="button" class="g25-toggle" data-show="<?php esc_attr_e( 'Show', 'guard25' ); ?>" data-hide="<?php esc_attr_e( 'Hide', 'guard25' ); ?>"><?php esc_html_e( 'Show', 'guard25' ); ?></button>
					</div>

					<label for="g25-pass2"><?php esc_html_e( 'Repeat new password', 'guard25' ); ?></label>
					<input type="password" id="g25-pass2" name="guard25_pass2" autocomplete="new-password" spellcheck="false" required data-mismatch="<?php esc_attr_e( 'The two passwords do not match.', 'guard25' ); ?>" />

					<button type="button" class="g25-generate"><?php esc_html_e( 'Generate a strong password', 'guard25' ); ?></button>

					<ul class="g25-rules">
						<li>
							<?php
							printf(
								/* translators: %d: minimum number of characters. */
								esc_html__( 'At least %d characters', 'guard25' ),
								(int) self::MIN_LENGTH
							);
							?>
						</li>
						<li><?php esc_html_e( 'Not in any known data breach (checked when you submit)', 'guard25' ); ?></li>
						<li><?php esc_html_e( 'Not your current password', 'guard25' ); ?></li>
					</ul>

					<button type="submit" class="g25-submit"><?php esc_html_e( 'Set new password and unlock', 'guard25' ); ?></button>
				</form>

				<p class="g25-lock-logout"><a href="<?php echo esc_url( wp_logout_url() ); ?>"><?php esc_html_e( 'Log out instead', 'guard25' ); ?></a></p>
				<?php
			}
		);
	}
}
