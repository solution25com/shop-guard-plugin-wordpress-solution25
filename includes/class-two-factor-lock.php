<?php
/**
 * Locks accounts that must use two-factor login once their grace period is
 * over, until it is set up.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor setup lock.
 */
final class Two_Factor_Lock {

	/**
	 * Error code for refused requests.
	 */
	const ERROR_CODE = 'guard25_2fa_setup_required';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( ! Two_Factor::is_enabled() ) {
			return;
		}

		add_action( 'wp_login', array( $this, 'on_login' ), 20, 2 );
		// After the password lock (priority 0): a compromised password is fixed first.
		add_action( 'admin_init', array( $this, 'lock_admin' ), 1 );
		add_action( 'template_redirect', array( $this, 'lock_front_end' ), 1 );
		add_filter( 'rest_authentication_errors', array( $this, 'lock_rest' ), 102 );
	}

	/**
	 * Starts the grace period at login.
	 *
	 * @param string   $user_login Username.
	 * @param \WP_User $user       User.
	 * @return void
	 */
	public function on_login( $user_login, $user ) {
		if ( $user instanceof \WP_User ) {
			Two_Factor::start_grace_period( $user );
		}
	}

	/**
	 * The current user, if locked.
	 *
	 * @return \WP_User|null
	 */
	private static function locked_user() {
		$user = wp_get_current_user();
		return $user->exists() && Two_Factor::is_overdue( $user ) ? $user : null;
	}

	/**
	 * Short explanation used in API and AJAX errors.
	 *
	 * @return string
	 */
	private static function locked_message() {
		return __( 'This account is locked until two-factor login is set up. Log in to the dashboard to set it up.', 'guard25' );
	}

	/**
	 * Replaces every admin screen with the setup screen.
	 *
	 * @return void
	 */
	public function lock_admin() {
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			return;
		}

		Two_Factor::start_grace_period( $user );
		if ( ! Two_Factor::is_overdue( $user ) ) {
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

		$state = Two_Factor_Setup::handle_activation( $user );
		$this->render( $user, $state );
		exit;
	}

	/**
	 * Sends locked users from the front end to the setup screen.
	 *
	 * @return void
	 */
	public function lock_front_end() {
		if ( self::locked_user() ) {
			wp_safe_redirect( admin_url() );
			exit;
		}
	}

	/**
	 * Refuses REST API requests made with the browser login of a locked user.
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
	 * Prints the setup lock screen, or the recovery codes right after setup.
	 *
	 * @param \WP_User $user  Locked user.
	 * @param array    $state Result of the setup form.
	 * @return void
	 */
	private function render( $user, $state ) {
		Two_Factor_Setup::register_assets();
		$done = ! empty( $state['codes'] );

		Screen::render(
			array(
				'title'   => $done ? __( 'Two-factor login is on', 'guard25' ) : __( 'Account locked: two-factor login required', 'guard25' ),
				'kicker'  => $done ? __( 'Account unlocked', 'guard25' ) : __( 'Security lock', 'guard25' ),
				'heading' => $done ? __( 'Save your recovery codes', 'guard25' ) : __( 'Two-factor login is required', 'guard25' ),
				'tone'    => $done ? 'neutral' : 'alert',
				'icon'    => $done ? '#' : '!',
				'styles'  => array( 'guard25-2fa' ),
				'scripts' => array( 'guard25-2fa' ),
			),
			function () use ( $user, $state, $done ) {
				if ( $done ) {
					echo '<p class="g25-lock-lead">' . esc_html__( 'Two-factor login is on. From now on this account needs your password and a code from your phone, and every other session of the account was logged out.', 'guard25' ) . '</p>';
					Two_Factor_Setup::render_codes( $user, $state['codes'], admin_url() );
					return;
				}

				$deadline = Two_Factor::deadline( $user );
				?>
				<p class="g25-lock-lead">
					<?php
					printf(
						/* translators: %s: username. */
						esc_html__( 'A stolen password is enough to take over %s and this store. That is why this site requires a second step at login: a code from an app on your phone.', 'guard25' ),
						'<strong>' . esc_html( $user->user_login ) . '</strong>'
					);
					?>
				</p>
				<p class="g25-lock-locked">
					<?php
					$since = (int) get_user_meta( $user->ID, Two_Factor::META_REQUIRED, true );
					if ( Two_Factor::REQUIRED_NOW === $since ) {
						esc_html_e( 'Two-factor login was removed from this account by an administrator. The account is locked: the dashboard, the shop and the API stay closed to it until two-factor login is set up again.', 'guard25' );
					} elseif ( $deadline && (int) Settings::get( 'twofa_grace_days' ) > 0 ) {
						printf(
							/* translators: %s: date and time. */
							esc_html__( 'The time to set it up ran out on %s. This account is locked: the dashboard, the shop and the API stay closed to it until two-factor login is on.', 'guard25' ),
							esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $deadline ) )
						);
					} else {
						esc_html_e( 'This account is locked: the dashboard, the shop and the API stay closed to it until two-factor login is on.', 'guard25' );
					}
					?>
				</p>
				<?php
				Two_Factor_Setup::render_form( $user, $state['error'], admin_url() );
				?>
				<p class="g25-lock-logout"><a href="<?php echo esc_url( wp_logout_url() ); ?>"><?php esc_html_e( 'Log out instead', 'guard25' ); ?></a></p>
				<?php
			}
		);
	}
}
