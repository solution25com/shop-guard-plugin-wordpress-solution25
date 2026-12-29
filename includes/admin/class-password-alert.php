<?php
/**
 * Blocking pop-up on the user screens when a compromised password is entered.
 *
 * On profile.php, user-edit.php and user-new.php the new password is checked
 * before the form is sent. A compromised password opens a modal alert whose
 * only action is to choose a different password. If the check is bypassed,
 * the server still rejects the password and the reloaded page opens the same
 * alert.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Event_Log;
use guard25\Leaked_Passwords;
use guard25\Pwned_Passwords;

defined( 'ABSPATH' ) || exit;

/**
 * Password alert.
 */
final class Password_Alert {

	/**
	 * AJAX action and nonce action.
	 */
	const AJAX_ACTION = 'guard25_check_password';

	/**
	 * Checks allowed per user per minute.
	 */
	const RATE_LIMIT = 30;

	/**
	 * Screens that set passwords.
	 */
	const SCREENS = array( 'profile.php', 'user-edit.php', 'user-new.php' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( ! Leaked_Passwords::is_enabled() ) {
			return;
		}

		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'wp_ajax_' . self::AJAX_ACTION, array( $this, 'ajax_check' ) );
		foreach ( self::SCREENS as $screen ) {
			add_action( 'admin_footer-' . $screen, array( $this, 'render_modal' ) );
		}
	}

	/**
	 * Loads the script and style on the user screens.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue( $hook_suffix ) {
		if ( ! in_array( $hook_suffix, self::SCREENS, true ) ) {
			return;
		}

		wp_enqueue_style( 'guard25-password-alert', GUARD25_URL . 'assets/css/password-alert.css', array(), GUARD25_VERSION );
		wp_enqueue_script( 'guard25-password-alert', GUARD25_URL . 'assets/js/password-alert.js', array(), GUARD25_VERSION, true );
		wp_localize_script(
			'guard25-password-alert',
			'guard25PasswordAlert',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'action'  => self::AJAX_ACTION,
				'nonce'   => wp_create_nonce( self::AJAX_ACTION ),
			)
		);
	}

	/**
	 * Checks a password before the form is sent.
	 *
	 * @return void
	 */
	public function ajax_check() {
		check_ajax_referer( self::AJAX_ACTION );

		$user_id = get_current_user_id();
		$key     = 'guard25_pwcheck_' . $user_id;
		$used    = (int) get_transient( $key );
		if ( $used >= self::RATE_LIMIT ) {
			wp_send_json_error( array( 'code' => 'rate_limited' ), 429 );
		}
		set_transient( $key, $used + 1, MINUTE_IN_SECONDS );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be altered by sanitizing.
		$password = isset( $_POST['password'] ) ? (string) wp_unslash( $_POST['password'] ) : '';
		$count    = Pwned_Passwords::times_seen( $password );

		if ( $count ) {
			$where = isset( $_POST['screen'] ) ? sanitize_key( wp_unslash( $_POST['screen'] ) ) : 'profile';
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
						'stage'       => 'before_submit',
					),
				)
			);
		}

		wp_send_json_success(
			array(
				'leaked' => $count > 0,
				'count'  => number_format_i18n( (int) $count ),
			)
		);
	}

	/**
	 * Prints the alert. It opens on load when the server just rejected a password.
	 *
	 * @return void
	 */
	public function render_modal() {
		$rejected = Leaked_Passwords::last_rejected_count();
		$screen   = str_replace( '.php', '', isset( $GLOBALS['pagenow'] ) ? (string) $GLOBALS['pagenow'] : 'profile' );
		?>
		<div id="guard25-pw-alert" class="g25-pw-alert" role="alertdialog" aria-modal="true" aria-labelledby="g25-pw-alert-title" aria-describedby="g25-pw-alert-text" hidden
			data-open="<?php echo $rejected ? '1' : '0'; ?>" data-screen="<?php echo esc_attr( sanitize_key( $screen ) ); ?>">
			<div class="g25-pw-alert-box">
				<div class="g25-pw-alert-head">
					<span class="g25-pw-alert-icon" aria-hidden="true">!</span>
					<div>
						<p class="g25-pw-alert-kicker"><?php esc_html_e( 'Security alert', 'guard25' ); ?></p>
						<h2 id="g25-pw-alert-title"><?php esc_html_e( 'Password rejected: it is compromised', 'guard25' ); ?></h2>
					</div>
				</div>
				<div class="g25-pw-alert-body">
					<p id="g25-pw-alert-text">
						<?php
						printf(
							/* translators: %s: number of times the password was found. */
							esc_html__( 'This password appears %s times in leaked password lists from data breaches. Attackers try these passwords first, so it would let anyone into this account.', 'guard25' ),
							'<strong class="g25-pw-count">' . esc_html( number_format_i18n( $rejected ) ) . '</strong>'
						);
						?>
					</p>
					<p class="g25-pw-alert-strong"><?php esc_html_e( 'It was not saved. You must choose a different password.', 'guard25' ); ?></p>
					<button type="button" class="button button-primary button-hero g25-pw-alert-fix"><?php esc_html_e( 'Choose a different password', 'guard25' ); ?></button>
				</div>
			</div>
		</div>
		<?php
	}
}
