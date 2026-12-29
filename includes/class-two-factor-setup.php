<?php
/**
 * Two-factor setup form and recovery code display, used on the dashboard
 * page and on the setup lock screen.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor setup.
 */
final class Two_Factor_Setup {

	/**
	 * Nonce action prefix.
	 */
	const NONCE = 'guard25_2fa_activate';

	/**
	 * Registers the scripts and the shared stylesheet.
	 *
	 * @return void
	 */
	public static function register_assets() {
		wp_register_style( 'guard25-2fa', GUARD25_URL . 'assets/css/two-factor.css', array(), GUARD25_VERSION );
		wp_register_script( 'guard25-qrcode', GUARD25_URL . 'assets/vendor/qrcode-generator/qrcode.js', array(), '2.0.4', true );
		wp_register_script( 'guard25-2fa', GUARD25_URL . 'assets/js/two-factor.js', array( 'guard25-qrcode' ), GUARD25_VERSION, true );
	}

	/**
	 * Handles a submitted setup form.
	 *
	 * @param \WP_User $user Current user.
	 * @return array{submitted:bool, error:string, codes:string[]}
	 */
	public static function handle_activation( $user ) {
		$state = array(
			'submitted' => false,
			'error'     => '',
			'codes'     => array(),
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified right below.
		if ( ! isset( $_POST['guard25_2fa_action'] ) || 'activate' !== sanitize_key( wp_unslash( $_POST['guard25_2fa_action'] ) ) ) {
			return $state;
		}
		$state['submitted'] = true;

		$nonce = isset( $_POST['_guard25_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_guard25_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, self::NONCE . '_' . $user->ID ) ) {
			$state['error'] = __( 'The form expired. Enter the current code again.', 'guard25' );
			return $state;
		}

		$code   = isset( $_POST['guard25_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['guard25_2fa_code'] ) ) : '';
		$result = Two_Factor::activate( $user, $code );
		if ( is_wp_error( $result ) ) {
			$state['error'] = $result->get_error_message();
			return $state;
		}

		// This session proved the code; every other session of the account is thrown out.
		Two_Factor::verify_current_session( $user->ID );
		wp_destroy_other_sessions();

		$state['codes'] = $result;
		return $state;
	}

	/**
	 * Prints the setup steps and the form.
	 *
	 * @param \WP_User $user   Current user.
	 * @param string   $error  Error from the last submit.
	 * @param string   $action Form URL.
	 * @return void
	 */
	public static function render_form( $user, $error, $action ) {
		$secret = Two_Factor::pending_secret( $user->ID );
		$uri    = Totp::uri( $secret, $user->user_login, Two_Factor::issuer() );
		?>
		<div class="g25-2fa-setup">
			<?php if ( '' !== $error ) : ?>
				<div class="g25-2fa-error" role="alert"><?php echo esc_html( $error ); ?></div>
			<?php endif; ?>

			<ol class="g25-2fa-steps">
				<li>
					<strong><?php esc_html_e( 'Install an authenticator app on your phone.', 'guard25' ); ?></strong>
					<?php esc_html_e( 'For example Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden or Authy.', 'guard25' ); ?>
				</li>
				<li>
					<strong><?php esc_html_e( 'Scan this QR code with the app.', 'guard25' ); ?></strong>
					<div class="g25-2fa-qr" data-uri="<?php echo esc_attr( $uri ); ?>" data-title="<?php esc_attr_e( 'QR code for your authenticator app', 'guard25' ); ?>">
						<noscript><?php esc_html_e( 'The QR code needs JavaScript. Enter the key below in your app instead.', 'guard25' ); ?></noscript>
					</div>
					<p class="g25-2fa-key">
						<?php esc_html_e( 'Cannot scan it? Enter this key in the app:', 'guard25' ); ?>
						<code><?php echo esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ); ?></code>
					</p>
				</li>
				<li>
					<strong><?php esc_html_e( 'Enter the 6-digit code the app shows.', 'guard25' ); ?></strong>
					<form method="post" action="<?php echo esc_url( $action ); ?>" class="g25-2fa-form" autocomplete="off">
						<input type="hidden" name="guard25_2fa_action" value="activate" />
						<input type="hidden" name="_guard25_nonce" value="<?php echo esc_attr( wp_create_nonce( self::NONCE . '_' . $user->ID ) ); ?>" />
						<label class="screen-reader-text" for="g25-2fa-code"><?php esc_html_e( 'Code from the app', 'guard25' ); ?></label>
						<input type="text" id="g25-2fa-code" class="g25-code-input" name="guard25_2fa_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="123456" spellcheck="false" required />
						<button type="submit" class="g25-2fa-submit"><?php esc_html_e( 'Turn on two-factor login', 'guard25' ); ?></button>
					</form>
				</li>
			</ol>
		</div>
		<?php
	}

	/**
	 * Prints new recovery codes, shown only once.
	 *
	 * @param \WP_User $user     User.
	 * @param string[] $codes    Plain codes.
	 * @param string   $continue Where the Continue button goes.
	 * @return void
	 */
	public static function render_codes( $user, $codes, $continue ) {
		$heading = sprintf(
			/* translators: 1: site name, 2: username. */
			__( 'Recovery codes for %1$s (%2$s)', 'guard25' ),
			Two_Factor::issuer(),
			$user->user_login
		);
		?>
		<div class="g25-2fa-codes-box">
			<p class="g25-2fa-codes-warning">
				<strong><?php esc_html_e( 'Save these recovery codes now. They are shown only this once.', 'guard25' ); ?></strong>
				<?php esc_html_e( 'Each code works one time, instead of a code from the app. If you lose your phone and these codes, you are locked out of this account.', 'guard25' ); ?>
			</p>

			<ol class="g25-2fa-codes" data-heading="<?php echo esc_attr( $heading ); ?>">
				<?php foreach ( $codes as $code ) : ?>
					<li><code><?php echo esc_html( $code ); ?></code></li>
				<?php endforeach; ?>
			</ol>

			<p class="g25-2fa-codes-actions">
				<button type="button" class="g25-2fa-download" data-filename="<?php echo esc_attr( sanitize_file_name( 'recovery-codes-' . wp_parse_url( home_url(), PHP_URL_HOST ) . '.txt' ) ); ?>" hidden><?php esc_html_e( 'Download', 'guard25' ); ?></button>
				<button type="button" class="g25-2fa-copy" data-done="<?php esc_attr_e( 'Copied', 'guard25' ); ?>" hidden><?php esc_html_e( 'Copy', 'guard25' ); ?></button>
				<button type="button" class="g25-2fa-print" hidden><?php esc_html_e( 'Print', 'guard25' ); ?></button>
			</p>

			<label class="g25-2fa-confirm"><input type="checkbox" class="g25-2fa-saved" /> <?php esc_html_e( 'I saved my recovery codes somewhere safe, away from my phone.', 'guard25' ); ?></label>

			<p><a class="g25-2fa-continue" href="<?php echo esc_url( $continue ); ?>"><?php esc_html_e( 'Continue', 'guard25' ); ?></a></p>
		</div>
		<?php
	}
}
