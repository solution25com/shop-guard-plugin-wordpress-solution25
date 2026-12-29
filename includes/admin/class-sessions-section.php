<?php
/**
 * "Login sessions" on the profile and user edit screens: where the user is
 * logged in, and links to end a session or all other sessions. An
 * administrator can end the sessions of other users.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Sessions;

defined( 'ABSPATH' ) || exit;

/**
 * Sessions on the profile screens.
 */
final class Sessions_Section {

	/**
	 * admin-post action.
	 */
	const ACTION = 'guard25_session_end';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'show_user_profile', array( $this, 'render' ), 30 );
		add_action( 'edit_user_profile', array( $this, 'render' ), 30 );
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handle' ) );
		add_action( 'admin_notices', array( $this, 'notice' ) );
	}

	/**
	 * Whether the current user may manage the sessions of a user.
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	private static function can_manage( $user_id ) {
		$user_id = (int) $user_id;
		if ( get_current_user_id() === $user_id ) {
			return is_user_logged_in();
		}
		return current_user_can( Admin::CAPABILITY ) && current_user_can( 'edit_user', $user_id );
	}

	/**
	 * Signed link that ends a session ("others" for all other sessions).
	 *
	 * @param int    $user_id User.
	 * @param string $session Session ID or "others".
	 * @return string
	 */
	private static function end_url( $user_id, $session ) {
		return wp_nonce_url(
			add_query_arg(
				array(
					'action'  => self::ACTION,
					'user_id' => (int) $user_id,
					'session' => $session,
				),
				admin_url( 'admin-post.php' )
			),
			self::ACTION . '_' . (int) $user_id
		);
	}

	/**
	 * Prints the sessions.
	 *
	 * @param \WP_User $profile_user User being shown.
	 * @return void
	 */
	public function render( $profile_user ) {
		if ( ! $profile_user instanceof \WP_User || ! self::can_manage( $profile_user->ID ) ) {
			return;
		}
		$own      = get_current_user_id() === (int) $profile_user->ID;
		$sessions = Sessions::all( $profile_user->ID );
		$format   = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$others   = count( \WP_Session_Tokens::get_instance( $profile_user->ID )->get_all() ) - ( $own ? 1 : 0 );
		?>
		<h2 id="guard25-sessions"><?php esc_html_e( 'Login sessions', 'guard25' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php echo esc_html( $own ? __( 'Where you are logged in', 'guard25' ) : __( 'Where this user is logged in', 'guard25' ) ); ?></th>
				<td>
					<?php if ( ! Sessions::supported( $profile_user->ID ) ) : ?>
						<p class="description"><?php esc_html_e( 'Sessions are stored by another plugin on this site, so they cannot be listed one by one.', 'guard25' ); ?></p>
					<?php elseif ( ! $sessions ) : ?>
						<p><?php esc_html_e( 'No active sessions.', 'guard25' ); ?></p>
					<?php else : ?>
						<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Logged in', 'guard25' ); ?></th>
									<th><?php esc_html_e( 'IP address', 'guard25' ); ?></th>
									<th><?php esc_html_e( 'Browser', 'guard25' ); ?></th>
									<th><?php esc_html_e( 'Expires', 'guard25' ); ?></th>
									<th><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'guard25' ); ?></span></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $sessions as $session ) : ?>
									<tr>
										<td><?php echo esc_html( $session['login'] ? wp_date( $format, $session['login'] ) : '–' ); ?></td>
										<td><code><?php echo esc_html( '' !== $session['ip'] ? $session['ip'] : '–' ); ?></code></td>
										<td><?php echo esc_html( '' !== $session['ua'] ? $session['ua'] : '–' ); ?></td>
										<td><?php echo esc_html( wp_date( $format, $session['expiration'] ) ); ?></td>
										<td>
											<?php if ( $session['current'] ) : ?>
												<strong><?php esc_html_e( 'This session', 'guard25' ); ?></strong>
											<?php else : ?>
												<a class="button button-small" href="<?php echo esc_url( self::end_url( $profile_user->ID, $session['id'] ) ); ?>"><?php esc_html_e( 'End', 'guard25' ); ?></a>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					<?php endif; ?>
					<?php if ( $others > 0 ) : ?>
						<p>
							<a class="button" href="<?php echo esc_url( self::end_url( $profile_user->ID, 'others' ) ); ?>" onclick="<?php echo esc_attr( 'return window.confirm(' . wp_json_encode( $own ? __( 'Log out everywhere else?', 'guard25' ) : __( 'Log this user out everywhere?', 'guard25' ) ) . ');' ); ?>">
								<?php echo esc_html( $own ? __( 'End all other sessions', 'guard25' ) : __( 'End all sessions', 'guard25' ) ); ?>
							</a>
						</p>
					<?php endif; ?>
					<p class="description"><?php esc_html_e( 'Other sessions end by themselves after a two-factor change. Ended sessions are recorded in the activity log.', 'guard25' ); ?></p>
				</td>
			</tr>
		</table>
		<?php
	}

	/**
	 * Ends a session or all other sessions.
	 *
	 * @return void
	 */
	public function handle() {
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0;
		check_admin_referer( self::ACTION . '_' . $user_id );
		if ( ! $user_id || ! get_userdata( $user_id ) || ! self::can_manage( $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'guard25' ), '', array( 'response' => 403 ) );
		}
		$session = isset( $_GET['session'] ) ? sanitize_key( wp_unslash( $_GET['session'] ) ) : '';
		$own     = get_current_user_id() === $user_id;
		if ( 'others' === $session ) {
			$ended = Sessions::end_others( $user_id, $own ? 'others' : 'admin' );
		} else {
			$ended = Sessions::end( $user_id, $session ) ? 1 : 0;
		}
		wp_safe_redirect(
			add_query_arg(
				array( 'guard25_sessions' => $ended ),
				$own ? admin_url( 'profile.php' ) : add_query_arg( 'user_id', $user_id, admin_url( 'user-edit.php' ) )
			) . '#guard25-sessions'
		);
		exit;
	}

	/**
	 * Result of the last action.
	 *
	 * @return void
	 */
	public function notice() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		if ( ! isset( $_GET['guard25_sessions'] ) ) {
			return;
		}
		$count = absint( $_GET['guard25_sessions'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		printf(
			'<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>',
			esc_attr( $count ? 'success' : 'warning' ),
			esc_html(
				$count
					/* translators: %d: number of sessions. */
					? sprintf( _n( '%d session ended.', '%d sessions ended.', $count, 'guard25' ), $count )
					: __( 'No session was ended.', 'guard25' )
			)
		);
	}
}
