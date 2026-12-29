<?php
/**
 * Two-factor login in the dashboard: the user's own page, the profile
 * section, the Users list column, reminders and the admin reset.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Event_Log;
use guard25\Two_Factor;
use guard25\Two_Factor_Setup;

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor screens.
 */
final class Two_Factor_Page {

	/**
	 * Page slug (under Users, or Profile for users who cannot list users).
	 */
	const PAGE = 'guard25-2fa';

	/**
	 * The admin-post.php action that removes two-factor login from another user.
	 */
	const RESET_ACTION = 'guard25_2fa_reset';

	/**
	 * Hook suffix of the page.
	 *
	 * @var string
	 */
	private $hook = '';

	/**
	 * Result of the last form submit.
	 *
	 * @var array{error:string, codes:string[]}
	 */
	private $state = array(
		'error' => '',
		'codes' => array(),
	);

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'add_page' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'admin_notices', array( $this, 'render_banner' ) );
		add_action( 'show_user_profile', array( $this, 'render_profile_section' ), 5 );
		add_action( 'edit_user_profile', array( $this, 'render_profile_section' ), 5 );
		add_action( 'admin_post_' . self::RESET_ACTION, array( $this, 'handle_reset' ) );
		add_filter( 'manage_users_columns', array( $this, 'add_column' ) );
		add_filter( 'manage_users_custom_column', array( $this, 'render_column' ), 10, 3 );
	}

	/**
	 * URL of the page for the current user.
	 *
	 * @param array $args Extra query args.
	 * @return string
	 */
	public static function page_url( $args = array() ) {
		$parent = current_user_can( 'edit_users' ) ? 'users.php' : 'profile.php';
		return add_query_arg( array_merge( array( 'page' => self::PAGE ), $args ), admin_url( $parent ) );
	}

	/**
	 * Adds the page.
	 *
	 * @return void
	 */
	public function add_page() {
		$this->hook = (string) add_users_page(
			__( 'Two-factor login', 'guard25' ),
			__( 'Two-factor login', 'guard25' ),
			'read',
			self::PAGE,
			array( $this, 'render' )
		);

		if ( $this->hook ) {
			add_action( 'load-' . $this->hook, array( $this, 'handle' ) );
		}
	}

	/**
	 * Loads assets on the page and the user screens.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue( $hook_suffix ) {
		if ( in_array( $hook_suffix, array( 'users.php', 'profile.php', 'user-edit.php' ), true ) ) {
			wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
		}
		if ( $hook_suffix === $this->hook ) {
			Two_Factor_Setup::register_assets();
			wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
			wp_enqueue_style( 'guard25-2fa' );
			wp_enqueue_script( 'guard25-2fa' );
		}
	}

	/*
	 * ---------------------------------------------------------------------
	 * The user's own page
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Handles the forms before the page renders.
	 *
	 * @return void
	 */
	public function handle() {
		$user = wp_get_current_user();
		if ( ! $user->exists() || ! Two_Factor::is_enabled() ) {
			return;
		}

		if ( ! Two_Factor::is_active_for( $user ) ) {
			$result               = Two_Factor_Setup::handle_activation( $user );
			$this->state['error'] = $result['error'];
			$this->state['codes'] = $result['codes'];
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified right below.
		$action = isset( $_POST['guard25_2fa_action'] ) ? sanitize_key( wp_unslash( $_POST['guard25_2fa_action'] ) ) : '';
		if ( ! in_array( $action, array( 'regenerate', 'deactivate' ), true ) ) {
			return;
		}
		check_admin_referer( 'guard25_2fa_' . $action . '_' . $user->ID );

		if ( 'deactivate' === $action && Two_Factor::is_required( $user ) ) {
			$this->state['error'] = __( 'This site requires two-factor login for your account. It cannot be turned off.', 'guard25' );
			return;
		}

		$code = isset( $_POST['guard25_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['guard25_2fa_code'] ) ) : '';
		if ( false === Two_Factor::check_code( $user, $code ) ) {
			$this->state['error'] = Two_Factor::wrong_code_message();
			return;
		}

		if ( 'regenerate' === $action ) {
			$this->state['codes'] = Two_Factor::new_recovery_codes( $user->ID );
			Event_Log::log(
				'twofa_codes_regenerated',
				Event_Log::INFO,
				sprintf(
					/* translators: %s: username. */
					__( '%s created new recovery codes. The old codes no longer work.', 'guard25' ),
					$user->user_login
				)
			);
			return;
		}

		Two_Factor::deactivate( $user, 'self' );
		wp_safe_redirect( self::page_url( array( 'guard25_2fa_off' => 1 ) ) );
		exit;
	}

	/**
	 * Renders the page.
	 *
	 * @return void
	 */
	public function render() {
		$user = wp_get_current_user();
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Two-factor login', 'guard25' ); ?></h1>

			<?php
			if ( ! Two_Factor::is_enabled() ) {
				echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Two-factor login is turned off for this site in the guard25 settings.', 'guard25' ) . '</p></div></div>';
				return;
			}

			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			if ( ! empty( $_GET['guard25_2fa_off'] ) && ! Two_Factor::is_active_for( $user ) ) {
				echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Two-factor login is off.', 'guard25' ) . '</strong> ' . esc_html__( 'Your account is protected by its password alone again. Anyone who gets that password can log in as you.', 'guard25' ) . '</p></div>';
			}

			if ( $this->state['codes'] ) {
				echo '<div class="notice notice-success inline"><p><strong>' . esc_html__( 'Two-factor login is on.', 'guard25' ) . '</strong> ' . esc_html__( 'From now on, logging in needs your password and a code from your phone.', 'guard25' ) . '</p></div>';
				Two_Factor_Setup::render_codes( $user, $this->state['codes'], self::page_url() );
				echo '</div>';
				return;
			}

			if ( Two_Factor::is_active_for( $user ) ) {
				$this->render_active( $user );
			} else {
				$this->render_setup( $user );
			}
			?>
		</div>
		<?php
	}

	/**
	 * Page content while two-factor login is off.
	 *
	 * @param \WP_User $user Current user.
	 * @return void
	 */
	private function render_setup( $user ) {
		$deadline = Two_Factor::deadline( $user );

		if ( Two_Factor::is_required( $user ) ) {
			echo '<div class="guard25-banner"><strong>' . esc_html__( 'REQUIRED', 'guard25' ) . '</strong> ';
			if ( $deadline ) {
				printf(
					/* translators: 1: time left, 2: date and time. */
					esc_html__( 'This site requires two-factor login for your account. Set it up within %1$s. On %2$s this account will be locked out of the dashboard, the shop and the API until it is set up.', 'guard25' ),
					'<strong>' . esc_html( human_time_diff( time(), $deadline ) ) . '</strong>',
					'<strong>' . esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $deadline ) ) . '</strong>'
				);
			} else {
				esc_html_e( 'This site requires two-factor login for your account.', 'guard25' );
			}
			echo '</div>';
		} else {
			echo '<p>' . esc_html__( 'With two-factor login, a stolen password is not enough to get into your account: logging in also needs a code from an app on your phone.', 'guard25' ) . '</p>';
		}

		echo '<div class="guard25-card">';
		Two_Factor_Setup::render_form( $user, $this->state['error'], self::page_url() );
		echo '</div>';
	}

	/**
	 * Page content while two-factor login is on.
	 *
	 * @param \WP_User $user Current user.
	 * @return void
	 */
	private function render_active( $user ) {
		$since = (int) get_user_meta( $user->ID, Two_Factor::META_ENABLED, true );
		$left  = Two_Factor::recovery_count( $user->ID );

		if ( '' !== $this->state['error'] ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html( $this->state['error'] ) . '</p></div>';
		}
		?>
		<div class="guard25-card">
			<p>
				<span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'On', 'guard25' ); ?></span>
				<?php
				printf(
					/* translators: %s: date. */
					esc_html__( 'Since %s. Logging in needs your password and a code from your authenticator app.', 'guard25' ),
					esc_html( wp_date( get_option( 'date_format' ), $since ) )
				);
				?>
			</p>
			<p>
				<?php if ( $left <= Two_Factor::RECOVERY_LOW ) : ?>
					<span class="guard25-badge guard25-badge-critical"><?php echo esc_html( number_format_i18n( $left ) ); ?></span>
				<?php else : ?>
					<span class="guard25-badge guard25-badge-ok"><?php echo esc_html( number_format_i18n( $left ) ); ?></span>
				<?php endif; ?>
				<?php echo esc_html( _n( 'recovery code left.', 'recovery codes left.', $left, 'guard25' ) ); ?>
			</p>
		</div>

		<div class="guard25-card">
			<h2><?php esc_html_e( 'New recovery codes', 'guard25' ); ?></h2>
			<p><?php esc_html_e( 'Creates 10 new codes. Your current codes stop working.', 'guard25' ); ?></p>
			<?php $this->render_code_form( $user, 'regenerate', __( 'Create new recovery codes', 'guard25' ), 'button-primary' ); ?>
		</div>

		<div class="guard25-card">
			<h2><?php esc_html_e( 'Turn off two-factor login', 'guard25' ); ?></h2>
			<?php if ( Two_Factor::is_required( $user ) ) : ?>
				<p><?php esc_html_e( 'This site requires two-factor login for your account. It cannot be turned off.', 'guard25' ); ?></p>
			<?php else : ?>
				<p><?php esc_html_e( 'Your account goes back to being protected by its password alone.', 'guard25' ); ?></p>
				<?php $this->render_code_form( $user, 'deactivate', __( 'Turn off two-factor login', 'guard25' ), 'guard25-button-danger' ); ?>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * A form that needs a current code to confirm an action.
	 *
	 * @param \WP_User $user   Current user.
	 * @param string   $action Action key.
	 * @param string   $label  Button label.
	 * @param string   $class  Extra button class.
	 * @return void
	 */
	private function render_code_form( $user, $action, $label, $class ) {
		$id = 'guard25-2fa-' . $action;
		?>
		<form method="post" action="<?php echo esc_url( self::page_url() ); ?>" class="guard25-inline-form" autocomplete="off">
			<?php wp_nonce_field( 'guard25_2fa_' . $action . '_' . $user->ID ); ?>
			<input type="hidden" name="guard25_2fa_action" value="<?php echo esc_attr( $action ); ?>" />
			<label for="<?php echo esc_attr( $id ); ?>"><?php esc_html_e( 'Current code from the app', 'guard25' ); ?></label>
			<input type="text" id="<?php echo esc_attr( $id ); ?>" name="guard25_2fa_code" inputmode="numeric" autocomplete="one-time-code" class="regular-text g25-code-input" maxlength="20" required />
			<button type="submit" class="button <?php echo esc_attr( $class ); ?>"><?php echo esc_html( $label ); ?></button>
		</form>
		<?php
	}

	/*
	 * ---------------------------------------------------------------------
	 * Status everywhere else
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Status of a user as a label and badge class.
	 *
	 * @param \WP_User $user User.
	 * @return array{0:string, 1:string}
	 */
	public static function status( $user ) {
		if ( Two_Factor::is_active_for( $user ) ) {
			return array( __( 'On', 'guard25' ), 'ok' );
		}
		if ( ! Two_Factor::is_required( $user ) ) {
			return array( __( 'Off', 'guard25' ), 'low' );
		}
		if ( Two_Factor::is_overdue( $user ) ) {
			return array( __( 'Locked: not set up', 'guard25' ), 'critical' );
		}
		$deadline = Two_Factor::deadline( $user );
		if ( $deadline ) {
			return array(
				sprintf(
					/* translators: %s: time left. */
					__( 'Required: %s left', 'guard25' ),
					human_time_diff( time(), $deadline )
				),
				'high',
			);
		}
		return array( __( 'Required: not set up', 'guard25' ), 'high' );
	}

	/**
	 * Red reminders on every dashboard screen.
	 *
	 * @return void
	 */
	public function render_banner() {
		if ( ! Two_Factor::is_enabled() ) {
			return;
		}

		$screen = get_current_screen();
		if ( $screen && $screen->id === $this->hook ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		if ( $screen && 'user-edit' === $screen->id && ! empty( $_GET['guard25_2fa_reset'] ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Two-factor login was removed from this account and all of its sessions were logged out. If the account must use two-factor login, it has to be set up again right after the next login.', 'guard25' ) . '</p></div>';
		}

		$user = wp_get_current_user();

		if ( Two_Factor::is_active_for( $user ) ) {
			$left = Two_Factor::recovery_count( $user->ID );
			if ( $left > Two_Factor::RECOVERY_LOW ) {
				return;
			}
			$text = 0 === $left
				? __( 'You have no recovery codes left. If you lose your phone, you are locked out of this account.', 'guard25' )
				: sprintf(
					/* translators: %d: number of codes. */
					_n( 'Only %d recovery code left. If you lose your phone and run out of codes, you are locked out of this account.', 'Only %d recovery codes left. If you lose your phone and run out of codes, you are locked out of this account.', $left, 'guard25' ),
					$left
				);
			$this->print_alert( __( 'RECOVERY CODES RUNNING OUT', 'guard25' ), $text, __( 'Create new recovery codes', 'guard25' ) );
			return;
		}

		$deadline = Two_Factor::deadline( $user );
		if ( ! $deadline ) {
			return;
		}
		$this->print_alert(
			__( 'TWO-FACTOR LOGIN REQUIRED', 'guard25' ),
			sprintf(
				/* translators: 1: time left, 2: date and time. */
				__( 'A stolen password is enough to take over this account. Set up two-factor login within %1$s. On %2$s this account will be locked out of the dashboard, the shop and the API until it is set up.', 'guard25' ),
				human_time_diff( time(), $deadline ),
				wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $deadline )
			),
			__( 'Set up two-factor login now', 'guard25' )
		);
	}

	/**
	 * Prints a red, non-dismissible alert with a button to the page.
	 *
	 * @param string $title  Title.
	 * @param string $text   Text.
	 * @param string $button Button label.
	 * @return void
	 */
	private function print_alert( $title, $text, $button ) {
		printf(
			'<div class="notice notice-error guard25-alert"><p><strong>%1$s</strong></p><p>%2$s</p><p><a class="button button-primary" href="%3$s">%4$s</a></p></div>',
			esc_html( $title ),
			esc_html( $text ),
			esc_url( self::page_url() ),
			esc_html( $button )
		);
	}

	/**
	 * Section on the profile and user edit screens.
	 *
	 * @param \WP_User $profile_user User being shown.
	 * @return void
	 */
	public function render_profile_section( $profile_user ) {
		if ( ! Two_Factor::is_enabled() ) {
			return;
		}

		$own    = get_current_user_id() === $profile_user->ID;
		$status = self::status( $profile_user );
		?>
		<h2 id="guard25-2fa"><?php esc_html_e( 'Two-factor login', 'guard25' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Status', 'guard25' ); ?></th>
				<td>
					<span class="guard25-badge guard25-badge-<?php echo esc_attr( $status[1] ); ?>"><?php echo esc_html( $status[0] ); ?></span>
					<?php if ( $own ) : ?>
						<a class="button" href="<?php echo esc_url( self::page_url() ); ?>">
							<?php echo esc_html( Two_Factor::is_active_for( $profile_user ) ? __( 'Manage two-factor login', 'guard25' ) : __( 'Set up two-factor login', 'guard25' ) ); ?>
						</a>
					<?php elseif ( Two_Factor::is_active_for( $profile_user ) && self::can_reset( $profile_user->ID ) ) : ?>
						<a class="button guard25-button-danger" href="<?php echo esc_url( self::reset_url( $profile_user->ID ) ); ?>" onclick="<?php echo esc_attr( 'return window.confirm(' . wp_json_encode( __( 'Remove two-factor login from this account? All of its sessions are logged out. Only do this if the owner lost their phone and recovery codes, and you confirmed who they are.', 'guard25' ) ) . ');' ); ?>">
							<?php esc_html_e( 'Remove two-factor login', 'guard25' ); ?>
						</a>
						<p class="description"><?php esc_html_e( 'For an owner who lost both their phone and recovery codes. If the account must use two-factor login, it is locked right after its next login until it is set up again.', 'guard25' ); ?></p>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	/**
	 * Whether the current user may remove two-factor login from another user.
	 *
	 * @param int $user_id Target user.
	 * @return bool
	 */
	private static function can_reset( $user_id ) {
		return get_current_user_id() !== (int) $user_id
			&& current_user_can( 'manage_options' )
			&& current_user_can( 'edit_user', $user_id );
	}

	/**
	 * Signed URL of the reset action.
	 *
	 * @param int $user_id Target user.
	 * @return string
	 */
	private static function reset_url( $user_id ) {
		return wp_nonce_url(
			add_query_arg(
				array(
					'action'  => self::RESET_ACTION,
					'user_id' => (int) $user_id,
				),
				admin_url( 'admin-post.php' )
			),
			self::RESET_ACTION . '_' . (int) $user_id
		);
	}

	/**
	 * Removes two-factor login from another user (lost phone and codes).
	 *
	 * @return void
	 */
	public function handle_reset() {
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0;
		check_admin_referer( self::RESET_ACTION . '_' . $user_id );

		$user = $user_id ? get_userdata( $user_id ) : false;
		if ( ! $user || ! self::can_reset( $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'guard25' ), '', array( 'response' => 403 ) );
		}

		Two_Factor::deactivate( $user, 'admin' );
		\WP_Session_Tokens::get_instance( $user_id )->destroy_all();

		wp_safe_redirect(
			add_query_arg(
				array(
					'user_id'           => $user_id,
					'guard25_2fa_reset' => 1,
				),
				admin_url( 'user-edit.php' )
			)
		);
		exit;
	}

	/**
	 * Adds the column to the Users list.
	 *
	 * @param string[] $columns Columns.
	 * @return string[]
	 */
	public function add_column( $columns ) {
		if ( Two_Factor::is_enabled() ) {
			$columns['guard25_2fa'] = __( 'Two-factor', 'guard25' );
		}
		return $columns;
	}

	/**
	 * Prints the column.
	 *
	 * @param string $output  Output so far.
	 * @param string $column  Column key.
	 * @param int    $user_id User ID.
	 * @return string
	 */
	public function render_column( $output, $column, $user_id ) {
		if ( 'guard25_2fa' !== $column ) {
			return $output;
		}
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return $output;
		}
		$status = self::status( $user );
		return sprintf(
			'<span class="guard25-badge guard25-badge-%1$s">%2$s</span>',
			esc_attr( $status[1] ),
			esc_html( $status[0] )
		);
	}
}
