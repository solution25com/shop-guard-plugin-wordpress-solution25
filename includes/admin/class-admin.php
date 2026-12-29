<?php
/**
 * Admin menu, screens, settings and form handling.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Cloud\Cloud;
use guard25\Event_Log;
use guard25\IP_Blocker;
use guard25\Request;
use guard25\Settings;
use guard25\Two_Factor;

defined( 'ABSPATH' ) || exit;

/**
 * Admin screens.
 */
final class Admin {

	/**
	 * Capability required for every screen and action.
	 */
	const CAPABILITY = 'manage_options';

	/**
	 * Menu slugs.
	 */
	const PAGE_DASHBOARD = 'guard25';
	const PAGE_BLOCKED   = 'guard25-blocked-ips';
	const PAGE_SETTINGS  = 'guard25-settings';

	/**
	 * Hook suffixes of our screens.
	 *
	 * @var string[]
	 */
	private $hooks = array();

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'add_menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_notices', array( $this, 'render_protection_off_alert' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( GUARD25_FILE ), array( $this, 'action_links' ) );
	}

	/**
	 * Adds the menu.
	 *
	 * @return void
	 */
	public function add_menu() {
		$this->hooks[] = add_menu_page(
			__( 'guard25', 'guard25' ),
			__( 'guard25', 'guard25' ),
			self::CAPABILITY,
			self::PAGE_DASHBOARD,
			array( $this, 'render_dashboard' ),
			'dashicons-shield',
			81
		);

		add_submenu_page( self::PAGE_DASHBOARD, __( 'Dashboard', 'guard25' ), __( 'Dashboard', 'guard25' ), self::CAPABILITY, self::PAGE_DASHBOARD, array( $this, 'render_dashboard' ) );

		$blocked       = add_submenu_page( self::PAGE_DASHBOARD, __( 'Blocked IPs', 'guard25' ), __( 'Blocked IPs', 'guard25' ), self::CAPABILITY, self::PAGE_BLOCKED, array( $this, 'render_blocked_ips' ) );
		$this->hooks[] = $blocked;
		$this->hooks[] = add_submenu_page( self::PAGE_DASHBOARD, __( 'Settings', 'guard25' ), __( 'Settings', 'guard25' ), self::CAPABILITY, self::PAGE_SETTINGS, array( $this, 'render_settings' ) );

		if ( $blocked ) {
			add_action( 'load-' . $blocked, array( $this, 'handle_blocked_ip_actions' ) );
		}
	}

	/**
	 * Loads the stylesheet on our screens only.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( in_array( $hook_suffix, $this->hooks, true ) ) {
			wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
		}
	}

	/**
	 * Adds a Settings link on the Plugins screen.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public function action_links( $links ) {
		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( self::page_url( self::PAGE_SETTINGS ) ),
				esc_html__( 'Settings', 'guard25' )
			)
		);
		return $links;
	}

	/**
	 * URL of one of our screens.
	 *
	 * @param string $page Page slug.
	 * @param array  $args Extra query args.
	 * @return string
	 */
	public static function page_url( $page, $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => $page ), $args ), admin_url( 'admin.php' ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Dashboard
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Renders the dashboard.
	 *
	 * @return void
	 */
	public function render_dashboard() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		$settings  = Settings::all();
		$my_ip     = Request::client_ip();
		$durations = Settings::lockout_duration_choices();
		$windows   = Settings::attempt_window_choices();

		$cards = ! Cloud::has( 'ip_blocking' ) ? array() : array(
			array(
				'label' => __( 'IPs blocked now', 'guard25' ),
				'value' => IP_Blocker::count_active(),
				'url'   => self::page_url( self::PAGE_BLOCKED ),
			),
			array(
				'label' => __( 'Failed logins, last 24 hours', 'guard25' ),
				'value' => Event_Log::count_recent( 'login_failed', DAY_IN_SECONDS ),
				'url'   => self::activity_url( array( 'event_type' => 'login_failed' ) ),
			),
			array(
				'label' => __( 'IPs blocked, last 24 hours', 'guard25' ),
				'value' => Event_Log::count_recent( 'ip_blocked', DAY_IN_SECONDS ),
				'url'   => self::activity_url( array( 'event_type' => 'ip_blocked' ) ),
			),
		);
		?>
		<div class="wrap guard25">
			<h1>
				<?php esc_html_e( 'guard25', 'guard25' ); ?>
				<a class="guard25-plan" href="<?php echo esc_url( self::page_url( License_Page::PAGE ) ); ?>"><?php echo esc_html( Cloud::license_label() ); ?></a>
			</h1>

			<?php
			/**
			 * Fires at the top of the guard25 dashboard, for alerts of add-ons.
			 */
			do_action( 'guard25_dashboard_top' );
			?>

			<div class="guard25-cards">
				<?php foreach ( $cards as $card ) : ?>
					<?php
					if ( '' === $card['url'] ) {
						$card['url'] = self::page_url( self::PAGE_BLOCKED );
					}
					?>
					<a class="guard25-card guard25-stat" href="<?php echo esc_url( $card['url'] ); ?>">
						<span class="guard25-stat-value"><?php echo esc_html( number_format_i18n( $card['value'] ) ); ?></span>
						<span class="guard25-stat-label"><?php echo esc_html( $card['label'] ); ?></span>
					</a>
				<?php endforeach; ?>
			</div>

			<?php $vulns = Cloud::vulnerabilities(); ?>
			<div class="guard25-columns">
				<?php
				/**
				 * Fires inside a row of dashboard cards.
				 *
				 * @param string $row "security" (first row) or "login" (second row).
				 */
				do_action( 'guard25_dashboard_cards', 'security' );
				?>
				<div class="guard25-card">
					<h2><?php esc_html_e( 'Known vulnerabilities', 'guard25' ); ?></h2>
					<?php if ( ! Cloud::has( 'vulnerability_alerts' ) ) : ?>
						<?php self::not_in_plan(); ?>
					<?php elseif ( ! $vulns ) : ?>
						<p><span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'None known', 'guard25' ); ?></span></p>
						<p><?php esc_html_e( 'guard25 cloud checks your WordPress, plugin and theme versions once a day.', 'guard25' ); ?></p>
						<p class="description"><?php self::vulnerability_source(); ?></p>
					<?php else : ?>
						<ul class="guard25-user-list">
							<?php foreach ( array_slice( $vulns, 0, 5 ) as $v ) : ?>
								<li><?php self::severity_badge( $v['severity'] ); ?> <?php echo esc_html( $v['name'] . ' ' . $v['version'] . ': ' . $v['title'] . ( '' !== $v['fixedIn'] ? ' → ' . $v['fixedIn'] : '' ) ); ?></li>
							<?php endforeach; ?>
						</ul>
						<p class="description"><?php self::vulnerability_source(); ?></p>
					<?php endif; ?>
				</div>
			</div>

			<div class="guard25-columns">
				<div class="guard25-card">
					<h2><?php esc_html_e( 'Login protection', 'guard25' ); ?></h2>
					<?php if ( ! Cloud::has( 'ip_blocking' ) ) : ?>
						<?php self::not_in_plan(); ?>
					<?php elseif ( IP_Blocker::is_disabled() ) : ?>
						<p><span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Off', 'guard25' ); ?></span></p>
					<?php else : ?>
						<p><span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'On', 'guard25' ); ?></span></p>
						<p>
							<?php
							printf(
								/* translators: 1: number of failed logins, 2: time window, 3: block duration. */
								esc_html__( 'An IP address is blocked after %1$d failed logins within %2$s, for %3$s.', 'guard25' ),
								(int) $settings['max_login_attempts'],
								esc_html( isset( $windows[ $settings['attempt_window'] ] ) ? $windows[ $settings['attempt_window'] ] : '' ),
								esc_html( isset( $durations[ $settings['lockout_duration'] ] ) ? strtolower( $durations[ $settings['lockout_duration'] ] ) : '' )
							);
							?>
						</p>
						<p>
							<?php
							echo esc_html(
								'site' === $settings['block_scope']
									? __( 'Blocked IPs cannot open any page of the site.', 'guard25' )
									: __( 'Blocked IPs cannot log in, but can still browse the shop.', 'guard25' )
							);
							?>
						</p>
					<?php endif; ?>
					<?php if ( Cloud::has( 'ip_blocking' ) ) : ?>
						<p><a href="<?php echo esc_url( self::page_url( self::PAGE_SETTINGS ) ); ?>"><?php esc_html_e( 'Change settings', 'guard25' ); ?></a></p>
					<?php endif; ?>
				</div>

				<?php
				/** This action is documented above. */
				do_action( 'guard25_dashboard_cards', 'login' );
				?>

				<div class="guard25-card">
					<h2><?php esc_html_e( 'Two-factor login', 'guard25' ); ?></h2>
					<?php if ( ! Cloud::has( 'two_factor' ) ) : ?>
						<?php self::not_in_plan(); ?>
					<?php elseif ( ! Two_Factor::is_enabled() ) : ?>
						<p><span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Off', 'guard25' ); ?></span></p>
					<?php else : ?>
						<?php
						$modes   = Settings::twofa_mode_choices();
						$missing = Two_Factor::missing_users( 5 );
						?>
						<p><span class="guard25-badge guard25-badge-<?php echo esc_attr( 'optional' === Two_Factor::mode() ? 'high' : 'ok' ); ?>"><?php echo esc_html( 'optional' === Two_Factor::mode() ? __( 'Optional', 'guard25' ) : __( 'Required', 'guard25' ) ); ?></span></p>
						<p><?php echo esc_html( $modes[ Two_Factor::mode() ] ); ?></p>
						<?php if ( 'optional' !== Two_Factor::mode() ) : ?>
							<?php if ( ! $missing['total'] ) : ?>
								<p><?php esc_html_e( 'Every account that needs two-factor login has it.', 'guard25' ); ?></p>
							<?php else : ?>
								<p>
									<?php
									printf(
										/* translators: %s: number of users. */
										esc_html( _n( '%s account has not set it up:', '%s accounts have not set it up:', $missing['total'], 'guard25' ) ),
										esc_html( number_format_i18n( $missing['total'] ) )
									);
									?>
								</p>
								<ul class="guard25-user-list">
									<?php foreach ( $missing['users'] as $missing_user ) : ?>
										<?php $status = Two_Factor_Page::status( $missing_user ); ?>
										<li>
											<a href="<?php echo esc_url( get_edit_user_link( $missing_user->ID ) ); ?>"><?php echo esc_html( $missing_user->user_login ); ?></a>
											<span class="guard25-badge guard25-badge-<?php echo esc_attr( $status[1] ); ?>"><?php echo esc_html( $status[0] ); ?></span>
										</li>
									<?php endforeach; ?>
								</ul>
							<?php endif; ?>
						<?php endif; ?>
						<p><a href="<?php echo esc_url( Two_Factor_Page::page_url() ); ?>"><?php esc_html_e( 'Your own two-factor login', 'guard25' ); ?></a></p>
					<?php endif; ?>
				</div>

				<div class="guard25-card">
					<h2><?php esc_html_e( 'Your IP address', 'guard25' ); ?></h2>
					<p><code><?php echo esc_html( '' !== $my_ip ? $my_ip : __( 'unknown', 'guard25' ) ); ?></code></p>
					<?php if ( '' !== $my_ip && IP_Blocker::is_allowlisted( $my_ip ) ) : ?>
						<p><?php esc_html_e( 'This address is on the allowlist and is never blocked.', 'guard25' ); ?></p>
					<?php else : ?>
						<p><?php esc_html_e( 'Add it to the allowlist in Settings if it is a fixed office address, so you cannot lock yourself out.', 'guard25' ); ?></p>
					<?php endif; ?>
				</div>
			</div>

			<?php
			/**
			 * Fires at the end of the guard25 dashboard, for sections of add-ons.
			 */
			do_action( 'guard25_dashboard_bottom' );
			?>
		</div>
		<?php
	}

	/**
	 * @return void
	 */
	public static function not_in_plan() {
		if ( ! Cloud::is_licensed() ) {
			?>
			<p><span class="guard25-badge guard25-badge-medium"><?php esc_html_e( 'Off', 'guard25' ); ?></span></p>
			<p><?php esc_html_e( 'This feature runs on guard25 cloud and needs a guard25 license. Everything that runs on this site is free.', 'guard25' ); ?></p>
			<p><a href="<?php echo esc_url( self::page_url( License_Page::PAGE ) ); ?>"><?php esc_html_e( 'About guard25 licenses', 'guard25' ); ?></a></p>
			<?php
			return;
		}
		?>
		<p><span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Not included', 'guard25' ); ?></span></p>
		<p><?php esc_html_e( 'This protection is off on this site: your guard25 license does not include it.', 'guard25' ); ?></p>
		<p>
			<a href="<?php echo esc_url( Cloud::url() ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Manage on my.solution25', 'guard25' ); ?></a>
			·
			<a href="<?php echo esc_url( self::page_url( License_Page::PAGE ) ); ?>"><?php esc_html_e( 'Install another license', 'guard25' ); ?></a>
		</p>
		<?php
	}

	/**
	 * URL of the activity log screen with filters.
	 *
	 * @param array<string, string> $args Filters, such as event_type or ip.
	 * @return string
	 */
	public static function activity_url( array $args = array() ) {
		/**
		 * Filters the URL of the activity log screen; empty when there is none.
		 *
		 * @param string                $url  URL.
		 * @param array<string, string> $args Filters, such as event_type or ip.
		 */
		return (string) apply_filters( 'guard25_activity_url', '', $args );
	}

	/**
	 * Prints a coloured severity label. "unknown" (a vulnerability whose
	 * source gives no severity) looks like high.
	 *
	 * @param string $severity Severity key.
	 * @return void
	 */
	public static function severity_badge( $severity ) {
		$labels = Event_Log::severities() + array( 'unknown' => __( 'Severity unknown', 'guard25' ) );
		printf(
			'<span class="guard25-badge guard25-badge-%1$s">%2$s</span>',
			esc_attr( 'unknown' === $severity ? 'high' : $severity ),
			esc_html( isset( $labels[ $severity ] ) ? $labels[ $severity ] : $severity )
		);
	}

	/**
	 * Credit for the vulnerability data, where known vulnerabilities are listed.
	 *
	 * @return void
	 */
	public static function vulnerability_source() {
		printf(
			'<a href="%1$s" target="_blank" rel="noopener noreferrer">%2$s<span class="screen-reader-text"> %3$s</span></a>',
			esc_url( \guard25\Cloud\Vulnerabilities::SOURCE_URL ),
			esc_html__( 'Vulnerability data from WPVulnerability', 'guard25' ),
			esc_html__( '(opens in a new tab)', 'guard25' )
		);
	}

	/**
	 * Red, non-dismissible alert on every admin screen while any protection
	 * is switched off.
	 *
	 * @return void
	 */
	public function render_protection_off_alert() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		// Only protections the plan includes can be switched back on here.
		$problems = array();
		if ( Cloud::has( 'ip_blocking' ) ) {
			if ( defined( 'GUARD25_DISABLE_IP_BLOCKING' ) && GUARD25_DISABLE_IP_BLOCKING ) {
				$problems[] = __( 'IP blocking is forced off by GUARD25_DISABLE_IP_BLOCKING in wp-config.php. Attackers can guess passwords without limit. Remove that line as soon as you are back in.', 'guard25' );
			} elseif ( ! Settings::get( 'ip_blocking_enabled' ) ) {
				$problems[] = __( 'IP blocking is off. Attackers can guess passwords without limit.', 'guard25' );
			}
		}
		if ( Cloud::has( 'two_factor' ) ) {
			if ( defined( 'GUARD25_DISABLE_2FA' ) && GUARD25_DISABLE_2FA ) {
				$problems[] = __( 'Two-factor login is forced off by GUARD25_DISABLE_2FA in wp-config.php. Every account can be taken over with its password alone. Remove that line as soon as you are back in.', 'guard25' );
			} elseif ( ! Settings::get( 'twofa_enabled' ) ) {
				$problems[] = __( 'Two-factor login is off. One stolen administrator password is enough to take over the store.', 'guard25' );
			} elseif ( 'optional' === Two_Factor::mode() ) {
				$problems[] = __( 'Two-factor login is optional. Administrators can still log in with a password alone.', 'guard25' );
			}
		}

		/**
		 * Filters the protections that are switched off, one sentence each.
		 * Add-ons add their own.
		 *
		 * @param string[] $problems Sentences.
		 */
		$problems = (array) apply_filters( 'guard25_protection_problems', $problems );
		if ( ! $problems ) {
			return;
		}

		echo '<div class="notice notice-error guard25-alert"><p><strong>' . esc_html__( 'guard25 PROTECTION IS OFF', 'guard25' ) . '</strong></p><ul>';
		foreach ( $problems as $problem ) {
			echo '<li>' . esc_html( $problem ) . '</li>';
		}
		echo '</ul><p><a class="button button-primary" href="' . esc_url( self::page_url( self::PAGE_SETTINGS ) ) . '">' . esc_html__( 'Turn protection back on', 'guard25' ) . '</a></p></div>';
	}

	/*
	 * ---------------------------------------------------------------------
	 * Blocked IPs
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Handles block, unblock and bulk unblock before the screen renders.
	 *
	 * @return void
	 */
	public function handle_blocked_ip_actions() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		// Manual block form.
		if ( isset( $_POST['guard25_block_ip'] ) ) {
			check_admin_referer( 'guard25_block_ip' );

			$ip      = isset( $_POST['ip'] ) ? Request::normalize( sanitize_text_field( wp_unslash( $_POST['ip'] ) ) ) : '';
			$minutes = isset( $_POST['duration'] ) ? absint( wp_unslash( $_POST['duration'] ) ) : 60;
			$reason  = isset( $_POST['reason'] ) ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : '';

			if ( ! array_key_exists( $minutes, Settings::lockout_duration_choices() ) ) {
				$minutes = 60;
			}

			if ( '' === $ip ) {
				$notice = 'invalid_ip';
			} elseif ( IP_Blocker::is_allowlisted( $ip ) ) {
				$notice = 'allowlisted';
			} elseif ( Request::client_ip() === $ip ) {
				$notice = 'own_ip';
			} else {
				$notice = IP_Blocker::block( $ip, $minutes, $reason, 'manual' ) ? 'blocked' : 'error';
			}

			$this->redirect( self::PAGE_BLOCKED, array( 'guard25_notice' => $notice ) );
		}

		// Single unblock link.
		if ( isset( $_GET['guard25_action'], $_GET['ip'] ) && 'unblock' === $_GET['guard25_action'] ) {
			$ip = sanitize_text_field( wp_unslash( $_GET['ip'] ) );
			check_admin_referer( 'guard25_unblock_' . $ip );

			$count = IP_Blocker::unblock( $ip ) ? 1 : 0;
			$this->redirect(
				self::PAGE_BLOCKED,
				array(
					'guard25_notice' => 'unblocked',
					'count'          => $count,
				)
			);
		}

		// Bulk unblock from the list table.
		$table = new Blocked_IPs_Table();
		if ( 'unblock' === $table->current_action() ) {
			check_admin_referer( 'bulk-' . Blocked_IPs_Table::PLURAL );

			$ips   = isset( $_REQUEST['ips'] ) ? array_map( 'sanitize_text_field', wp_unslash( (array) $_REQUEST['ips'] ) ) : array();
			$count = 0;
			foreach ( $ips as $ip ) {
				if ( IP_Blocker::unblock( $ip ) ) {
					++$count;
				}
			}

			$this->redirect(
				self::PAGE_BLOCKED,
				array(
					'guard25_notice' => 'unblocked',
					'count'          => $count,
				)
			);
		}
	}

	/**
	 * Renders the Blocked IPs screen.
	 *
	 * @return void
	 */
	public function render_blocked_ips() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		$table = new Blocked_IPs_Table();
		$table->prepare_items();
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Blocked IPs', 'guard25' ); ?></h1>
			<?php
			$this->render_action_notice();
			?>

			<div class="guard25-card">
				<h2><?php esc_html_e( 'Block an IP address', 'guard25' ); ?></h2>
				<form method="post" class="guard25-inline-form">
					<?php wp_nonce_field( 'guard25_block_ip' ); ?>
					<label>
						<span><?php esc_html_e( 'IP address', 'guard25' ); ?></span>
						<input type="text" name="ip" required class="regular-text" placeholder="203.0.113.10" />
					</label>
					<label>
						<span><?php esc_html_e( 'Duration', 'guard25' ); ?></span>
						<select name="duration">
							<?php foreach ( Settings::lockout_duration_choices() as $minutes => $label ) : ?>
								<option value="<?php echo esc_attr( $minutes ); ?>" <?php selected( 1440, $minutes ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select>
					</label>
					<label>
						<span><?php esc_html_e( 'Reason (optional)', 'guard25' ); ?></span>
						<input type="text" name="reason" class="regular-text" maxlength="255" />
					</label>
					<?php submit_button( __( 'Block IP', 'guard25' ), 'secondary', 'guard25_block_ip', false ); ?>
				</form>
			</div>

			<?php $table->views(); ?>
			<form method="get">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE_BLOCKED ); ?>" />
				<input type="hidden" name="view" value="<?php echo esc_attr( $table->get_view() ); ?>" />
				<?php
				$table->search_box( __( 'Search IP', 'guard25' ), 'guard25-ip' );
				$table->display();
				?>
			</form>
		</div>
		<?php
	}

	/**
	 * Shows the result of the last block/unblock action.
	 *
	 * @return void
	 */
	private function render_action_notice() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Display only.
		if ( empty( $_GET['guard25_notice'] ) ) {
			return;
		}
		$notice = sanitize_key( wp_unslash( $_GET['guard25_notice'] ) );
		$count  = isset( $_GET['count'] ) ? absint( $_GET['count'] ) : 0;
		// phpcs:enable

		$messages = array(
			'blocked'     => array( 'success', __( 'The IP address is now blocked.', 'guard25' ) ),
			/* translators: %d: number of IP addresses. */
			'unblocked'   => array( 'success', sprintf( _n( '%d IP address unblocked.', '%d IP addresses unblocked.', $count, 'guard25' ), $count ) ),
			'invalid_ip'  => array( 'error', __( 'That is not a valid IP address.', 'guard25' ) ),
			'allowlisted' => array( 'error', __( 'That IP address is on the allowlist. Remove it from the allowlist first.', 'guard25' ) ),
			'own_ip'      => array( 'error', __( 'That is your own IP address. Blocking it would lock you out.', 'guard25' ) ),
			'error'       => array( 'error', __( 'The IP address could not be blocked. Please try again.', 'guard25' ) ),
		);

		if ( isset( $messages[ $notice ] ) ) {
			printf(
				'<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>',
				esc_attr( $messages[ $notice ][0] ),
				esc_html( $messages[ $notice ][1] )
			);
		}
	}

	/**
	 * Redirects to one of our screens and stops.
	 *
	 * @param string $page Page slug.
	 * @param array  $args Query args.
	 * @return void
	 */
	private function redirect( $page, $args ) {
		wp_safe_redirect( self::page_url( $page, $args ) );
		exit;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Activity log
	 * ---------------------------------------------------------------------
	 */

	/*
	 * ---------------------------------------------------------------------
	 * Settings
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Registers the setting, sections and fields.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			'guard25_settings',
			Settings::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Settings::class, 'sanitize' ),
				'default'           => Settings::defaults(),
				'show_in_rest'      => false,
			)
		);

		add_settings_section( 'guard25_login', __( 'Login protection', 'guard25' ), array( $this, 'render_login_section' ), self::PAGE_SETTINGS );
		add_settings_section( 'guard25_2fa', __( 'Two-factor login', 'guard25' ), array( $this, 'render_2fa_section' ), self::PAGE_SETTINGS );
		add_settings_section( 'guard25_ips', __( 'IP addresses', 'guard25' ), '__return_false', self::PAGE_SETTINGS );
		add_settings_section( 'guard25_log', __( 'Activity log', 'guard25' ), '__return_false', self::PAGE_SETTINGS );

		// A feature that cannot run here has no fields (see add_fields()).
		$fields = array(
			'ip_blocking_enabled' => array( 'guard25_login', __( 'Block attacking IPs', 'guard25' ), 'checkbox', __( 'Block an IP address after too many failed logins.', 'guard25' ) ),
			'max_login_attempts'  => array( 'guard25_login', __( 'Failed logins before blocking', 'guard25' ), 'number', __( 'Between 1 and 50. Default: 3.', 'guard25' ) ),
			'attempt_window'      => array( 'guard25_login', __( 'Count failed logins over', 'guard25' ), 'select', __( 'The counter starts again when this time has passed since the first failed login.', 'guard25' ) ),
			'lockout_duration'    => array( 'guard25_login', __( 'Block for', 'guard25' ), 'select', '' ),
			'block_scope'         => array( 'guard25_login', __( 'A blocked IP cannot open', 'guard25' ), 'radio', '' ),
			'twofa_enabled'       => array( 'guard25_2fa', __( 'Two-factor login', 'guard25' ), 'checkbox', __( 'Let users protect their account with a code from an authenticator app.', 'guard25' ) ),
			'twofa_mode'          => array( 'guard25_2fa', __( 'Who must use it', 'guard25' ), 'radio', '' ),
			'twofa_grace_days'    => array( 'guard25_2fa', __( 'Days to set it up', 'guard25' ), 'number', __( 'Between 0 and 30. When the time is up, the account is locked (no dashboard, no shop, no API) until two-factor login is set up. 0 locks it right away.', 'guard25' ) ),
			'allowlist'           => array( 'guard25_ips', __( 'Allowlist', 'guard25' ), 'textarea', __( 'One IP address or range (CIDR, for example 203.0.113.0/24) per line. These are never blocked.', 'guard25' ) ),
			'admin_networks'      => array( 'guard25_ips', __( 'Admin networks', 'guard25' ), 'textarea', __( 'Empty: the admin can be used from anywhere. With entries (one IP address or range per line), wp-login.php, the dashboard and every login of an administrator work only from these networks; the shop, public forms and customer logins on My Account are not affected. Your own address must be in the list. Way out: define( \'GUARD25_ADMIN_ALLOWLIST_DISABLE\', true ); in wp-config.php, or wp guard25 admin-networks clear.', 'guard25' ) ),
			'ip_source'           => array( 'guard25_ips', __( 'Read visitor IP from', 'guard25' ), 'select', __( 'Only change this if the site is behind a proxy, load balancer or Cloudflare. A wrong choice lets attackers fake their IP address.', 'guard25' ) ),
			'trusted_proxies'     => array( 'guard25_ips', __( 'Trusted proxies', 'guard25' ), 'textarea', __( 'Only used with X-Forwarded-For. One IP address or range per line.', 'guard25' ) ),
			'log_retention_days'  => array( 'guard25_log', __( 'Keep log entries for', 'guard25' ), 'number', __( 'Days, between 7 and 365. Older entries are deleted automatically.', 'guard25' ) ),
			'offsite_log'         => array( 'guard25_log', __( 'Off-site copy of the activity log', 'guard25' ), 'checkbox', __( 'Send every new log entry, with its username and IP address, to the guard25 service right away. The copy there is kept for up to a year and cannot be deleted from this site, so an attacker cannot hide what they did. Critical events are emailed to you.', 'guard25' ) ),
		);

		$this->add_fields( $fields );

		/**
		 * Fires after the settings sections of guard25 were added. Add-ons
		 * add their sections to the settings screen here, with add_fields().
		 *
		 * @param Admin $admin The admin screens.
		 */
		do_action( 'guard25_register_settings', $this );
	}

	/**
	 * Adds settings fields to the settings screen, except those of features
	 * that cannot run here.
	 *
	 * @param array<string, array{0: string, 1: string, 2: string, 3: string}> $fields Key => [section, label, type, description].
	 * @return void
	 */
	public function add_fields( array $fields ) {
		$hidden = self::hidden_keys();
		foreach ( $fields as $key => $field ) {
			if ( in_array( $key, $hidden, true ) ) {
				continue;
			}
			add_settings_field(
				'guard25_' . $key,
				$field[1],
				array( $this, 'render_field' ),
				self::PAGE_SETTINGS,
				$field[0],
				array(
					'key'         => $key,
					'type'        => $field[2],
					'description' => $field[3],
					'label_for'   => in_array( $field[2], array( 'radio', 'roles' ), true ) ? '' : 'guard25_' . $key,
				)
			);
		}
	}

	/**
	 * Settings of features that cannot run here (see Settings::shown()).
	 *
	 * @return string[]
	 */
	private static function hidden_keys() {
		$hidden = array();
		foreach ( Settings::FEATURE_KEYS as $feature => $keys ) {
			if ( ! Settings::shown( $feature ) ) {
				$hidden = array_merge( $hidden, $keys );
			}
		}
		return $hidden;
	}

	/**
	 * Intro text for the login section.
	 *
	 * @return void
	 */
	public function render_login_section() {
		if ( ! Cloud::has( 'ip_blocking' ) ) {
			self::not_in_plan();
			return;
		}
		echo '<p>' . esc_html__( 'Failed logins are counted on the WordPress login page, the WooCommerce My Account form, XML-RPC and REST API application passwords.', 'guard25' ) . '</p>';
	}

	/**
	 * Intro text for the two-factor section.
	 *
	 * @return void
	 */
	public function render_2fa_section() {
		if ( ! Cloud::has( 'two_factor' ) ) {
			self::not_in_plan();
			return;
		}
		echo '<p>' . esc_html__( 'After the password, logging in also needs a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password and others). Each user gets 10 single-use recovery codes for a lost phone.', 'guard25' ) . '</p>';
		echo '<p>' . esc_html__( 'Enforced on the server: sessions that were not opened with the code are logged out, and password logins over XML-RPC and the REST API are refused for these accounts. Application passwords keep working.', 'guard25' ) . '</p>';
	}

	/**
	 * Renders one settings field.
	 *
	 * @param array $args Field arguments.
	 * @return void
	 */
	public function render_field( $args ) {
		$key   = $args['key'];
		$value = Settings::get( $key );
		$id    = 'guard25_' . $key;
		$name  = Settings::OPTION . '[' . $key . ']';

		switch ( $args['type'] ) {
			case 'checkbox':
				printf(
					'<label><input type="checkbox" id="%1$s" name="%2$s" value="1" %3$s /> %4$s</label>',
					esc_attr( $id ),
					esc_attr( $name ),
					checked( (bool) $value, true, false ),
					esc_html( $args['description'] )
				);
				return;

			case 'number':
				printf(
					'<input type="number" id="%1$s" name="%2$s" value="%3$d" class="small-text" min="%4$d" />',
					esc_attr( $id ),
					esc_attr( $name ),
					(int) $value,
					'twofa_grace_days' === $key ? 0 : 1
				);
				break;

			case 'select':
				printf( '<select id="%1$s" name="%2$s">', esc_attr( $id ), esc_attr( $name ) );
				foreach ( $this->choices_for( $key ) as $option => $label ) {
					printf(
						'<option value="%1$s" %2$s>%3$s</option>',
						esc_attr( $option ),
						selected( (string) $value, (string) $option, false ),
						esc_html( $label )
					);
				}
				echo '</select>';
				break;

			case 'radio':
				echo '<fieldset>';
				foreach ( $this->choices_for( $key ) as $option => $label ) {
					printf(
						'<label><input type="radio" name="%1$s" value="%2$s" %3$s /> %4$s</label><br />',
						esc_attr( $name ),
						esc_attr( $option ),
						checked( (string) $value, (string) $option, false ),
						esc_html( $label )
					);
				}
				echo '</fieldset>';
				if ( 'block_scope' === $key ) {
					echo '<p class="description">' . esc_html__( 'Blocking the entire site stops attackers from scanning the shop too, but a customer who mistypes their password too often is also locked out of the shop until the block ends.', 'guard25' ) . '</p>';
				}
				break;

			case 'roles':
				echo '<fieldset>';
				foreach ( Settings::role_choices() as $role => $label ) {
					if ( 'administrator' === $role ) {
						printf(
							'<label><input type="checkbox" checked disabled /> %1$s <em>(%2$s)</em></label><br />',
							esc_html( $label ),
							esc_html__( 'always locked', 'guard25' )
						);
						continue;
					}
					printf(
						'<label><input type="checkbox" name="%1$s[]" value="%2$s" %3$s /> %4$s</label><br />',
						esc_attr( $name ),
						esc_attr( $role ),
						checked( in_array( $role, (array) $value, true ), true, false ),
						esc_html( $label )
					);
				}
				echo '</fieldset>';
				break;

			case 'textarea':
				printf(
					'<textarea id="%1$s" name="%2$s" rows="5" cols="40" class="code">%3$s</textarea>',
					esc_attr( $id ),
					esc_attr( $name ),
					esc_textarea( implode( "\n", (array) $value ) )
				);
				break;
		}

		if ( '' !== $args['description'] ) {
			echo '<p class="description">' . esc_html( $args['description'] ) . '</p>';
		}

		if ( 'allowlist' === $key || 'admin_networks' === $key ) {
			$my_ip = Request::client_ip();
			if ( '' !== $my_ip ) {
				printf(
					'<p class="description">%s <code>%s</code></p>',
					esc_html__( 'Your current IP address:', 'guard25' ),
					esc_html( $my_ip )
				);
			}
		}

		if ( 'ip_source' === $key ) {
			$this->render_detected_ips();
		}
	}

	/**
	 * Choices for select and radio fields.
	 *
	 * @param string $key Setting key.
	 * @return array
	 */
	private function choices_for( $key ) {
		switch ( $key ) {
			case 'attempt_window':
				return Settings::attempt_window_choices();
			case 'lockout_duration':
				return Settings::lockout_duration_choices();
			case 'block_scope':
				return Settings::block_scope_choices();
			case 'ip_source':
				return Settings::ip_source_choices();
			case 'twofa_mode':
				return Settings::twofa_mode_choices();
			case 'notify_min_severity':
				return Settings::notify_severity_choices();
			case 'notify_cooldown':
				return Settings::notify_cooldown_choices();
		}
		return array();
	}

	/**
	 * Shows what each IP source contains for the current request, to help pick one.
	 *
	 * @return void
	 */
	private function render_detected_ips() {
		$rows = array();
		foreach ( array_keys( Settings::ip_source_choices() ) as $source ) {
			if ( ! empty( $_SERVER[ $source ] ) ) {
				$rows[ $source ] = sanitize_text_field( wp_unslash( $_SERVER[ $source ] ) );
			}
		}
		if ( ! $rows ) {
			return;
		}

		echo '<p class="description">' . esc_html__( 'What your current request contains:', 'guard25' ) . '</p><ul class="guard25-detected">';
		foreach ( $rows as $source => $value ) {
			printf( '<li><code>%1$s</code>: <code>%2$s</code></li>', esc_html( $source ), esc_html( $value ) );
		}
		echo '</ul>';
	}

	/**
	 * Renders the settings screen.
	 *
	 * @return void
	 */
	public function render_settings() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'guard25 Settings', 'guard25' ); ?></h1>
			<?php
			settings_errors();
			?>
			<form action="options.php" method="post">
				<?php
				settings_fields( 'guard25_settings' );
				do_settings_sections( self::PAGE_SETTINGS );
				submit_button();
				?>
			</form>
			<?php
			/**
			 * Fires after the settings form, for forms of their own (a
			 * form cannot sit inside the settings form).
			 */
			do_action( 'guard25_after_settings_form' );
			?>
		</div>
		<?php
	}
}
