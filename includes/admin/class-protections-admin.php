<?php
/**
 * The site protections on the guard25 screens: the activity log screen, the
 * dashboard cards of the scan, firewall, configuration lock and leaked
 * passwords, and their sections of the settings screen.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Admin_Allowlist;
use guard25\Cloud\Alert_Channels;
use guard25\Cloud\Cloud;
use guard25\Event_Log;
use guard25\IP_Blocker;
use guard25\Leaked_Passwords;

defined( 'ABSPATH' ) || exit;

/**
 * guard25 cloud parts of the admin screens.
 */
final class Protections_Admin {

	/**
	 * Activity log screen.
	 */
	const PAGE_ACTIVITY = 'guard25-activity';

	/**
	 * Hook suffix of the activity log screen.
	 *
	 * @var string
	 */
	private $hook = '';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'add_menu' ), 15 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'guard25_dashboard_top', array( $this, 'render_banner' ) );
		add_action( 'guard25_dashboard_cards', array( $this, 'render_cards' ) );
		add_action( 'guard25_dashboard_bottom', array( $this, 'render_recent' ) );
		add_action( 'guard25_register_settings', array( $this, 'register_settings' ) );
		add_filter( 'guard25_activity_url', array( $this, 'activity_url' ), 10, 2 );
		add_filter( 'guard25_protection_problems', array( $this, 'protection_problems' ) );
		add_action( 'guard25_after_settings_form', array( $this, 'render_channel_test' ) );
		add_action( 'admin_post_guard25_alert_channels_test', array( $this, 'handle_channel_test' ) );
	}

	/**
	 * Adds guard25 → Activity Log when the plan includes it.
	 *
	 * @return void
	 */
	public function add_menu() {
		$this->hook = (string) add_submenu_page( Admin::PAGE_DASHBOARD, __( 'Activity Log', 'guard25' ), __( 'Activity Log', 'guard25' ), Admin::CAPABILITY, self::PAGE_ACTIVITY, array( $this, 'render_activity' ), 3 );
	}

	/**
	 * Loads the guard25 stylesheet on the activity log screen.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( '' !== $this->hook && $hook_suffix === $this->hook ) {
			wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
		}
	}

	/**
	 * URL of the activity log screen with filters, when the plan includes it.
	 *
	 * @param string                $url  URL so far.
	 * @param array<string, string> $args Filters, such as event_type or ip.
	 * @return string
	 */
	public function activity_url( $url, $args ) {
		return Admin::page_url( self::PAGE_ACTIVITY, (array) $args );
	}

	/**
	 * Adds the switched-off leaked password protection to the red alert.
	 *
	 * @param string[] $problems Sentences.
	 * @return string[]
	 */
	public function protection_problems( $problems ) {
		if ( Cloud::has( 'leaked_passwords' ) && ! Leaked_Passwords::is_enabled() ) {
			$problems[] = __( 'Leaked password protection is off. Accounts can use passwords that are already public.', 'guard25' );
		}
		if ( Admin_Allowlist::is_disabled_by_constant() && Admin_Allowlist::networks() ) {
			$problems[] = __( 'The admin network allowlist is switched off by GUARD25_ADMIN_ALLOWLIST_DISABLE in wp-config.php. Remove the line once you can log in again.', 'guard25' );
		}
		return $problems;
	}

	/**
	 * Security alert at the top of the dashboard while accounts use leaked passwords.
	 *
	 * @return void
	 */
	public function render_banner() {
		$compromised = Leaked_Passwords::is_enabled() ? Leaked_Passwords::flagged_users( 5 ) : array( 'total' => 0 );
		if ( $compromised['total'] ) :
			?>
			<div class="guard25-banner">
				<strong><?php esc_html_e( 'SECURITY ALERT', 'guard25' ); ?></strong>
				<?php
				printf(
					/* translators: %s: number of users. */
					esc_html( _n( '%s account logs in with a compromised password. Staff accounts are locked until the password is replaced; customers are alerted on every visit.', '%s accounts log in with compromised passwords. Staff accounts are locked until the password is replaced; customers are alerted on every visit.', $compromised['total'], 'guard25' ) ),
					esc_html( number_format_i18n( $compromised['total'] ) )
				);
				?>
			</div>
		<?php endif; ?>
		<?php
	}

	/**
	 * guard25 cloud cards in a row of the dashboard.
	 *
	 * @param string $row "security" or "login".
	 * @return void
	 */
	public function render_cards( $row ) {
		if ( 'login' === $row ) {
			$this->render_leaked_card();
			return;
		}
		$scan_counts = \guard25\Scan\Scanner::available() ? \guard25\Scan\Findings::counts() : null;
		$scan_last   = \guard25\Scan\Scanner::last();
		$firewall    = \guard25\Firewall::status();
		?>
		<div class="guard25-card">
			<h2><?php esc_html_e( 'Malware and security scan', 'guard25' ); ?></h2>
			<?php if ( null === $scan_counts ) : ?>
				<?php Admin::not_in_plan(); ?>
			<?php else : ?>
				<p>
					<?php if ( $scan_counts['critical'] ) : ?>
						<span class="guard25-badge guard25-badge-critical"><?php echo esc_html( sprintf( /* translators: %d: number. */ _n( '%d critical problem', '%d critical problems', $scan_counts['critical'], 'guard25' ), $scan_counts['critical'] ) ); ?></span>
					<?php elseif ( $scan_counts['total'] ) : ?>
						<span class="guard25-badge guard25-badge-high"><?php echo esc_html( sprintf( /* translators: %d: number. */ _n( '%d open problem', '%d open problems', $scan_counts['total'], 'guard25' ), $scan_counts['total'] ) ); ?></span>
					<?php elseif ( $scan_last ) : ?>
						<span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'No open problems', 'guard25' ); ?></span>
					<?php else : ?>
						<span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Never scanned', 'guard25' ); ?></span>
					<?php endif; ?>
				</p>
				<p><?php echo esc_html( $scan_last ? sprintf( /* translators: %s: date. */ __( 'Last scan: %s.', 'guard25' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $scan_last['finished'] ) ) : __( 'Run the first scan now.', 'guard25' ) ); ?></p>
				<p><a href="<?php echo esc_url( Admin::page_url( Scan_Page::PAGE_SCAN ) ); ?>"><?php esc_html_e( 'Open the scan', 'guard25' ); ?></a></p>
			<?php endif; ?>
		</div>
		<div class="guard25-card">
			<h2><?php esc_html_e( 'Firewall before WordPress', 'guard25' ); ?></h2>
			<p><span class="guard25-badge guard25-badge-<?php echo esc_attr( 'active' === $firewall['state'] ? 'ok' : ( 'pending' === $firewall['state'] ? 'medium' : 'high' ) ); ?>"><?php echo esc_html( $firewall['label'] ); ?></span></p>
			<p><?php echo esc_html( $firewall['detail'] ); ?></p>
			<p><a href="<?php echo esc_url( Admin::page_url( Scan_Page::PAGE_FIREWALL ) ); ?>"><?php esc_html_e( 'Open the firewall', 'guard25' ); ?></a></p>
		</div>
		<div class="guard25-card">
			<h2><?php esc_html_e( 'Configuration lock', 'guard25' ); ?></h2>
			<?php if ( ! \guard25\Config_Lock::is_enabled() ) : ?>
				<p><span class="guard25-badge guard25-badge-medium"><?php esc_html_e( 'Off', 'guard25' ); ?></span></p>
				<p><?php esc_html_e( 'Stops anyone, even an administrator, from changing guard25 or switching it off from the browser. Switch it on on the server with: wp guard25 lock', 'guard25' ); ?></p>
			<?php elseif ( \guard25\Config_Lock::is_locked() ) : ?>
				<p><span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'Locked', 'guard25' ); ?></span></p>
				<p><?php esc_html_e( 'Security settings and guard25 itself cannot be changed from the browser. Unlock on the server with: wp guard25 unlock --minutes=30', 'guard25' ); ?></p>
			<?php else : ?>
				<p><span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Unlocked', 'guard25' ); ?></span></p>
				<p><?php echo esc_html( sprintf( /* translators: %s: date. */ __( 'Changes are allowed until %s, then it locks again by itself.', 'guard25' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), \guard25\Config_Lock::unlocked_until() ) ) ); ?></p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Leaked passwords card.
	 *
	 * @return void
	 */
	private function render_leaked_card() {
		?>
		<div class="guard25-card">
			<h2><?php esc_html_e( 'Leaked passwords', 'guard25' ); ?></h2>
			<?php if ( ! Cloud::has( 'leaked_passwords' ) ) : ?>
				<?php Admin::not_in_plan(); ?>
			<?php elseif ( ! Leaked_Passwords::is_enabled() ) : ?>
				<p><span class="guard25-badge guard25-badge-high"><?php esc_html_e( 'Off', 'guard25' ); ?></span></p>
			<?php else : ?>
				<?php $flagged = Leaked_Passwords::flagged_users( 5 ); ?>
				<p><span class="guard25-badge guard25-badge-ok"><?php esc_html_e( 'On', 'guard25' ); ?></span></p>
				<?php if ( ! $flagged['total'] ) : ?>
					<p><?php esc_html_e( 'No compromised password found so far. Each password is checked when its user logs in.', 'guard25' ); ?></p>
				<?php else : ?>
					<p>
						<?php
						printf(
							/* translators: %s: number of users. */
							esc_html( _n( '%s account uses a compromised password:', '%s accounts use a compromised password:', $flagged['total'], 'guard25' ) ),
							esc_html( number_format_i18n( $flagged['total'] ) )
						);
						?>
					</p>
					<ul class="guard25-user-list">
						<?php foreach ( $flagged['users'] as $flagged_user ) : ?>
							<li>
								<a href="<?php echo esc_url( get_edit_user_link( $flagged_user->ID ) ); ?>"><?php echo esc_html( $flagged_user->user_login ); ?></a>
								<?php if ( Leaked_Passwords::in_forced_role( $flagged_user ) ) : ?>
									<span class="guard25-badge guard25-badge-critical"><?php esc_html_e( 'Locked', 'guard25' ); ?></span>
								<?php endif; ?>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Recent activity at the end of the dashboard, when the plan includes the activity log.
	 *
	 * @return void
	 */
	public function render_recent() {
		$recent = Event_Log::query( array( 'per_page' => 10 ) );
		$types  = Event_Log::event_types();
		?>
		<div class="guard25-card">
			<h2><?php esc_html_e( 'Recent activity', 'guard25' ); ?></h2>
			<?php if ( ! $recent['items'] ) : ?>
				<p><?php esc_html_e( 'Nothing has been logged yet.', 'guard25' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Time', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Severity', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Event', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Details', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'IP address', 'guard25' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $recent['items'] as $event ) : ?>
							<tr>
								<td><?php echo esc_html( IP_Blocker::format_gmt( $event->created_at_gmt ) ); ?></td>
								<td><?php Admin::severity_badge( $event->severity ); ?></td>
								<td><?php echo esc_html( isset( $types[ $event->event_type ] ) ? $types[ $event->event_type ] : $event->event_type ); ?></td>
								<td><?php echo esc_html( $event->message ); ?></td>
								<td><code><?php echo esc_html( $event->ip ); ?></code></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
				<p><a href="<?php echo esc_url( Admin::page_url( self::PAGE_ACTIVITY ) ); ?>"><?php esc_html_e( 'View the full activity log', 'guard25' ); ?></a></p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Renders the activity log.
	 *
	 * @return void
	 */
	public function render_activity() {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			return;
		}

		$cloud = Cloud_Activity::available();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only view switch.
		$view = $cloud && isset( $_GET['view'] ) && 'cloud' === $_GET['view'] ? 'cloud' : 'site';
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Activity Log', 'guard25' ); ?></h1>
			<?php if ( $cloud ) : ?>
				<nav class="nav-tab-wrapper">
					<a class="nav-tab<?php echo 'site' === $view ? ' nav-tab-active' : ''; ?>" href="<?php echo esc_url( Admin::page_url( self::PAGE_ACTIVITY ) ); ?>"><?php esc_html_e( 'On this site', 'guard25' ); ?></a>
					<a class="nav-tab<?php echo 'cloud' === $view ? ' nav-tab-active' : ''; ?>" href="<?php echo esc_url( Admin::page_url( self::PAGE_ACTIVITY, array( 'view' => 'cloud' ) ) ); ?>"><?php esc_html_e( 'History on guard25 cloud', 'guard25' ); ?></a>
				</nav>
			<?php endif; ?>
			<?php
			if ( 'cloud' === $view ) {
				Cloud_Activity::render();
				echo '</div>';
				return;
			}
			$table = new Events_Table();
			$table->prepare_items();
			?>
			<form method="get">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE_ACTIVITY ); ?>" />
				<?php
				$table->search_box( __( 'Search log', 'guard25' ), 'guard25-events' );
				$table->display();
				?>
			</form>
		</div>
		<?php
	}

	/**
	 * Adds the scan, alert and lock sections to the settings screen.
	 *
	 * @param Admin $admin The admin screens of guard25.
	 * @return void
	 */
	public function register_settings( $admin ) {
		add_settings_section( 'guard25_leaked', __( 'Leaked passwords', 'guard25' ), array( $this, 'render_leaked_section' ), Admin::PAGE_SETTINGS );
		add_settings_section( 'guard25_scan', __( 'Malware scan', 'guard25' ), array( $this, 'render_scan_section' ), Admin::PAGE_SETTINGS );
		add_settings_section( 'guard25_notify', __( 'Email notifications', 'guard25' ), array( $this, 'render_notify_section' ), Admin::PAGE_SETTINGS );
		add_settings_section( 'guard25_channels', __( 'Slack, Teams and webhooks', 'guard25' ), array( $this, 'render_channels_section' ), Admin::PAGE_SETTINGS );

		register_setting(
			'guard25_settings',
			Alert_Channels::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Alert_Channels::class, 'sanitize' ),
				'default'           => array(),
				'show_in_rest'      => false,
			)
		);
		if ( Cloud::has( 'alert_channels' ) ) {
			foreach ( Alert_Channels::labels() as $type => $label ) {
				add_settings_field(
					'guard25_channel_' . $type,
					$label,
					array( $this, 'render_channel_field' ),
					Admin::PAGE_SETTINGS,
					'guard25_channels',
					array(
						'type'      => $type,
						'label_for' => 'guard25_channel_' . $type,
					)
				);
			}
			add_settings_field(
				'guard25_channel_webhook_secret',
				__( 'Webhook secret', 'guard25' ),
				array( $this, 'render_channel_secret' ),
				Admin::PAGE_SETTINGS,
				'guard25_channels',
				array( 'label_for' => 'guard25_channel_webhook_secret' )
			);
		}

		$admin->add_fields(
			array(
				'leaked_enabled'      => array( 'guard25_leaked', __( 'Check passwords', 'guard25' ), 'checkbox', __( 'Reject leaked passwords and check existing passwords at login.', 'guard25' ) ),
				'leaked_force_roles'  => array( 'guard25_leaked', __( 'Lock these accounts', 'guard25' ), 'roles', __( 'A locked account sees only a lock screen (no dashboard, no shop, no API) until a new password is set. Administrators are always locked. Every other account gets a red security alert on every dashboard and My Account page.', 'guard25' ) ),
				'scan_auto'           => array( 'guard25_scan', __( 'Automatic scans', 'guard25' ), 'checkbox', __( 'Full scan every day, quick scan of changed files every hour.', 'guard25' ) ),
				'notify_min_severity' => array( 'guard25_notify', __( 'Email me about', 'guard25' ), 'select', __( 'Locked changes, malware and new administrators are critical or high, so they are always included unless you choose "Critical only".', 'guard25' ) ),
				'notify_cooldown'     => array( 'guard25_notify', __( 'At most one email per kind of event every', 'guard25' ), 'select', __( 'guard25 cloud holds back repeats of the same kind and counts them in the next alert.', 'guard25' ) ),
				'notify_recipients'   => array( 'guard25_notify', __( 'Send to', 'guard25' ), 'textarea', __( 'One email address per line, up to 10. Empty: the site\'s admin email.', 'guard25' ) ),
				'notify_users'        => array( 'guard25_notify', __( 'Tell users', 'guard25' ), 'checkbox', __( 'Email users about their own account: login from a new IP address, password changed, recovery code used.', 'guard25' ) ),
			)
		);
	}

	/**
	 * Intro text for the leaked passwords section.
	 *
	 * @return void
	 */
	public function render_leaked_section() {
		if ( ! Cloud::has( 'leaked_passwords' ) ) {
			Admin::not_in_plan();
			return;
		}
		echo '<p>' . esc_html__( 'Passwords are checked on guard25 cloud against billions of passwords from data breaches. Only the first 5 characters of a one-way hash of the password are sent; the password never leaves this site.', 'guard25' ) . '</p>';
		echo '<p>' . esc_html__( 'Leaked passwords are rejected on registration, password changes and resets. Existing passwords are checked at login, at most once a day.', 'guard25' ) . '</p>';
	}

	/**
	 * Intro text for the malware scan section.
	 *
	 * @return void
	 */
	public function render_scan_section() {
		$text = Cloud::has( 'malware_scan' )
			? __( 'guard25 cloud compares WordPress and plugin files with the official releases, looks for malware signatures and PHP files in uploads, and reports files that changed since the last scan. Weak passwords are tested on this site.', 'guard25' )
			: __( 'Weak passwords are tested on this site. The malware and security checks run on guard25 cloud and need a guard25 license.', 'guard25' );
		echo '<p>' . esc_html( $text ) . ' <a href="' . esc_url( Admin::page_url( Scan_Page::PAGE_SCAN ) ) . '">' . esc_html__( 'Open the scan', 'guard25' ) . '</a></p>';
	}

	/**
	 * Intro text for the notifications section.
	 *
	 * @return void
	 */
	public function render_notify_section() {
		if ( ! Cloud::has( 'email_alerts' ) ) {
			echo '<p>' . esc_html__( 'Security alerts are sent by guard25 cloud and need a plan with email alerts. Notices to users about their own account are sent by this site and are free.', 'guard25' ) . '</p>';
			return;
		}
		echo '<p>' . esc_html__( 'guard25 cloud emails you about new plugins, administrator and permission changes, settings changes, file tampering, suspicious logins and new scan findings.', 'guard25' ) . '</p>';
	}

	/**
	 * Intro text for the alert channel section.
	 *
	 * @return void
	 */
	public function render_channels_section() {
		if ( ! Cloud::has( 'alert_channels' ) ) {
			Admin::not_in_plan();
			return;
		}
		echo '<p>' . esc_html__( 'guard25 cloud also sends every alert to these channels. The addresses are stored encrypted, sent only to guard25 cloud and never shown again: a saved address shows its host, and an empty field keeps it. Webhooks get a JSON message; with a secret it is signed (header X-Guard25-Signature: sha256= HMAC-SHA256 of the timestamp, a dot and the body).', 'guard25' ) . '</p>';
		echo '<input type="hidden" name="' . esc_attr( Alert_Channels::OPTION ) . '[form]" value="1" />';
	}

	/**
	 * Field for one channel address. The saved address is never printed.
	 *
	 * @param array{type: string} $args Channel type.
	 * @return void
	 */
	public function render_channel_field( $args ) {
		$type    = $args['type'];
		$current = Alert_Channels::describe();
		$name    = Alert_Channels::OPTION;
		$hints   = array(
			'slack'   => 'https://hooks.slack.com/services/…',
			'teams'   => 'https://….webhook.office.com/…',
			'webhook' => 'https://example.com/guard25-alerts',
		);
		printf(
			'<input type="url" class="regular-text code" id="%1$s" name="%2$s[%3$s]" value="" placeholder="%4$s" autocomplete="off" spellcheck="false" />',
			esc_attr( 'guard25_channel_' . $type ),
			esc_attr( $name ),
			esc_attr( $type ),
			esc_attr( isset( $current[ $type ] ) ? __( 'Saved – enter a new address to replace it', 'guard25' ) : $hints[ $type ] )
		);
		if ( isset( $current[ $type ] ) ) {
			echo '<p class="description"><span class="guard25-badge guard25-badge-ok">' . esc_html__( 'Set', 'guard25' ) . '</span> ' . esc_html( $current[ $type ]['host'] ) . ' &nbsp; <label><input type="checkbox" name="' . esc_attr( $name ) . '[remove][]" value="' . esc_attr( $type ) . '" /> ' . esc_html__( 'Remove', 'guard25' ) . '</label></p>';
		}
	}

	/**
	 * Field for the webhook secret. The saved secret is never printed.
	 *
	 * @return void
	 */
	public function render_channel_secret() {
		$current = Alert_Channels::describe();
		$name    = Alert_Channels::OPTION;
		printf(
			'<input type="password" class="regular-text code" id="guard25_channel_webhook_secret" name="%1$s[webhook_secret]" value="" autocomplete="new-password" spellcheck="false" />',
			esc_attr( $name )
		);
		if ( ! empty( $current['webhook']['secret'] ) ) {
			echo '<p class="description"><span class="guard25-badge guard25-badge-ok">' . esc_html__( 'Set', 'guard25' ) . '</span> &nbsp; <label><input type="checkbox" name="' . esc_attr( $name ) . '[remove][]" value="webhook_secret" /> ' . esc_html__( 'Remove', 'guard25' ) . '</label></p>';
		}
		echo '<p class="description">' . esc_html__( 'Optional, 16 to 128 characters. Used only with the webhook.', 'guard25' ) . '</p>';
	}

	/**
	 * "Send test message" below the settings form.
	 *
	 * @return void
	 */
	public function render_channel_test() {
		if ( ! Cloud::has( 'alert_channels' ) || ! Alert_Channels::entries() ) {
			return;
		}
		$name   = 'guard25_channel_test_' . get_current_user_id();
		$notice = get_transient( $name );
		delete_transient( $name );
		if ( is_array( $notice ) ) {
			printf( '<div class="notice notice-%1$s inline"><p>%2$s</p></div>', esc_attr( $notice[0] ), esc_html( $notice[1] ) );
		}
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="guard25_alert_channels_test" />
			<?php wp_nonce_field( 'guard25_alert_channels_test' ); ?>
			<p>
				<?php submit_button( __( 'Send test message', 'guard25' ), 'secondary', 'submit', false ); ?>
				<span class="description"><?php esc_html_e( 'guard25 cloud sends a test alert to every saved channel.', 'guard25' ); ?></span>
			</p>
		</form>
		<?php
	}

	/**
	 * Sends a test message to the alert channels.
	 *
	 * @return void
	 */
	public function handle_channel_test() {
		check_admin_referer( 'guard25_alert_channels_test' );
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			wp_die( esc_html__( 'Not allowed.', 'guard25' ), 403 );
		}
		$result = Alert_Channels::test();
		if ( is_wp_error( $result ) ) {
			$notice = array(
				'error',
				'rate_limited' === $result->get_error_code()
					? __( 'Too many test messages. Try again in a few minutes.', 'guard25' )
					/* translators: %s: error message. */
					: sprintf( __( 'The test message was not sent: %s', 'guard25' ), $result->get_error_message() ),
			);
		} else {
			$notice = array(
				'success',
				sprintf(
					/* translators: %s: number of channels. */
					_n( 'Test message queued for %s channel. It should arrive within a minute.', 'Test message queued for %s channels. They should arrive within a minute.', max( 1, (int) $result ), 'guard25' ),
					number_format_i18n( (int) $result )
				),
			);
		}
		set_transient( 'guard25_channel_test_' . get_current_user_id(), $notice, MINUTE_IN_SECONDS );
		wp_safe_redirect( Admin::page_url( Admin::PAGE_SETTINGS ) . '#guard25_channel_slack' );
		exit;
	}
}
