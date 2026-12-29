<?php
/**
 * The guard25 → License screen: license install, check-in and status.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Cloud\Alert_Channels;
use guard25\Cloud\Catalog;
use guard25\Cloud\Cloud;
use guard25\Cloud\Ip_Reputation;
use guard25\Cloud\Offsite_Log;
use guard25\Cloud\Secret_Box;
use guard25\Cloud\Services;
use guard25\Cloud\Virtual_Patches;

defined( 'ABSPATH' ) || exit;

final class License_Page {

	/**
	 * Menu slug.
	 */
	const PAGE = 'guard25-license';

	const LEGAL_URL = 'https://my.solution25.com/legal/';

	/**
	 * Hook suffix of the screen.
	 *
	 * @var string
	 */
	private $hook = '';

	/**
	 * Error of the last install, shown in the form that sent it.
	 *
	 * @var array{form: string, message: string, key: string}|null
	 */
	private $form_error = null;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'add_menu' ), 20 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_guard25_cloud_install', array( $this, 'handle_install' ) );
		add_action( 'admin_post_guard25_cloud_sync', array( $this, 'handle_sync' ) );
		add_action( 'admin_post_guard25_cloud_disconnect', array( $this, 'handle_disconnect' ) );
		add_action( 'admin_post_guard25_cloud_dismiss', array( $this, 'handle_dismiss' ) );
		add_action( 'admin_notices', array( $this, 'render_plugins_banner' ) );
		add_action( 'admin_notices', array( $this, 'render_switched_off_alert' ) );
	}

	/**
	 * Adds guard25 → License.
	 *
	 * @return void
	 */
	public function add_menu() {
		$this->hook = (string) add_submenu_page(
			Admin::PAGE_DASHBOARD,
			__( 'License', 'guard25' ),
			__( 'License', 'guard25' ),
			Admin::CAPABILITY,
			self::PAGE,
			array( $this, 'render' )
		);
	}

	/**
	 * Stylesheet on this screen and on the Plugins screen (banner); script on
	 * this screen only.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		$on_page = $hook_suffix === $this->hook;
		if ( $on_page || ( 'plugins.php' === $hook_suffix && $this->should_show_banner() ) ) {
			wp_enqueue_style( 'guard25-license', GUARD25_URL . 'assets/css/license.css', array(), $this->asset_version( 'assets/css/license.css' ) );
		}
		if ( $on_page ) {
			wp_enqueue_script(
				'guard25-license',
				GUARD25_URL . 'assets/js/license.js',
				array(),
				$this->asset_version( 'assets/js/license.js' ),
				array(
					'in_footer' => true,
					'strategy'  => 'defer',
				)
			);
		}
	}

	/**
	 * Version string of an asset: plugin version plus file time, so a changed
	 * file is never served from the browser cache.
	 *
	 * @param string $file Path relative to the plugin folder.
	 * @return string
	 */
	private function asset_version( $file ) {
		$path = GUARD25_PATH . $file;
		return GUARD25_VERSION . ( is_readable( $path ) ? '.' . (int) filemtime( $path ) : '' );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Handlers
	 * ---------------------------------------------------------------------
	 */

	/**
	 * @return void
	 */
	public function handle_install() {
		$this->guard( 'guard25_cloud_install' );
		if ( Cloud::is_connected() ) {
			$this->refuse_if_locked( __( 'install another license', 'guard25' ) );
		}
		$key       = isset( $_POST['license_key'] ) ? sanitize_text_field( wp_unslash( $_POST['license_key'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in guard().
		$replacing = Cloud::is_connected();
		$result    = Cloud::connect( $key, true );
		if ( is_wp_error( $result ) ) {
			$this->flash( 'error', $result->get_error_message(), 'key', $key );
		} else {
			Services::after_connect();
			$this->flash( 'success', $replacing ? __( 'The license was replaced.', 'guard25' ) : __( 'Your key is active. guard25 cloud now protects this site.', 'guard25' ) );
		}
		wp_safe_redirect( Admin::page_url( self::PAGE ) );
		exit;
	}

	/**
	 * Check now, or Reconnect after the site was disconnected on my.solution25.
	 *
	 * @return void
	 */
	public function handle_sync() {
		$this->guard( 'guard25_cloud_sync' );
		$reconnect = ! empty( $_POST['reconnect'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in guard().
		$state     = Cloud::check_in( $reconnect );
		$license   = Cloud::license();
		if ( $license['active'] ) {
			if ( $reconnect ) {
				// A reconnect activates again, which takes no service fields: check in once more.
				Services::after_connect();
			} else {
				Services::refresh_status();
			}
		}
		if ( $license['active'] ) {
			$this->flash( 'success', __( 'License checked.', 'guard25' ) );
		} else {
			$labels = Cloud::state_labels();
			$detail = '' !== $license['error'] ? Cloud::error( $license['error'] )->get_error_message() : '';
			$this->flash( 'error', trim( ( $labels[ $license['state'] ] ?? $state ) . '. ' . $detail ) );
		}
		wp_safe_redirect( Admin::page_url( self::PAGE ) );
		exit;
	}

	/**
	 * Disconnect: releases this site at the license service.
	 *
	 * @return void
	 */
	public function handle_disconnect() {
		$this->guard( 'guard25_cloud_disconnect' );
		$this->refuse_if_locked( __( 'disconnect the license', 'guard25' ) );
		$result = Cloud::disconnect();
		if ( is_wp_error( $result ) ) {
			$this->flash( 'error', __( 'Not disconnected: ', 'guard25' ) . $result->get_error_message() );
		} else {
			$this->flash( 'warning', __( 'guard25 was disconnected from this site. Its shop slot is free for another site, and guard25 no longer protects this one.', 'guard25' ) );
		}
		wp_safe_redirect( Admin::page_url( self::PAGE ) );
		exit;
	}

	/**
	 * Stops license and connection changes while the configuration is locked.
	 *
	 * @param string $what What was attempted.
	 * @return void
	 */
	private function refuse_if_locked( $what ) {
		/**
		 * Filters whether a license or connection change is refused, for
		 * example by the configuration lock. Return the
		 * message to show, or an empty string to allow the change.
		 *
		 * @param string $refused Message; empty allows the change.
		 * @param string $what    What was attempted.
		 */
		$refused = (string) apply_filters( 'guard25_refuse_license_change', '', $what );
		if ( '' === $refused ) {
			return;
		}
		$this->flash( 'error', $refused );
		wp_safe_redirect( Admin::page_url( self::PAGE ) );
		exit;
	}

	/**
	 * Hides the Plugins screen banner for this user.
	 *
	 * @return void
	 */
	public function handle_dismiss() {
		$this->guard( 'guard25_cloud_dismiss' );
		update_user_meta( get_current_user_id(), 'guard25_license_banner_dismissed', time() );
		wp_safe_redirect( admin_url( 'plugins.php' ) );
		exit;
	}

	/**
	 * Capability and nonce for every form here.
	 *
	 * @param string $action Nonce action.
	 * @return void
	 */
	private function guard( $action ) {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'guard25' ), 403 );
		}
		check_admin_referer( $action );
	}

	/**
	 * One message for the next page view.
	 *
	 * @param string $type    success | error | warning.
	 * @param string $message Message.
	 * @param string $form    Install form the message belongs to ("key"), or '' for the top of the screen.
	 * @param string $key     License key to put back into that form; stored encrypted.
	 * @return void
	 */
	private function flash( $type, $message, $form = '', $key = '' ) {
		set_transient(
			'guard25_license_notice_' . get_current_user_id(),
			array( $type, $message, $form, '' === $key ? '' : Secret_Box::seal( $key ) ),
			MINUTE_IN_SECONDS
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Screen
	 * ---------------------------------------------------------------------
	 */

	/**
	 * @return void
	 */
	public function render() {
		$name   = 'guard25_license_notice_' . get_current_user_id();
		$notice = get_transient( $name );
		delete_transient( $name );
		$view = Cloud::is_connected() ? 'active' : 'ask';

		// An install error goes into the form that sent it.
		$this->form_error = null;
		if ( is_array( $notice ) && 'key' === ( $notice[2] ?? '' ) ) {
			$this->form_error = array(
				'form'    => 'key',
				'message' => (string) $notice[1],
				'key'     => empty( $notice[3] ) ? '' : substr( (string) Secret_Box::open( (string) $notice[3] ), 0, 48 ),
			);
			$notice           = null;
		}
		?>
		<div class="wrap guard25-license" data-g25-view="<?php echo esc_attr( $view ); ?>">
			<hr class="wp-header-end">
			<?php
			if ( is_array( $notice ) ) {
				$this->notice( (string) $notice[0], (string) $notice[1] );
			}
			if ( ! Cloud::is_configured() ) {
				$this->notice( 'warning', Cloud::error( Cloud::STATE_NOT_CONFIGURED )->get_error_message() );
			}
			if ( 'active' === $view ) {
				$this->render_connected();
			} else {
				$this->render_ask();
			}
			?>
		</div>
		<?php
	}

	/**
	 * Notice above the guard25 header, in the WordPress notice shape.
	 *
	 * @param string $type    success | error | warning.
	 * @param string $message Message.
	 * @return void
	 */
	private function notice( $type, $message ) {
		$class = array(
			'success' => 'ok',
			'error'   => 'err',
			'warning' => 'warn',
		);
		?>
		<div class="sg-wn <?php echo esc_attr( $class[ $type ] ?? 'warn' ); ?>" role="<?php echo 'success' === $type ? 'status' : 'alert'; ?>">
			<?php $this->icon( 'success' === $type ? 'shield' : 'alert' ); ?>
			<p><?php echo esc_html( $message ); ?></p>
		</div>
		<?php
	}

	/**
	 * @return void
	 */
	private function render_ask() {
		?>
		<section class="sg-hero" aria-labelledby="g25-title">
			<div class="sg-ht">
				<?php $this->logo(); ?>
				<h1 id="g25-title"><?php esc_html_e( 'guard25 cloud does not protect this site yet.', 'guard25' ); ?></h1>
				<p class="sg-lead"><?php esc_html_e( 'Two-factor login, IP blocking and the firewall already run on this site. The cloud protections need a key: get one and activate them.', 'guard25' ); ?></p>
			</div>
		</section>

		<section class="sg-card sg-full" id="g25-install" aria-labelledby="g25-install-title">
			<h2 id="g25-install-title"><?php esc_html_e( 'License key', 'guard25' ); ?></h2>
			<p><?php esc_html_e( 'One license protects one site.', 'guard25' ); ?></p>
			<?php $this->render_key_form( 'g25-install', 'full', __( 'Activate protection', 'guard25' ) ); ?>
		</section>

		<?php $this->render_key_features(); ?>
		<?php
	}

	/**
	 * @return void
	 */
	private function render_key_features() {
		$features = Catalog::key_features( Catalog::get(), get_user_locale() );
		$texts    = self::feature_descriptions();
		$names    = Cloud::feature_names();
		$free     = array();
		foreach ( array_diff( Cloud::FREE, array_keys( $features ) ) as $id ) {
			$free[] = $names[ $id ];
		}
		?>
		<section class="sg-card sg-full" aria-labelledby="g25-features-title">
			<h2 id="g25-features-title"><?php esc_html_e( 'What your key switches on', 'guard25' ); ?></h2>
			<ul class="sg-fg">
				<?php foreach ( $features as $id => $name ) : ?>
					<li>
						<?php $this->icon( 'check' ); ?>
						<span>
							<b><?php echo esc_html( $name ); ?></b>
							<?php if ( isset( $texts[ $id ] ) ) : ?>
								<span><?php echo esc_html( $texts[ $id ] ); ?></span>
							<?php endif; ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
			<?php if ( $free ) : ?>
				<p class="sg-muted">
					<?php
					/* translators: %s: list of feature names. */
					echo esc_html( sprintf( __( 'Already running on this site without a key: %s.', 'guard25' ), implode( ', ', $free ) ) );
					?>
				</p>
			<?php endif; ?>
		</section>
		<?php
	}

	/**
	 * @return array<string, string>
	 */
	public static function feature_descriptions() {
		return array(
			'ip_blocking'          => __( 'Password guessing is locked out.', 'guard25' ),
			'leaked_passwords'     => __( 'Known passwords are blocked.', 'guard25' ),
			'activity_log'         => __( 'Every event kept safe on guard25 cloud.', 'guard25' ),
			'malware_scan'         => __( 'Infected and changed files are found.', 'guard25' ),
			'two_factor'           => __( 'A stolen password alone is not enough.', 'guard25' ),
			'security_scan'        => __( 'Server setup, admins, public files, injected scripts.', 'guard25' ),
			'firewall'             => __( 'Bots and attacks are banned.', 'guard25' ),
			'email_alerts'         => __( 'New admins and changes in your inbox at once.', 'guard25' ),
			'vulnerability_alerts' => __( 'You know when a plugin needs an update.', 'guard25' ),
			'security_reports'     => __( 'A weekly summary by email.', 'guard25' ),
			'config_lock'          => __( 'Even a hijacked admin cannot switch it off.', 'guard25' ),
			'cloud_check'          => __( 'Suspicious files are checked in the cloud.', 'guard25' ),
			'offsite_log'          => __( 'A copy of the log no attacker can erase.', 'guard25' ),
			'offsite_alerts'       => __( 'Alerts even when the site itself is hacked.', 'guard25' ),
			'ip_reputation'        => __( 'Known attackers stay out.', 'guard25' ),
			'uptime_monitoring'    => __( 'You know at once when the site is down.', 'guard25' ),
			'domain_monitoring'    => __( 'Certificate, DNS and domain expiry in view.', 'guard25' ),
			'blocklist_monitoring' => __( 'You know when the site lands on a blocklist.', 'guard25' ),
			'alert_channels'       => __( 'Alerts in Slack, Teams or your webhook.', 'guard25' ),
			'script_monitoring'    => __( 'New scripts on payment pages are reported.', 'guard25' ),
			'virtual_patching'     => __( 'Known attacks are blocked before you update.', 'guard25' ),
		);
	}

	/**
	 * @return void
	 */
	private function render_connected() {
		$license   = Cloud::license();
		$labels    = Cloud::state_labels();
		$state     = $license['state'];
		$names     = Cloud::feature_names();
		$format    = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$help      = array(
			Cloud::STATE_UNREACHABLE  => __( 'The license service has not answered for too long, so the guard25 cloud services stopped. Two-factor login and IP blocking keep running. Make sure this site can reach the service, then click Check now.', 'guard25' ),
			Cloud::STATE_INACTIVE     => __( 'The subscription ended or is unpaid. Renew it on my.solution25; guard25 switches back on with the next check.', 'guard25' ),
			Cloud::STATE_REPLACED     => __( 'This key was replaced by a new one. Paste the new key from my.solution25.', 'guard25' ),
			Cloud::STATE_INVALID      => __( 'This key was revoked. Paste a new key from my.solution25.', 'guard25' ),
			Cloud::STATE_DISCONNECTED => __( 'This site was disconnected on my.solution25. Reconnect it, or paste another key.', 'guard25' ),
			Cloud::STATE_SHOP_LIMIT   => __( 'This license already protects another site, and one license covers one site. Disconnect that site on my.solution25 or get a license for this one, then reconnect.', 'guard25' ),
			Cloud::STATE_MOVED        => __( 'This site now runs at a different address, so it counts as a new site. guard25 connects it with the next check; if the license is still used at the old address, disconnect it on my.solution25.', 'guard25' ),
		);
		$reconnect = in_array( $state, array( Cloud::STATE_DISCONNECTED, Cloud::STATE_SHOP_LIMIT, Cloud::STATE_MOVED ), true );
		?>
		<?php if ( '' !== $license['error'] && $license['active'] ) : ?>
			<div class="sg-wn warn" role="alert">
				<?php $this->icon( 'alert' ); ?>
				<p><strong><?php esc_html_e( 'Last check failed:', 'guard25' ); ?></strong> <?php echo esc_html( Cloud::error( $license['error'] )->get_error_message() ); ?></p>
			</div>
		<?php endif; ?>

		<?php if ( $license['active'] ) : ?>
			<section class="sg-hero" aria-labelledby="g25-title">
				<div class="sg-ht">
					<?php $this->logo(); ?>
					<h1 id="g25-title"><?php esc_html_e( 'guard25 protects this site.', 'guard25' ); ?></h1>
					<p class="sg-lead">
						<?php
						if ( Cloud::STATE_GRACE === $state && $license['grace_until'] ) {
							/* translators: %s: date. */
							printf( esc_html__( 'This key was renewed. Paste the new key before %s, then this site keeps its protection.', 'guard25' ), esc_html( wp_date( $format, $license['grace_until'] ) ) );
						} else {
							esc_html_e( 'All protection features are active.', 'guard25' );
						}
						?>
					</p>
				</div>
			</section>
		<?php else : ?>
			<section class="sg-hero is-off" aria-labelledby="g25-title">
				<div class="sg-ht">
					<?php $this->logo(); ?>
					<h1 id="g25-title"><?php esc_html_e( 'The guard25 cloud services are paused.', 'guard25' ); ?></h1>
					<p class="sg-lead">
						<?php
						echo esc_html(
							$help[ $state ] ?? __( 'The license of this site is not active, so the guard25 cloud services stopped. Two-factor login and IP blocking keep running. Renew the license or install another one.', 'guard25' )
						);
						?>
					</p>
				</div>
				<div class="sg-ha">
					<?php $this->get_license_button(); ?>
					<a class="sg-ln" href="#g25-change"><?php esc_html_e( 'Install another license', 'guard25' ); ?></a>
				</div>
			</section>
		<?php endif; ?>

		<div class="sg-grid">
			<div>
				<section class="sg-card" aria-labelledby="g25-license-title">
					<h2 id="g25-license-title"><?php esc_html_e( 'License', 'guard25' ); ?></h2>
					<dl class="sg-dl">
						<dt><?php esc_html_e( 'Status', 'guard25' ); ?></dt>
						<dd>
							<span class="sg-on <?php echo esc_attr( $license['active'] ? ( Cloud::STATE_GRACE === $state ? 'warn' : 'on' ) : 'off' ); ?>"><i aria-hidden="true"></i><?php echo esc_html( $labels[ $state ] ?? $state ); ?></span>
						</dd>
						<?php if ( '' !== $license['licensed_to'] ) : ?>
							<dt><?php esc_html_e( 'Licensed to', 'guard25' ); ?></dt>
							<dd><?php echo esc_html( $license['licensed_to'] ); ?></dd>
						<?php endif; ?>
						<?php if ( '' !== $license['key_hint'] ) : ?>
							<dt><?php esc_html_e( 'License key', 'guard25' ); ?></dt>
							<dd><code><?php echo esc_html( $license['key_hint'] ); ?></code></dd>
						<?php endif; ?>
						<dt><?php esc_html_e( 'Last check', 'guard25' ); ?></dt>
						<dd>
							<?php
							echo $license['checked_at']
								/* translators: %s: time span, e.g. "5 mins". */
								? esc_html( sprintf( __( '%s ago', 'guard25' ), human_time_diff( $license['checked_at'] ) ) )
								: esc_html__( 'Never', 'guard25' );
							?>
						</dd>
						<dt><?php esc_html_e( 'Site ID', 'guard25' ); ?></dt>
						<dd><code><?php echo esc_html( $license['instance_id'] ); ?></code></dd>
					</dl>
					<div class="sg-bt">
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="guard25_cloud_sync">
							<?php if ( $reconnect ) : ?>
								<input type="hidden" name="reconnect" value="1">
							<?php endif; ?>
							<?php wp_nonce_field( 'guard25_cloud_sync' ); ?>
							<button class="sg-pb" type="submit"><?php echo esc_html( $reconnect ? __( 'Reconnect', 'guard25' ) : __( 'Check now', 'guard25' ) ); ?></button>
						</form>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="guard25_cloud_disconnect">
							<?php wp_nonce_field( 'guard25_cloud_disconnect' ); ?>
							<button class="sg-ob red" type="submit"><?php esc_html_e( 'Disconnect', 'guard25' ); ?></button>
						</form>
						<a class="sg-ob" href="<?php echo esc_url( Cloud::url() ); ?>" target="_blank" rel="noopener noreferrer">
							<?php esc_html_e( 'Manage on my.solution25', 'guard25' ); ?>
							<?php $this->icon( 'external' ); ?>
							<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'guard25' ); ?></span>
						</a>
					</div>
					<p class="sg-muted"><?php esc_html_e( 'Deleting guard25? Disconnect here first, so the license is free for another site. Deleting the plugin also tries to free it, but only briefly and without showing whether it worked. Switching the plugin off keeps the license on this site.', 'guard25' ); ?></p>
				</section>

				<section class="sg-card sg-ch" id="g25-change" aria-labelledby="g25-change-title">
					<h2 id="g25-change-title"><?php echo esc_html( $license['active'] ? __( 'Change your license', 'guard25' ) : __( 'Install another license', 'guard25' ) ); ?></h2>
					<p><?php esc_html_e( 'Renewed your key or got a new one? Paste it here. It replaces the license this site uses.', 'guard25' ); ?></p>
					<?php $this->render_key_form( 'g25-change', 'row', __( 'Replace license', 'guard25' ) ); ?>
				</section>
			</div>

			<?php $this->render_protections( $license ); ?>
		</div>

		<?php if ( $license['active'] ) : ?>
			<?php $this->render_services( $license, $names, $format ); ?>
		<?php endif; ?>
		<?php
	}

	/**
	 * @param array<string, mixed> $license
	 * @return void
	 */
	private function render_protections( array $license ) {
		$all    = Cloud::feature_names();
		$names  = array_merge(
			array_intersect_key( $all, array_flip( Cloud::FREE ) ),
			array_diff_key( $all, array_flip( Cloud::FREE ) )
		);
		$active = ! empty( $license['active'] );
		$plans  = $active ? (array) $license['features'] : array();
		?>
		<section class="sg-card" aria-labelledby="g25-protection-title">
			<h2 id="g25-protection-title"><?php esc_html_e( 'Your protection', 'guard25' ); ?></h2>
			<p>
				<?php
				echo $active
					? esc_html__( 'What guard25 runs on this site.', 'guard25' )
					: esc_html__( 'What guard25 runs on this site. Everything that runs on the site is free; the services that run on guard25 cloud need a license.', 'guard25' );
				?>
			</p>
			<ul class="sg-pl">
				<?php foreach ( $names as $id => $feature ) : ?>
					<?php
					if ( in_array( $id, Cloud::FREE, true ) ) {
						$on    = true;
						$label = __( 'Free', 'guard25' );
					} else {
						$in_plan = in_array( $id, $plans, true );
						$on      = $in_plan && in_array( $id, Cloud::AVAILABLE, true );
						if ( $on ) {
							$label = __( 'On', 'guard25' );
						} elseif ( $in_plan ) {
							$label = __( 'Coming soon', 'guard25' );
						} elseif ( $active ) {
							$label = __( 'Not included', 'guard25' );
						} else {
							$label = __( 'Off', 'guard25' );
						}
					}
					?>
					<li class="<?php echo $on ? 'is-on' : 'is-off'; ?>">
						<?php $this->icon( $on ? 'on' : 'off' ); ?>
						<span class="sg-fn"><?php echo esc_html( $feature ); ?></span>
						<span class="sg-st"><?php echo esc_html( $label ); ?></span>
					</li>
				<?php endforeach; ?>
			</ul>
		</section>
		<?php
	}

	/**
	 * @param array<string, mixed>  $license
	 * @param array<string, string> $names
	 * @param string                $format
	 * @return void
	 */
	private function render_services( array $license, array $names, $format ) {
		$status = Services::status();
		$rows   = array( 'uptime_monitoring', 'domain_monitoring', 'blocklist_monitoring', 'offsite_log', 'offsite_alerts', 'alert_channels', 'security_reports', 'vulnerability_alerts', 'script_monitoring', 'virtual_patching', 'ip_reputation' );
		$late   = array( 'domain_monitoring', 'blocklist_monitoring', 'alert_channels', 'script_monitoring', 'virtual_patching' );
		$ago    = static function ( $time ) {
			/* translators: %s: time span, e.g. "5 mins". */
			return sprintf( __( '%s ago', 'guard25' ), human_time_diff( $time ) );
		};
		?>
		<section class="sg-card sg-full sg-svc" aria-labelledby="g25-services-title">
			<h2 id="g25-services-title"><?php esc_html_e( 'guard25 cloud services', 'guard25' ); ?></h2>
			<p>
				<?php
				echo null === $status
					? esc_html__( 'What guard25 cloud does for this site, away from it. The status shows after the next check (once an hour, or Check now).', 'guard25' )
					/* translators: %s: time span, e.g. "5 mins ago". */
					: esc_html( sprintf( __( 'What guard25 cloud does for this site, away from it. Status of %s.', 'guard25' ), $ago( (int) $status['at'] ) ) );
				?>
			</p>
			<ul class="sg-pl">
				<?php foreach ( $rows as $id ) : ?>
					<?php
					$in_plan = in_array( $id, $license['features'], true );
					$data    = null === $status ? null : ( $status[ $id ] ?? null );
					$tone    = 'on';
					$value   = '';
					if ( ! $in_plan || ( null !== $status && null === $data && ! in_array( $id, $late, true ) ) ) {
						$tone  = '';
						$value = __( 'Not included', 'guard25' );
					} elseif ( 'offsite_log' === $id && ! Offsite_Log::is_enabled() ) {
						$tone  = 'warn';
						$value = __( 'Switched off in Settings', 'guard25' );
					} elseif ( null === $data && in_array( $id, $late, true ) ) {
						$tone  = 'warn';
						$value = __( 'Unknown until the next check', 'guard25' );
					} elseif ( null === $data ) {
						$value = __( 'On', 'guard25' );
					} else {
						list( $tone, $value ) = $this->service_value( $id, $data, $format, $ago );
					}
					if ( 'offsite_log' === $id && '' !== $tone ) {
						$offsite = Offsite_Log::counts();
						if ( $offsite['failed'] > 0 ) {
							$tone   = 'warn';
							$value .= ' · ' . sprintf(
								/* translators: %s: number of events. */
								_n( '%s event refused by guard25 cloud, kept in this log (see Activity log)', '%s events refused by guard25 cloud, kept in this log (see Activity log)', $offsite['failed'], 'guard25' ),
								number_format_i18n( $offsite['failed'] )
							);
						}
						if ( $offsite['pending'] > 0 ) {
							$value .= ' · ' . sprintf(
								/* translators: %s: number of events. */
								_n( '%s event waiting to be sent', '%s events waiting to be sent', $offsite['pending'], 'guard25' ),
								number_format_i18n( $offsite['pending'] )
							);
						}
					}
					$failure = '' !== $tone ? Services::failure( $id ) : null;
					if ( $failure ) {
						$tone   = 'warn';
						$value .= ' · ' . sprintf(
							/* translators: %s: time span, e.g. "5 mins ago". */
							__( 'not reachable since %s, guard25 retries', 'guard25' ),
							$ago( $failure['since'] )
						);
					}
					?>
					<li class="<?php echo '' !== $tone ? 'is-on' : 'is-off'; ?>">
						<?php $this->icon( '' !== $tone ? 'on' : 'off' ); ?>
						<span class="sg-fn"><?php echo esc_html( $names[ $id ] ?? $id ); ?></span>
						<span class="sg-st">
							<?php if ( '' !== $tone ) : ?>
								<span class="sg-on <?php echo esc_attr( $tone ); ?>"><i aria-hidden="true"></i><?php echo esc_html( $value ); ?></span>
							<?php else : ?>
								<?php echo esc_html( $value ); ?>
							<?php endif; ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
		</section>
		<?php
	}

	/**
	 * State and text of one cloud service.
	 *
	 * @param string               $id     Feature.
	 * @param array<string, mixed> $data   Its section of the status.
	 * @param string               $format Date and time format.
	 * @param callable             $ago    Formats "… ago".
	 * @return array{0: string, 1: string} Tone (on, warn, off) and text.
	 */
	private function service_value( $id, array $data, $format, $ago ) {
		switch ( $id ) {
			case 'uptime_monitoring':
				$percent = static function ( $value ) {
					return null === $value ? '–' : number_format_i18n( (float) $value, 2 ) . ' %';
				};
				if ( 'down' === $data['state'] ) {
					return array(
						'off',
						$data['since']
							/* translators: %s: time span, e.g. "5 mins ago". */
							? sprintf( __( 'Down since %s', 'guard25' ), $ago( $data['since'] ) )
							: __( 'Down', 'guard25' ),
					);
				}
				if ( 'unmonitorable' === $data['state'] || '' === $data['url'] ) {
					// No address stored: the home page is not a public http(s) address on port 80 or 443.
					return array( 'warn', __( 'The site address cannot be checked from outside', 'guard25' ) );
				}
				if ( 'up' !== $data['state'] ) {
					return array( 'on', __( 'Waiting for the first check', 'guard25' ) );
				}
				/* translators: 1: uptime percentage of the last 24 hours, 2: of the last 7 days. */
				return array( 'on', sprintf( __( 'Up · %1$s (24 h) · %2$s (7 days)', 'guard25' ), $percent( $data['day'] ), $percent( $data['week'] ) ) );

			case 'offsite_log':
				$text = sprintf(
					/* translators: %s: number of events. */
					_n( '%s event stored', '%s events stored', (int) $data['events'], 'guard25' ),
					number_format_i18n( (int) $data['events'] )
				);
				if ( $data['last'] ) {
					/* translators: %s: time span, e.g. "5 mins ago". */
					$text .= ' · ' . sprintf( __( 'last %s', 'guard25' ), $ago( $data['last'] ) );
				}
				return array( 'on', $text );

			case 'offsite_alerts':
				if ( $data['fallback'] || ! $data['recipients'] ) {
					return array( 'on', __( 'Emails go to the license owner', 'guard25' ) );
				}
				/* translators: %s: masked email addresses. */
				return array( 'on', sprintf( __( 'Emails go to %s', 'guard25' ), implode( ', ', $data['recipients'] ) ) );

			case 'security_reports':
				if ( $data['next'] ) {
					/* translators: %s: date and time. */
					return array( 'on', sprintf( __( 'Next report %s', 'guard25' ), wp_date( $format, $data['next'] ) ) );
				}
				return array( 'on', __( 'Weekly, by email', 'guard25' ) );

			case 'vulnerability_alerts':
				if ( ! $data['checked'] ) {
					return array( 'on', __( 'Waiting for the first check', 'guard25' ) );
				}
				$text = (int) $data['affected'] > 0
					/* translators: %s: number of known vulnerabilities. */
					? sprintf( _n( '%s known vulnerability', '%s known vulnerabilities', (int) $data['affected'], 'guard25' ), number_format_i18n( (int) $data['affected'] ) )
					: __( 'None known', 'guard25' );
				/* translators: %s: time span, e.g. "5 mins ago". */
				return array( (int) $data['affected'] > 0 ? 'warn' : 'on', $text . ' · ' . sprintf( __( 'checked %s', 'guard25' ), $ago( $data['checked'] ) ) );

			case 'domain_monitoring':
			case 'blocklist_monitoring':
			case 'script_monitoring':
			case 'alert_channels':
			case 'virtual_patching':
				if ( 'unknown' === ( $data['state'] ?? 'unknown' ) ) {
					return array( 'warn', __( 'Unknown', 'guard25' ) );
				}
				return $this->monitoring_value( $id, $data, $format, $ago );

			case 'ip_reputation':
				$synced = Ip_Reputation::state()['synced_at'];
				$text   = sprintf(
					/* translators: %s: number of addresses and networks. */
					_n( '%s known attacker', '%s known attackers', (int) $data['entries'], 'guard25' ),
					number_format_i18n( (int) $data['entries'] )
				);
				if ( $synced ) {
					/* translators: %s: time span, e.g. "5 mins ago". */
					$text .= ' · ' . sprintf( __( 'updated %s', 'guard25' ), $ago( $synced ) );
				}
				return array( 'on', $text );
		}
		return array( 'on', __( 'On', 'guard25' ) );
	}

	/**
	 * State and text of the domain, blocklist, script, alert channel and
	 * virtual patch services.
	 *
	 * @param string               $id     Feature.
	 * @param array<string, mixed> $data   Its section of the status.
	 * @param string               $format Date and time format.
	 * @param callable             $ago    Formats "… ago".
	 * @return array{0: string, 1: string} Tone (on, warn, off) and text.
	 */
	private function monitoring_value( $id, array $data, $format, $ago ) {
		$rank  = array(
			'on'   => 0,
			'warn' => 1,
			'off'  => 2,
		);
		$worst = static function ( array $tones ) use ( $rank ) {
			$tone = 'on';
			foreach ( $tones as $candidate ) {
				$tone = $rank[ $candidate ] > $rank[ $tone ] ? $candidate : $tone;
			}
			return $tone;
		};
		switch ( $id ) {
			case 'domain_monitoring':
				$cert  = $data['certificate'];
				$parts = array();
				$tones = array();
				if ( 'ok' === $cert['state'] ) {
					$tones[] = 'on';
					$parts[] = $cert['valid_to']
						/* translators: %s: date. */
						? sprintf( __( 'Certificate valid until %s', 'guard25' ), wp_date( get_option( 'date_format' ), $cert['valid_to'] ) )
						: __( 'Certificate valid', 'guard25' );
				} elseif ( 'expiring' === $cert['state'] ) {
					$tones[] = 'warn';
					$parts[] = null !== $cert['days_left']
						/* translators: %d: days. */
						? sprintf( _n( 'Certificate expires in %d day', 'Certificate expires in %d days', (int) $cert['days_left'], 'guard25' ), (int) $cert['days_left'] )
						: __( 'Certificate expires soon', 'guard25' );
				} elseif ( 'expired' === $cert['state'] ) {
					$tones[] = 'off';
					$parts[] = __( 'Certificate expired', 'guard25' );
				} elseif ( 'invalid' === $cert['state'] ) {
					$tones[] = 'off';
					$parts[] = __( 'Certificate invalid', 'guard25' );
				} else {
					$tones[] = 'warn';
					$parts[] = __( 'Certificate unknown', 'guard25' );
				}
				if ( 'changed' === $data['dns']['state'] ) {
					$tones[] = 'warn';
					$parts[] = $data['dns']['changed_at']
						/* translators: %s: time span, e.g. "5 mins ago". */
						? sprintf( __( 'DNS changed %s', 'guard25' ), $ago( $data['dns']['changed_at'] ) )
						: __( 'DNS changed', 'guard25' );
				} elseif ( 'ok' === $data['dns']['state'] ) {
					$parts[] = __( 'DNS unchanged', 'guard25' );
				} else {
					$tones[] = 'warn';
					$parts[] = __( 'DNS unknown', 'guard25' );
				}
				$reg = $data['registration'];
				if ( 'expiring' === $reg['state'] ) {
					$tones[] = 'warn';
					$parts[] = null !== $reg['days_left']
						/* translators: %d: days. */
						? sprintf( _n( 'Domain registration ends in %d day', 'Domain registration ends in %d days', (int) $reg['days_left'], 'guard25' ), (int) $reg['days_left'] )
						: __( 'Domain registration ends soon', 'guard25' );
				} elseif ( 'ok' === $reg['state'] && $reg['expires_at'] ) {
					/* translators: %s: date. */
					$parts[] = sprintf( __( 'Domain registered until %s', 'guard25' ), wp_date( get_option( 'date_format' ), $reg['expires_at'] ) );
				} else {
					$parts[] = __( 'Registration date unknown', 'guard25' );
				}
				return array( $worst( $tones ), ( '' !== $data['host'] ? $data['host'] . ': ' : '' ) . implode( ' · ', $parts ) );

			case 'blocklist_monitoring':
				$names  = array(
					'browser' => __( 'browser safety list', 'guard25' ),
					'spam'    => __( 'spam blocklist', 'guard25' ),
				);
				$listed = array();
				$open   = array();
				foreach ( $data['lists'] as $list_id => $list ) {
					if ( 'listed' === $list['state'] ) {
						$listed[] = $names[ $list_id ];
					} elseif ( 'unknown' === $list['state'] ) {
						$open[] = $names[ $list_id ];
					}
				}
				if ( 'listed' === $data['state'] || $listed ) {
					/* translators: %s: list names. */
					return array( 'off', sprintf( __( 'Listed on: %s', 'guard25' ), implode( ', ', $listed ? $listed : array( __( 'a blocklist', 'guard25' ) ) ) ) );
				}
				if ( 'clean' !== $data['state'] ) {
					return array( 'warn', __( 'Unknown', 'guard25' ) );
				}
				$text = __( 'Not listed', 'guard25' );
				if ( $open ) {
					/* translators: %s: list names. */
					$text .= ' · ' . sprintf( __( 'not checked: %s', 'guard25' ), implode( ', ', $open ) );
				}
				if ( $data['checked'] ) {
					/* translators: %s: time span, e.g. "5 mins ago". */
					$text .= ' · ' . sprintf( __( 'checked %s', 'guard25' ), $ago( $data['checked'] ) );
				}
				return array( $open ? 'warn' : 'on', $text );

			case 'script_monitoring':
				if ( 'learning' === $data['state'] ) {
					return array(
						'on',
						$data['learning_until']
							/* translators: %s: date and time. */
							? sprintf( __( 'Learning the scripts of this site until %s', 'guard25' ), wp_date( $format, $data['learning_until'] ) )
							: __( 'Learning the scripts of this site', 'guard25' ),
					);
				}
				if ( 'alert' === $data['state'] ) {
					$count = (int) $data['new_items'];
					/* translators: %s: number of scripts. */
					return array( 'off', sprintf( _n( '%s new script to review under guard25 → Scripts', '%s new scripts to review under guard25 → Scripts', max( 1, $count ), 'guard25' ), number_format_i18n( max( 1, $count ) ) ) );
				}
				$text = __( 'No new scripts', 'guard25' );
				if ( $data['last_report'] ) {
					/* translators: %s: time span, e.g. "5 mins ago". */
					$text .= ' · ' . sprintf( __( 'last report %s', 'guard25' ), $ago( $data['last_report'] ) );
				}
				return array( 'on', $text );

			case 'alert_channels':
				if ( ! $data['channels'] ) {
					return array( 'on', __( 'No channel set (guard25 → Settings)', 'guard25' ) );
				}
				$labels = Alert_Channels::labels();
				$parts  = array();
				$tones  = array();
				foreach ( $data['channels'] as $channel ) {
					$name = $labels[ $channel['type'] ] . ( '' !== $channel['host'] ? ' (' . $channel['host'] . ')' : '' );
					if ( 'failing' === $channel['state'] ) {
						$tones[] = 'off';
						/* translators: 1: channel, 2: error code. */
						$parts[] = sprintf( __( '%1$s failing (%2$s)', 'guard25' ), $name, '' !== $channel['last_error'] ? $channel['last_error'] : __( 'error', 'guard25' ) );
					} elseif ( 'ok' === $channel['state'] ) {
						$tones[] = 'on';
						$parts[] = $channel['delivered']
							/* translators: 1: channel, 2: time span, e.g. "5 mins ago". */
							? sprintf( __( '%1$s delivered %2$s', 'guard25' ), $name, $ago( $channel['delivered'] ) )
							/* translators: %s: channel. */
							: sprintf( __( '%s working', 'guard25' ), $name );
					} else {
						$tones[] = 'warn';
						/* translators: %s: channel. */
						$parts[] = sprintf( __( '%s: nothing delivered yet', 'guard25' ), $name );
					}
				}
				return array( $worst( $tones ), implode( ' · ', $parts ) );

			case 'virtual_patching':
				$local     = Virtual_Patches::state();
				$applied   = count( Virtual_Patches::active() );
				$available = array_key_exists( 'available', $data ) ? $data['available'] : ( $data['active'] ?? null );
				$count     = null === $available ? $applied : (int) $available;
				$text      = sprintf(
					/* translators: %s: number of virtual patches. */
					_n( '%s virtual patch available', '%s virtual patches available', $count, 'guard25' ),
					number_format_i18n( $count )
				);
				$text     .= ' · ' . ( '' !== $local['version'] && $applied > 0
					/* translators: 1: number of virtual patches, 2: version of the signed rules. */
					? sprintf( __( '%1$s applied from signed rules %2$s', 'guard25' ), number_format_i18n( $applied ), $local['version'] )
					/* translators: %s: number of virtual patches. */
					: sprintf( __( '%s applied', 'guard25' ), number_format_i18n( $applied ) ) );
				if ( $local['fetched_at'] ) {
					/* translators: %s: time span, e.g. "5 mins ago". */
					$text .= ' · ' . sprintf( __( 'rules updated %s', 'guard25' ), $ago( $local['fetched_at'] ) );
				}
				if ( $applied > 0 ) {
					$text .= ' · ' . ( Virtual_Patches::enforced_early() ? __( 'enforced before WordPress', 'guard25' ) : __( 'enforced while guard25 loads; switch on the firewall before WordPress to stop attacks earlier', 'guard25' ) );
				}
				return array( ( $applied > 0 && ! Virtual_Patches::enforced_early() ) || ( $count > 0 && 0 === $applied ) ? 'warn' : 'on', $text );
		}
		return array( 'warn', __( 'Unknown', 'guard25' ) );
	}

	/**
	 * @param string $id
	 * @param string $variant
	 * @param string $button
	 * @return void
	 */
	private function render_key_form( $id, $variant, $button ) {
		$row   = 'row' === $variant;
		$error = $this->form_error;
		$value = $error ? $error['key'] : '';
		/* translators: %s: button label, e.g. "Activate protection". */
		$filled = sprintf( __( 'Your key from my.solution25 is filled in. Check what is sent, then click “%s”.', 'guard25' ), $button );
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sg-form" data-g25-form data-g25-key-form
			<?php echo $row ? 'data-g25-reveal' : ''; ?>
			data-g25-filled="<?php echo esc_attr( $filled ); ?>"
			data-g25-invalid="<?php esc_attr_e( 'The link did not contain a guard25 license key. Copy your key on my.solution25 and paste it here.', 'guard25' ); ?>">
			<input type="hidden" name="action" value="guard25_cloud_install">
			<input type="hidden" name="source" value="key">
			<?php wp_nonce_field( 'guard25_cloud_install' ); ?>
			<?php if ( $row ) : ?>
				<label class="screen-reader-text" for="<?php echo esc_attr( $id ); ?>-key"><?php esc_html_e( 'License key', 'guard25' ); ?></label>
				<div class="sg-row">
					<?php $this->key_input( $id, $value, (bool) $error ); ?>
					<button class="sg-ob" type="submit"><?php echo esc_html( $button ); ?></button>
				</div>
			<?php else : ?>
				<label class="sg-lb" for="<?php echo esc_attr( $id ); ?>-key"><?php esc_html_e( 'Your key', 'guard25' ); ?></label>
				<?php $this->key_input( $id, $value, (bool) $error ); ?>
			<?php endif; ?>
			<?php $this->form_error_box( $id . '-error', $error ? $error['message'] : '' ); ?>
			<p class="sg-filled" role="status" data-g25-status></p>
			<?php if ( ! $row ) : ?>
				<?php $this->no_key_box( '' !== $value ); ?>
			<?php endif; ?>
			<div data-g25-consent>
				<?php $this->data_sent(); ?>
				<?php $this->legal_notice(); ?>
			</div>
			<?php if ( ! $row ) : ?>
				<button class="sg-pb" type="submit"><?php echo esc_html( $button ); ?></button>
			<?php endif; ?>
		</form>
		<?php
	}

	/**
	 * @param bool $hidden
	 * @return void
	 */
	private function no_key_box( $hidden ) {
		$host = (string) wp_parse_url( Cloud::registration_link(), PHP_URL_HOST );
		?>
		<div class="sg-nokey" data-g25-nokey<?php echo $hidden ? ' hidden' : ''; ?>>
			<p>
				<b><?php esc_html_e( 'No key yet?', 'guard25' ); ?></b>
				<?php
				/* translators: %s: host of the purchase page, e.g. my.solution25.com. */
				echo esc_html( sprintf( __( 'Without a key, the cloud protections stay off. Get one on %s.', 'guard25' ), $host ) );
				?>
			</p>
			<?php $this->get_license_button( 'sg-ob' ); ?>
		</div>
		<?php
	}

	/**
	 * @return void
	 */
	private function legal_notice() {
		$lang  = 0 === strpos( strtolower( (string) get_user_locale() ), 'de' ) ? 'de' : 'en';
		$link  = static function ( $url, $text ) {
			return '<a href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $text ) . '</a>';
		};
		$terms = $link( self::LEGAL_URL . 'terms-of-use?lang=' . $lang, __( 'General Terms and Conditions', 'guard25' ) );
		$data  = $link( self::LEGAL_URL . 'privacy?lang=' . $lang, __( 'Privacy Policy', 'guard25' ) );
		?>
		<p class="sg-legal">
			<?php
			echo wp_kses(
				/* translators: 1: link to the General Terms and Conditions, 2: link to the Privacy Policy. */
				sprintf( esc_html__( 'By activating, you confirm that you act as a business and accept the %1$s and the %2$s.', 'guard25' ), $terms, $data ),
				array(
					'a' => array(
						'href'   => true,
						'target' => true,
						'rel'    => true,
					),
				)
			);
			?>
		</p>
		<?php
	}

	/**
	 * The license key field.
	 *
	 * @param string $id      Element ID prefix.
	 * @param string $value   Value (a key that failed to install), or ''.
	 * @param bool   $invalid Whether the last install with this form failed.
	 * @return void
	 */
	private function key_input( $id, $value, $invalid ) {
		?>
		<input class="sg-in" id="<?php echo esc_attr( $id ); ?>-key" name="license_key" type="text" value="<?php echo esc_attr( $value ); ?>" required autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="48" placeholder="S25-WP-XXXXXX-XXXXXX-XXXXXX-XXXXXX"
			<?php if ( $invalid ) : ?>
				aria-invalid="true" aria-describedby="<?php echo esc_attr( $id ); ?>-error"
			<?php endif; ?>
		>
		<?php
	}

	/**
	 * Error of the last install, inside its form.
	 *
	 * @param string $id      Element ID.
	 * @param string $message Message, or '' for none.
	 * @return void
	 */
	private function form_error_box( $id, $message ) {
		if ( '' === $message ) {
			return;
		}
		?>
		<div class="sg-err" id="<?php echo esc_attr( $id ); ?>" role="alert" data-g25-error>
			<?php $this->icon( 'alert' ); ?>
			<p><?php echo esc_html( $message ); ?></p>
		</div>
		<?php
	}

	/**
	 * @return void
	 */
	private function data_sent() {
		?>
		<div class="sg-data">
			<b><?php esc_html_e( 'Once activated, this site sends to my.solution25 once an hour (servers in the EU):', 'guard25' ); ?></b>
			<ul>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'the site address and a random installation ID', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'the WordPress, PHP, WooCommerce and guard25 versions and the site language', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'which protections are switched on, and counts: failed logins and blocks of the last 7 days (and open scan findings)', 'guard25' ); ?></span></li>
			</ul>
			<b class="sg-data__more"><?php esc_html_e( 'For the cloud features:', 'guard25' ); ?></b>
			<ul>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Leaked password protection: when a password is set or used to log in, the first 5 characters of its SHA-1 hash, never the password', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'File and malware scan: the path, size and fingerprints (MD5, SHA-256) of the files in the WordPress folder; files that do not match an official WordPress or plugin release are sent once so guard25 cloud can check them for malware (it keeps only their fingerprint and the result)', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Security scan: the PHP and WordPress versions, available updates, security settings from wp-config.php (never its passwords or keys), administrator usernames with registration date and two-factor status, roles with administrator powers, the names of the files in the site root, wp-content and uploads, and the script, iframe and redirect tags in posts and settings', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Email alerts: the text of each alert (event, username, IP address), and the addresses alerts go to with the hourly check', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Vulnerability alerts: once a day, the names and versions of WordPress and of the installed plugins and themes', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Security reports: once a day, counts for the weekly report: failed logins, blocked IP addresses, administrators with and without two-factor login, open scan findings, leaked and weak passwords and the age of the last scan', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Activity history and off-site activity log: every new entry of the activity log, with the username and IP address it names; can be switched off in Settings', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'IP reputation feed: the IP addresses this site blocked (IPv6 as their /64 network) and why', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Uptime monitoring: the home page address, which guard25 cloud then opens every 5 minutes', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Domain, blocklist and script monitoring: the home page address, whose certificate, DNS records, domain registration, blocklist entries and scripts guard25 cloud then checks from outside', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Payment page script monitoring: the addresses of the scripts on the home, cart, checkout, My Account and login pages, whether they have an integrity attribute, and fingerprints of their inline scripts (never the script content or customer data)', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Alerts to Slack, Teams and webhooks: the channel addresses and the webhook secret you enter in Settings, stored encrypted by guard25 cloud', 'guard25' ); ?></span></li>
				<li><?php $this->icon( 'check' ); ?><span><?php esc_html_e( 'Cloud check of suspicious files: SHA-256 fingerprints of files the scan found suspicious', 'guard25' ); ?></span></li>
			</ul>
			<p><?php esc_html_e( 'Never passwords, password hashes, email addresses of users, orders or customer data. Usernames and IP addresses, also of customers, only in the activity log, alerts and the blocked addresses. Disconnect at any time.', 'guard25' ); ?></p>
		</div>
		<?php
	}

	/**
	 * @param string $class_name
	 * @return void
	 */
	private function get_license_button( $class_name = 'sg-wb' ) {
		?>
		<a class="<?php echo esc_attr( $class_name ); ?>" href="<?php echo esc_url( Cloud::registration_link() ); ?>" target="_blank" rel="noopener noreferrer">
			<?php esc_html_e( 'Get your key', 'guard25' ); ?>
			<?php $this->icon( 'external' ); ?>
			<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'guard25' ); ?></span>
		</a>
		<?php
	}

	/**
	 * White guard25 logo for the green header.
	 *
	 * @return void
	 */
	private function logo() {
		?>
		<img class="sg-logo" src="<?php echo esc_url( GUARD25_URL . 'assets/images/guard25-logo-white.svg' ); ?>" width="241" height="62" alt="<?php esc_attr_e( 'guard25', 'guard25' ); ?>">
		<?php
	}

	/**
	 * Inline icon (decorative).
	 *
	 * @param string $name external | check | on | off | shield | alert.
	 * @return void
	 */
	private function icon( $name ) {
		switch ( $name ) {
			case 'external':
				?>
				<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M14 5h5v5"/><path d="M19 5l-8 8"/><path d="M18 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h4"/></svg>
				<?php
				break;
			case 'check':
				?>
				<svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="10" fill="#E6F0DC"/><path d="M7.5 12.3l3 3 6-6.3" fill="none" stroke="#3F6B2A" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
				<?php
				break;
			case 'on':
				?>
				<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="10" fill="#3F6B2A"/><path d="M7.5 12.3l3 3 6-6.3" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
				<?php
				break;
			case 'off':
				?>
				<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="10" fill="#F0F0F1"/><rect x="8.25" y="11" width="7.5" height="6" rx="1.2" fill="none" stroke="#8C8F94" stroke-width="1.6"/><path d="M9.9 11V9.6a2.1 2.1 0 0 1 4.2 0V11" fill="none" stroke="#8C8F94" stroke-width="1.6" stroke-linecap="round"/></svg>
				<?php
				break;
			case 'shield':
				?>
				<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 3.5 19 6v5.5c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6z"/></svg>
				<?php
				break;
			default:
				?>
				<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><path d="M12 16.5h.01"/></svg>
				<?php
		}
	}

	/**
	 * The license of this site lapsed: a warning on the Dashboard and Plugins
	 * screens that the guard25 cloud services stopped.
	 *
	 * @return void
	 */
	public function render_switched_off_alert() {
		$screen = get_current_screen();
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins' ), true ) || ! current_user_can( Admin::CAPABILITY ) ) {
			return;
		}
		if ( ! Cloud::is_connected() || Cloud::is_licensed() ) {
			return;
		}
		echo '<div class="notice notice-warning"><p>'
			. esc_html__( 'The guard25 license of this site is not active, so the guard25 cloud services stopped. Two-factor login and IP blocking keep running.', 'guard25' )
			. ' <a href="' . esc_url( Admin::page_url( self::PAGE ) ) . '">' . esc_html__( 'Fix the license', 'guard25' ) . '</a></p></div>';
	}

	/*
	 * ---------------------------------------------------------------------
	 * Plugins screen banner
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Whether to show the welcome banner on the Plugins screen: until the
	 * administrator set up two-factor login or dismissed it.
	 *
	 * @return bool
	 */
	private function should_show_banner() {
		return current_user_can( Admin::CAPABILITY )
			&& \guard25\Two_Factor::is_enabled()
			&& ! \guard25\Two_Factor::is_active_for( get_current_user_id() )
			&& ! get_user_meta( get_current_user_id(), 'guard25_license_banner_dismissed', true );
	}

	/**
	 * Welcome banner on the Plugins screen, pointing to two-factor login.
	 *
	 * @return void
	 */
	public function render_plugins_banner() {
		$screen = get_current_screen();
		if ( ! $screen || 'plugins' !== $screen->id || ! $this->should_show_banner() ) {
			return;
		}
		$dismiss = wp_nonce_url( admin_url( 'admin-post.php?action=guard25_cloud_dismiss' ), 'guard25_cloud_dismiss' );
		?>
		<div class="notice g25-banner">
			<div class="g25-banner__body">
				<span class="g25-brand__mark dashicons dashicons-shield" aria-hidden="true"></span>
				<div>
					<p class="g25-banner__title">
						<?php
						/* translators: %s: plugin version. */
						printf( esc_html__( 'You have successfully installed guard25 %s', 'guard25' ), esc_html( GUARD25_VERSION ) );
						?>
					</p>
					<p><?php esc_html_e( 'Two-factor login and IP blocking protect your logins now. Set up two-factor login for your own account first.', 'guard25' ); ?></p>
				</div>
			</div>
			<div class="g25-banner__actions">
				<a class="g25-btn g25-btn--primary" href="<?php echo esc_url( Two_Factor_Page::page_url() ); ?>"><?php esc_html_e( 'Set up two-factor login', 'guard25' ); ?></a>
				<a class="g25-banner__dismiss" href="<?php echo esc_url( $dismiss ); ?>"><?php esc_html_e( 'Not now', 'guard25' ); ?></a>
			</div>
		</div>
		<?php
	}
}
