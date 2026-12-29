<?php
/**
 * guard25 → Scan and guard25 → Firewall screens.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Cloud\Cloud;
use guard25\Cloud\Virtual_Patches;
use guard25\Event_Log;
use guard25\Firewall;
use guard25\IP_Blocker;
use guard25\Scan\Findings;
use guard25\Scan\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Scan and firewall screens.
 */
final class Scan_Page {

	const PAGE_SCAN     = 'guard25-scan';
	const PAGE_FIREWALL = 'guard25-firewall';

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
		add_action( 'admin_menu', array( $this, 'add_menu' ), 20 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'wp_ajax_guard25_scan', array( $this, 'ajax_scan' ) );
		add_action( 'admin_post_guard25_finding', array( $this, 'handle_finding' ) );
		add_action( 'admin_post_guard25_firewall', array( $this, 'handle_firewall' ) );
	}

	/**
	 * Adds the screens under guard25.
	 *
	 * @return void
	 */
	public function add_menu() {
		$this->hooks[] = add_submenu_page( Admin::PAGE_DASHBOARD, __( 'Scan', 'guard25' ), __( 'Scan', 'guard25' ), Admin::CAPABILITY, self::PAGE_SCAN, array( $this, 'render_scan' ), 1 );
		$this->hooks[] = add_submenu_page( Admin::PAGE_DASHBOARD, __( 'Firewall', 'guard25' ), __( 'Firewall', 'guard25' ), Admin::CAPABILITY, self::PAGE_FIREWALL, array( $this, 'render_firewall' ), 2 );
	}

	/**
	 * Styles and the scan script.
	 *
	 * @param string $hook_suffix Screen.
	 * @return void
	 */
	public function enqueue( $hook_suffix ) {
		if ( ! in_array( $hook_suffix, $this->hooks, true ) ) {
			return;
		}
		wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
		wp_enqueue_script( 'guard25-scan', GUARD25_URL . 'assets/js/scan.js', array(), GUARD25_VERSION, true );
		wp_localize_script(
			'guard25-scan',
			'guard25Scan',
			array(
				'url'   => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'guard25_scan' ),
				'i18n'  => array(
					'starting' => __( 'Starting…', 'guard25' ),
					'files'    => __( 'files checked', 'guard25' ),
					'found'    => __( 'new problems so far', 'guard25' ),
					'done'     => __( 'Scan finished. Loading the results…', 'guard25' ),
					'failed'   => __( 'The scan stopped with an error. It continues in the background; reload this page in a few minutes.', 'guard25' ),
				),
			)
		);
	}

	/**
	 * AJAX: start (type) or continue the scan, one step per call.
	 *
	 * @return void
	 */
	public function ajax_scan() {
		check_ajax_referer( 'guard25_scan' );
		if ( ! current_user_can( Admin::CAPABILITY ) || ! Scanner::available() ) {
			wp_send_json_error( array( 'message' => __( 'Not allowed.', 'guard25' ) ), 403 );
		}
		$type = isset( $_POST['type'] ) ? sanitize_key( wp_unslash( $_POST['type'] ) ) : '';
		if ( in_array( $type, array( 'full', 'quick' ), true ) && ! Scanner::job() ) {
			Scanner::start( $type, 'admin' );
		}
		wp_send_json_success( Scanner::step( 8 ) );
	}

	/**
	 * Ignore or restore a finding.
	 *
	 * @return void
	 */
	public function handle_finding() {
		$id = isset( $_GET['id'] ) ? absint( $_GET['id'] ) : 0;
		check_admin_referer( 'guard25_finding_' . $id );
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			wp_die( esc_html__( 'Not allowed.', 'guard25' ), 403 );
		}
		$ignore  = isset( $_GET['do'] ) && 'ignore' === $_GET['do'];
		$finding = Findings::get( $id );
		if ( $finding && Findings::set_ignored( $id, $ignore ) ) {
			Event_Log::log(
				'settings_changed',
				Event_Log::LOW,
				$ignore
					/* translators: %s: finding title. */
					? sprintf( __( 'Scan finding marked as reviewed: %s', 'guard25' ), $finding->title . ( $finding->item ? ' – ' . $finding->item : '' ) )
					/* translators: %s: finding title. */
					: sprintf( __( 'Scan finding opened again: %s', 'guard25' ), $finding->title . ( $finding->item ? ' – ' . $finding->item : '' ) )
			);
		}
		wp_safe_redirect( Admin::page_url( self::PAGE_SCAN, array( 'view' => $ignore ? 'open' : 'ignored' ) ) );
		exit;
	}

	/**
	 * Switch the firewall on or off.
	 *
	 * @return void
	 */
	public function handle_firewall() {
		check_admin_referer( 'guard25_firewall' );
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			wp_die( esc_html__( 'Not allowed.', 'guard25' ), 403 );
		}
		$notice = 'enabled';
		if ( isset( $_POST['do'] ) && 'disable' === $_POST['do'] ) {
			if ( \guard25\Config_Lock::is_locked() ) {
				Event_Log::log( 'lock_blocked', Event_Log::CRITICAL, __( 'Refused while the configuration is locked: switch the firewall before WordPress off.', 'guard25' ) );
				$notice = 'locked';
			} else {
				$result = Firewall::disable();
				$notice = 'disabled';
				if ( is_wp_error( $result ) ) {
					set_transient( 'guard25_firewall_error_' . get_current_user_id(), $result->get_error_message(), MINUTE_IN_SECONDS );
					$notice = 'error';
				}
			}
		} else {
			$result = Firewall::enable();
			if ( is_wp_error( $result ) ) {
				set_transient( 'guard25_firewall_error_' . get_current_user_id(), $result->get_error_message(), MINUTE_IN_SECONDS );
				$notice = 'error';
			}
		}
		wp_safe_redirect( Admin::page_url( self::PAGE_FIREWALL, array( 'notice' => $notice ) ) );
		exit;
	}

	/**
	 * Scan screen.
	 *
	 * @return void
	 */
	public function render_scan() {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			return;
		}
		$last      = Scanner::last();
		$job       = Scanner::job();
		$counts    = Findings::counts();
		$view      = isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : 'open'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display filter.
		$view      = in_array( $view, array( 'open', 'ignored', 'fixed' ), true ) ? $view : 'open';
		$findings  = Findings::query( $view, 500 );
		$checks    = Findings::checks();
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Security scan', 'guard25' ); ?></h1>

			<?php if ( ! Cloud::has( 'malware_scan' ) || ! Cloud::has( 'security_scan' ) ) : ?>
				<div class="notice notice-info inline">
					<p>
						<?php
						echo esc_html(
							Cloud::has( 'malware_scan' )
								? __( 'The scan checks files for malware on guard25 cloud and tests weak passwords on this site. Server setup, users, public files and injected scripts are checked when your plan includes the security scan.', 'guard25' )
								: __( 'Without a license the scan tests weak passwords on this site. The file, malware and security checks run on guard25 cloud and need a guard25 license.', 'guard25' )
						);
						?>
						<a href="<?php echo esc_url( Admin::page_url( License_Page::PAGE ) ); ?>"><?php esc_html_e( 'About guard25 licenses', 'guard25' ); ?></a>
					</p>
				</div>
			<?php endif; ?>

			<?php if ( $counts['critical'] ) : ?>
				<div class="guard25-banner">
					<strong><?php esc_html_e( 'SECURITY ALERT', 'guard25' ); ?></strong>
					<?php
					printf(
						/* translators: %d: number of problems. */
						esc_html( _n( '%d critical problem on this site. Treat the site as hacked until it is fixed: read each problem below and act now.', '%d critical problems on this site. Treat the site as hacked until they are fixed: read each problem below and act now.', $counts['critical'], 'guard25' ) ),
						(int) $counts['critical']
					);
					?>
				</div>
			<?php endif; ?>

			<div class="guard25-cards">
				<?php foreach ( array( 'critical', 'high', 'medium', 'low' ) as $severity ) : ?>
					<div class="guard25-card guard25-stat">
						<span class="guard25-stat-value"><?php echo esc_html( number_format_i18n( $counts[ $severity ] ) ); ?></span>
						<span class="guard25-stat-label"><?php Admin::severity_badge( $severity ); ?></span>
					</div>
				<?php endforeach; ?>
			</div>

			<div class="guard25-card guard25-scan-box">
				<p>
					<?php
					if ( $last ) {
						printf(
							/* translators: 1: scan type, 2: date, 3: number of files, 4: seconds. */
							esc_html__( 'Last %1$s scan: %2$s · %3$s files · %4$s seconds.', 'guard25' ),
							esc_html( 'full' === $last['type'] ? __( 'full', 'guard25' ) : __( 'quick', 'guard25' ) ),
							esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last['finished'] ) ),
							esc_html( number_format_i18n( (int) $last['files'] ) ),
							esc_html( number_format_i18n( max( 1, (int) $last['finished'] - (int) $last['started'] ) ) )
						);
					} else {
						esc_html_e( 'No scan has run yet. Run the first full scan now: it checks every file on its own merits, without trusting what is already there.', 'guard25' );
					}
					?>
				</p>
				<p><?php echo esc_html( \guard25\Settings::get( 'scan_auto' ) ? __( 'Automatic: a full scan every day and a quick scan of changed files every hour.', 'guard25' ) : __( 'Automatic scans are off (guard25 → Settings).', 'guard25' ) ); ?></p>
				<p class="guard25-scan-actions">
					<button type="button" class="button button-primary" data-guard25-scan="full" <?php disabled( (bool) $job ); ?>><?php esc_html_e( 'Run full scan', 'guard25' ); ?></button>
					<button type="button" class="button" data-guard25-scan="quick" <?php disabled( (bool) $job || ! $last ); ?>><?php esc_html_e( 'Run quick scan', 'guard25' ); ?></button>
				</p>
				<div class="guard25-scan-progress" <?php echo $job ? 'data-running="1"' : 'hidden'; ?> aria-live="polite">
					<progress max="100"></progress>
					<p class="guard25-scan-status"><?php echo $job ? esc_html__( 'A scan is running…', 'guard25' ) : ''; ?></p>
				</div>
			</div>

			<ul class="subsubsub">
				<?php
				$views = array(
					'open'    => __( 'Open', 'guard25' ),
					'ignored' => __( 'Reviewed', 'guard25' ),
					'fixed'   => __( 'Fixed', 'guard25' ),
				);
				$links = array();
				foreach ( $views as $key => $label ) {
					$links[] = sprintf(
						'<li><a href="%1$s" %2$s>%3$s%4$s</a></li>',
						esc_url( Admin::page_url( self::PAGE_SCAN, array( 'view' => $key ) ) ),
						$key === $view ? 'class="current" aria-current="page"' : '',
						esc_html( $label ),
						'open' === $key ? ' <span class="count">(' . esc_html( number_format_i18n( $counts['total'] ) ) . ')</span>' : ''
					);
				}
				echo implode( ' | ', $links ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
				?>
			</ul>

			<table class="widefat striped guard25-findings">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Severity', 'guard25' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Problem and what to do', 'guard25' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Affected', 'guard25' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Check', 'guard25' ); ?></th>
						<th scope="col"><?php esc_html_e( 'First seen', 'guard25' ); ?></th>
						<th scope="col"></th>
					</tr>
				</thead>
				<tbody>
					<?php if ( ! $findings ) : ?>
						<tr><td colspan="6">
							<?php
							echo esc_html(
								'open' === $view
									? ( $last ? __( 'No open problems. guard25 keeps scanning.', 'guard25' ) : __( 'Nothing yet: run the first scan.', 'guard25' ) )
									: __( 'Nothing here.', 'guard25' )
							);
							?>
						</td></tr>
					<?php endif; ?>
					<?php foreach ( $findings as $f ) : ?>
						<tr>
							<td><?php Admin::severity_badge( $f->severity ); ?></td>
							<td><strong><?php echo esc_html( $f->title ); ?></strong><br><span class="description"><?php echo esc_html( $f->detail ); ?></span></td>
							<td><?php echo $f->item ? '<code>' . esc_html( $f->item ) . '</code>' : '—'; ?></td>
							<td><?php echo esc_html( isset( $checks[ $f->check_id ] ) ? $checks[ $f->check_id ] : $f->check_id ); ?></td>
							<td><?php echo esc_html( IP_Blocker::format_gmt( $f->first_seen_gmt ) ); ?></td>
							<td>
								<?php if ( 'fixed' !== $view ) : ?>
									<a class="button button-small" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'action' => 'guard25_finding', 'id' => (int) $f->id, 'do' => 'open' === $view ? 'ignore' : 'restore' ), admin_url( 'admin-post.php' ) ), 'guard25_finding_' . (int) $f->id ) ); ?>">
										<?php echo esc_html( 'open' === $view ? __( 'Mark as reviewed', 'guard25' ) : __( 'Open again', 'guard25' ) ); ?>
									</a>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
			<?php if ( in_array( 'vulnerabilities', wp_list_pluck( $findings, 'check_id' ), true ) ) : ?>
				<p class="description"><?php Admin::vulnerability_source(); ?></p>
			<?php endif; ?>

			<?php if ( $last && ! empty( $last['coverage'] ) ) : ?>
				<div class="guard25-card guard25-coverage">
					<h2><?php esc_html_e( 'What this scan does not cover', 'guard25' ); ?></h2>
					<ul>
						<?php foreach ( $last['coverage'] as $line ) : ?>
							<li><?php echo esc_html( $line ); ?></li>
						<?php endforeach; ?>
					</ul>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Firewall screen.
	 *
	 * @return void
	 */
	public function render_firewall() {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			return;
		}
		Firewall::import_log();
		$status = Firewall::status();
		$notice = isset( $_GET['notice'] ) ? sanitize_key( wp_unslash( $_GET['notice'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$recent = Event_Log::query(
			array(
				'event_type' => 'firewall_blocked',
				'per_page'   => 10,
			)
		);
		$tones  = array(
			'active'      => 'ok',
			'pending'     => 'medium',
			'off'         => 'high',
			'conflict'    => 'high',
			'removing'    => 'high',
			'not_in_plan' => 'high',
		);
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Firewall before WordPress', 'guard25' ); ?></h1>
			<?php if ( 'error' === $notice ) : ?>
				<div class="notice notice-error"><p><?php echo esc_html( (string) get_transient( 'guard25_firewall_error_' . get_current_user_id() ) ); ?></p></div>
			<?php elseif ( 'locked' === $notice ) : ?>
				<div class="notice notice-error"><p><?php echo esc_html( \guard25\Config_Lock::message() ); ?></p></div>
			<?php elseif ( 'disabled' === $notice ) : ?>
				<div class="notice notice-warning"><p><?php esc_html_e( 'Firewall removed. Blocked addresses are now stopped only after WordPress loaded.', 'guard25' ); ?></p></div>
			<?php elseif ( 'enabled' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Firewall installed.', 'guard25' ); ?></p></div>
			<?php endif; ?>

			<div class="guard25-columns">
				<div class="guard25-card">
					<h2><?php esc_html_e( 'Status', 'guard25' ); ?></h2>
					<p><span class="guard25-badge guard25-badge-<?php echo esc_attr( $tones[ $status['state'] ] ); ?>"><?php echo esc_html( $status['label'] ); ?></span></p>
					<p><?php echo esc_html( $status['detail'] ); ?></p>
					<?php if ( 'not_in_plan' === $status['state'] ) : ?>
						<?php Admin::not_in_plan(); ?>
					<?php else : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="guard25_firewall">
							<?php wp_nonce_field( 'guard25_firewall' ); ?>
							<?php if ( Firewall::is_enabled() ) : ?>
								<input type="hidden" name="do" value="disable">
								<button class="button" type="submit"><?php esc_html_e( 'Switch off', 'guard25' ); ?></button>
							<?php else : ?>
								<input type="hidden" name="do" value="enable">
								<button class="button button-primary" type="submit"><?php esc_html_e( 'Switch on', 'guard25' ); ?></button>
							<?php endif; ?>
						</form>
					<?php endif; ?>
				</div>
				<div class="guard25-card">
					<h2><?php esc_html_e( 'What it stops', 'guard25' ); ?></h2>
					<ul class="ul-disc">
						<li>
							<?php
							printf(
								/* translators: %s: number of addresses. */
								esc_html__( 'Addresses blocked on this site: %s right now.', 'guard25' ),
								esc_html( number_format_i18n( IP_Blocker::count_active() ) )
							);
							?>
						</li>
						<li>
							<?php
							echo esc_html(
								Cloud::has( 'ip_reputation' )
									/* translators: %s: number of addresses. */
									? sprintf( __( 'Known attackers from guard25 cloud: %s addresses, kept away from the login.', 'guard25' ), number_format_i18n( count( Cloud::ip_feed() ) ) )
									: __( 'Known attackers from guard25 cloud: not in your plan.', 'guard25' )
							);
							?>
						</li>
						<li>
							<?php
							echo esc_html(
								Cloud::has( 'virtual_patching' )
									/* translators: %s: number of virtual patches. */
									? sprintf( __( 'Virtual patches from guard25 cloud: %s applied, against attacks on known vulnerabilities until the plugin or theme is updated. They also run while guard25 loads when this firewall is off.', 'guard25' ), number_format_i18n( count( Virtual_Patches::active() ) ) )
									: __( 'Virtual patches from guard25 cloud: not in your plan.', 'guard25' )
							);
							?>
						</li>
						<li><?php esc_html_e( 'PHP files run from the uploads folder.', 'guard25' ); ?></li>
						<li><?php esc_html_e( 'Requests with path traversal, PHP wrapper, SQL injection or script injection patterns.', 'guard25' ); ?></li>
					</ul>
					<p class="description"><?php esc_html_e( 'Emergency switch: create an empty file named "disabled" in wp-content/guard25, or remove the guard25 lines from .user.ini or .htaccess in the site folder.', 'guard25' ); ?></p>
				</div>
			</div>

			<h2><?php esc_html_e( 'Recently stopped', 'guard25' ); ?></h2>
			<table class="widefat striped">
				<tbody>
					<?php if ( ! $recent['items'] ) : ?>
						<tr><td><?php esc_html_e( 'Nothing stopped yet.', 'guard25' ); ?></td></tr>
					<?php endif; ?>
					<?php foreach ( $recent['items'] as $item ) : ?>
						<tr>
							<td><?php echo esc_html( IP_Blocker::format_gmt( $item->created_at_gmt ) ); ?></td>
							<td><?php Admin::severity_badge( $item->severity ); ?></td>
							<td><?php echo esc_html( $item->message ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}
}
