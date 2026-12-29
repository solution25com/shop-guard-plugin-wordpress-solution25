<?php
/**
 * guard25 → Scripts: the scripts guard25 cloud saw on the home, cart,
 * checkout, My Account and login pages, and approving them (or removing an
 * approval) with a reason. Approvals are logged and alerted, and refused
 * while the configuration is locked.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Cloud\Cloud;
use guard25\Cloud\Scripts;

defined( 'ABSPATH' ) || exit;

/**
 * Scripts screen.
 */
final class Scripts_Page {

	/**
	 * Screen.
	 */
	const PAGE = 'guard25-scripts';

	/**
	 * admin-post action and nonce.
	 */
	const ACTION = 'guard25_scripts_approve';

	/**
	 * Hook suffix of the screen.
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
		add_action( 'admin_menu', array( $this, 'add_menu' ), 16 );
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handle' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
	}

	/**
	 * Styles of the screen.
	 *
	 * @param string $hook_suffix Current screen.
	 * @return void
	 */
	public function enqueue( $hook_suffix ) {
		if ( '' !== $this->hook && $hook_suffix === $this->hook ) {
			wp_enqueue_style( 'guard25-admin', GUARD25_URL . 'assets/css/admin.css', array(), GUARD25_VERSION );
		}
	}

	/**
	 * Adds guard25 → Scripts.
	 *
	 * @return void
	 */
	public function add_menu() {
		$this->hook = (string) add_submenu_page( Admin::PAGE_DASHBOARD, __( 'Scripts', 'guard25' ), __( 'Scripts', 'guard25' ), Admin::CAPABILITY, self::PAGE, array( $this, 'render' ), 4 );
	}

	/**
	 * Names of the watched pages.
	 *
	 * @return array<string, string>
	 */
	private static function page_names() {
		return array(
			'home'     => __( 'Home', 'guard25' ),
			'cart'     => __( 'Cart', 'guard25' ),
			'checkout' => __( 'Checkout', 'guard25' ),
			'account'  => __( 'My Account', 'guard25' ),
			'login'    => __( 'Login', 'guard25' ),
		);
	}

	/**
	 * Approves the chosen items or removes their approval.
	 *
	 * @return void
	 */
	public function handle() {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'guard25' ), 403 );
		}
		check_admin_referer( self::ACTION );
		$approve = ! ( isset( $_POST['do'] ) && 'unapprove' === $_POST['do'] );
		$reason  = isset( $_POST['reason'] ) ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : '';
		$items   = array();
		$raw     = isset( $_POST['items'] ) && is_array( $_POST['items'] ) ? array_map( 'strval', array_filter( wp_unslash( $_POST['items'] ), 'is_scalar' ) ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each value is validated by item(); sanitize_text_field would strip %XX from script addresses.
		foreach ( array_slice( $raw, 0, 50 ) as $value ) {
			$item = self::item( (string) $value );
			if ( null !== $item ) {
				$items[ wp_json_encode( $item ) ] = $item;
			}
		}
		$refused = (string) apply_filters(
			'guard25_refuse_license_change',
			'',
			$approve ? __( 'approve scripts', 'guard25' ) : __( 'remove a script approval', 'guard25' )
		);
		if ( '' !== $refused ) {
			$notice = array( 'error', $refused );
		} else {
			$result = Scripts::approve( array_values( $items ), $approve, $reason );
			$notice = is_wp_error( $result )
				? array( 'error', $result->get_error_message() )
				: array( 'success', $approve ? __( 'Approved. guard25 cloud no longer alerts about these scripts.', 'guard25' ) : __( 'Approval removed. guard25 cloud alerts about these scripts again when they change or appear.', 'guard25' ) );
		}
		set_transient( 'guard25_scripts_notice_' . get_current_user_id(), $notice, MINUTE_IN_SECONDS );
		wp_safe_redirect( Admin::page_url( self::PAGE ) );
		exit;
	}

	/**
	 * An item from a checkbox value: host:…, src:… or inline:….
	 *
	 * @param string $value Checkbox value.
	 * @return array<string, string>|null
	 */
	private static function item( $value ) {
		$parts = explode( ':', $value, 2 );
		if ( 2 !== count( $parts ) ) {
			return null;
		}
		list( $kind, $data ) = $parts;
		if ( 'host' === $kind && preg_match( '/^[a-z0-9.-]{1,253}$/i', $data ) ) {
			return array( 'host' => strtolower( $data ) );
		}
		if ( 'src' === $kind && preg_match( '#^https?://#i', $data ) && strlen( $data ) <= 2048 ) {
			return array( 'src' => esc_url_raw( $data ) );
		}
		if ( 'inline' === $kind && preg_match( '/^[0-9a-f]{64}$/', $data ) ) {
			return array( 'inline' => $data );
		}
		return null;
	}

	/**
	 * Status badge.
	 *
	 * @param string $status new, known or approved.
	 * @return void
	 */
	private static function badge( $status ) {
		$badges = array(
			'new'      => array( 'high', __( 'New', 'guard25' ) ),
			'known'    => array( 'low', __( 'Known', 'guard25' ) ),
			'approved' => array( 'ok', __( 'Approved', 'guard25' ) ),
		);
		$badge  = $badges[ $status ] ?? $badges['new'];
		echo '<span class="guard25-badge guard25-badge-' . esc_attr( $badge[0] ) . '">' . esc_html( $badge[1] ) . '</span>';
	}

	/**
	 * Renders the screen.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( Admin::CAPABILITY ) ) {
			return;
		}
		$name   = 'guard25_scripts_notice_' . get_current_user_id();
		$notice = get_transient( $name );
		delete_transient( $name );
		?>
		<div class="wrap guard25">
			<h1><?php esc_html_e( 'Payment page scripts', 'guard25' ); ?></h1>
			<?php
			if ( is_array( $notice ) ) {
				printf( '<div class="notice notice-%1$s"><p>%2$s</p></div>', esc_attr( $notice[0] ), esc_html( $notice[1] ) );
			}
			if ( ! Cloud::has( 'script_monitoring' ) ) {
				Admin::not_in_plan();
				echo '</div>';
				return;
			}
			$this->render_local();
			$inventory = Scripts::inventory_from_cloud();
			if ( is_wp_error( $inventory ) ) {
				echo '<div class="notice notice-warning inline"><p>' . esc_html(
					sprintf(
						/* translators: %s: error message. */
						__( 'The script inventory could not be loaded from guard25 cloud: %s', 'guard25' ),
						$inventory->get_error_message()
					)
				) . '</p></div></div>';
				return;
			}
			$this->render_inventory( $inventory );
			?>
		</div>
		<?php
	}

	/**
	 * What this site observed and when it last reported.
	 *
	 * @return void
	 */
	private function render_local() {
		$state  = Scripts::state();
		$names  = self::page_names();
		$format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$seen   = array();
		foreach ( $state['observed'] as $page => $time ) {
			if ( isset( $names[ $page ] ) && (int) $time > 0 ) {
				$seen[] = $names[ $page ] . ' (' . wp_date( $format, (int) $time ) . ')';
			}
		}
		echo '<p>' . esc_html__( 'guard25 records the addresses of the scripts on the home, cart, checkout, My Account and login pages when visitors open them (at most every 10 minutes per page), plus fingerprints of inline scripts, and sends them to guard25 cloud. After a learning phase, a new script or a changed external script raises an alert: card skimmers are added exactly like this.', 'guard25' ) . '</p>';
		echo '<p class="description">' . esc_html(
			$seen
				/* translators: %s: pages with times. */
				? sprintf( __( 'Last seen on this site: %s.', 'guard25' ), implode( ', ', $seen ) )
				: __( 'No page observed yet. Pages are recorded when a visitor who is not logged in to the dashboard opens them.', 'guard25' )
		);
		if ( ! empty( $state['reported_at'] ) ) {
			/* translators: %s: date and time. */
			echo ' ' . esc_html( sprintf( __( 'Last report to guard25 cloud: %s.', 'guard25' ), wp_date( $format, (int) $state['reported_at'] ) ) );
		}
		echo '</p>';
	}

	/**
	 * The inventory with approve and remove approval.
	 *
	 * @param array<string, mixed> $inventory Inventory.
	 * @return void
	 */
	private function render_inventory( array $inventory ) {
		$names  = self::page_names();
		$format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$pages  = static function ( array $list ) use ( $names ) {
			return implode(
				', ',
				array_map(
					static function ( $page ) use ( $names ) {
						return $names[ $page ] ?? $page;
					},
					$list
				)
			);
		};
		if ( $inventory['learning_until'] > time() ) {
			/* translators: %s: date and time. */
			echo '<div class="notice notice-info inline"><p>' . esc_html( sprintf( __( 'Learning: scripts seen until %s are recorded as known. After that, new scripts raise alerts.', 'guard25' ), wp_date( $format, $inventory['learning_until'] ) ) ) . '</p></div>';
		}
		$hosts = array();
		foreach ( $inventory['scripts'] as $script ) {
			if ( '' !== $script['host'] && 'approved' !== $script['status'] ) {
				$hosts[ $script['host'] ] = true;
			}
		}
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION ); ?>" />
			<?php wp_nonce_field( self::ACTION ); ?>
			<h2><?php esc_html_e( 'External scripts', 'guard25' ); ?></h2>
			<?php if ( ! $inventory['scripts'] ) : ?>
				<p><?php esc_html_e( 'No external scripts reported yet.', 'guard25' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<td class="check-column"><span class="screen-reader-text"><?php esc_html_e( 'Select', 'guard25' ); ?></span></td>
							<th><?php esc_html_e( 'Script', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Pages', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Integrity', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Status', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Last seen', 'guard25' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $inventory['scripts'] as $script ) : ?>
							<tr>
								<th scope="row" class="check-column"><input type="checkbox" name="items[]" value="<?php echo esc_attr( 'src:' . $script['src'] ); ?>" /></th>
								<td>
									<code><?php echo esc_html( $script['src'] ); ?></code>
									<?php if ( $script['changed_at'] ) : ?>
										<br /><span class="guard25-badge guard25-badge-high"><?php echo esc_html( sprintf( /* translators: %s: date and time. */ __( 'Content changed %s', 'guard25' ), wp_date( $format, $script['changed_at'] ) ) ); ?></span>
									<?php endif; ?>
									<?php if ( '' !== $script['reason'] ) : ?>
										<br /><span class="description"><?php echo esc_html( $script['reason'] ); ?></span>
									<?php endif; ?>
								</td>
								<td><?php echo esc_html( $pages( $script['pages'] ) ); ?></td>
								<td><?php echo esc_html( $script['integrity'] ? __( 'Yes', 'guard25' ) : __( 'No', 'guard25' ) ); ?></td>
								<td><?php self::badge( $script['status'] ); ?></td>
								<td><?php echo esc_html( $script['last_seen'] ? wp_date( $format, $script['last_seen'] ) : '–' ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
			<?php if ( $hosts ) : ?>
				<p>
					<?php esc_html_e( 'Approve every script of a host:', 'guard25' ); ?>
					<?php foreach ( array_keys( $hosts ) as $host ) : ?>
						<label class="guard25-choice"><input type="checkbox" name="items[]" value="<?php echo esc_attr( 'host:' . $host ); ?>" /> <code><?php echo esc_html( $host ); ?></code></label>
					<?php endforeach; ?>
				</p>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Inline scripts', 'guard25' ); ?></h2>
			<?php if ( ! $inventory['inline'] ) : ?>
				<p><?php esc_html_e( 'No inline scripts reported yet.', 'guard25' ); ?></p>
			<?php else : ?>
				<p class="description"><?php esc_html_e( 'Inline scripts are identified by a fingerprint of their structure (texts and numbers left out), so changing values do not count as new scripts. Their content never leaves this site.', 'guard25' ); ?></p>
				<table class="widefat striped">
					<thead>
						<tr>
							<td class="check-column"><span class="screen-reader-text"><?php esc_html_e( 'Select', 'guard25' ); ?></span></td>
							<th><?php esc_html_e( 'Fingerprint', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Page', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Status', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'First seen', 'guard25' ); ?></th>
							<th><?php esc_html_e( 'Last seen', 'guard25' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $inventory['inline'] as $inline ) : ?>
							<tr>
								<th scope="row" class="check-column"><input type="checkbox" name="items[]" value="<?php echo esc_attr( 'inline:' . $inline['hash'] ); ?>" /></th>
								<td>
									<code><?php echo esc_html( substr( $inline['hash'], 0, 16 ) ); ?>…</code>
									<?php if ( '' !== $inline['reason'] ) : ?>
										<br /><span class="description"><?php echo esc_html( $inline['reason'] ); ?></span>
									<?php endif; ?>
								</td>
								<td><?php echo esc_html( $names[ $inline['page'] ] ?? $inline['page'] ); ?></td>
								<td><?php self::badge( $inline['status'] ); ?></td>
								<td><?php echo esc_html( $inline['first_seen'] ? wp_date( $format, $inline['first_seen'] ) : '–' ); ?></td>
								<td><?php echo esc_html( $inline['last_seen'] ? wp_date( $format, $inline['last_seen'] ) : '–' ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<?php if ( $inventory['scripts'] || $inventory['inline'] ) : ?>
				<p>
					<label for="guard25-scripts-reason"><?php esc_html_e( 'Reason', 'guard25' ); ?></label><br />
					<input type="text" class="regular-text" id="guard25-scripts-reason" name="reason" maxlength="300" placeholder="<?php esc_attr_e( 'For example: Payment provider SDK', 'guard25' ); ?>" />
				</p>
				<p>
					<button type="submit" class="button button-primary" name="do" value="approve"><?php esc_html_e( 'Approve selected', 'guard25' ); ?></button>
					<button type="submit" class="button" name="do" value="unapprove"><?php esc_html_e( 'Remove approval', 'guard25' ); ?></button>
				</p>
			<?php endif; ?>
		</form>
		<?php
	}
}
