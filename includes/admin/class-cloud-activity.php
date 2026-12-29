<?php
/**
 * Activity history kept on guard25 cloud (POST /v1/activity/list): the
 * events this site sent, kept for a year, also after they were deleted here.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Cloud\Cloud;
use guard25\Cloud\Offsite_Log;
use guard25\Cloud\Services;
use guard25\Event_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Activity history view.
 */
final class Cloud_Activity {

	/**
	 * Events per page.
	 */
	const PER_PAGE = 50;

	/**
	 * Whether the plan keeps the activity log on guard25 cloud.
	 *
	 * @return bool
	 */
	public static function available() {
		return Offsite_Log::allowed();
	}

	/**
	 * Renders one page of the history.
	 *
	 * @return void
	 */
	public static function render() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only paging.
		$before   = isset( $_GET['before'] ) ? absint( $_GET['before'] ) : 0;
		$response = Services::call(
			Offsite_Log::feature(),
			'/v1/activity/list',
			array(
				'before'       => $before > 0 ? $before : null,
				'limit'        => self::PER_PAGE,
				'instanceOnly' => true,
			)
		);
		if ( 200 !== $response['status'] || ! isset( $response['body']['events'] ) || ! is_array( $response['body']['events'] ) ) {
			printf(
				'<div class="notice notice-warning inline"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: %s: error message. */
						__( 'The history on guard25 cloud could not be loaded: %s', 'guard25' ),
						Cloud::error( Services::error_code( $response ) )->get_error_message()
					)
				)
			);
			return;
		}
		$events = array_filter( $response['body']['events'], 'is_array' );
		$next   = isset( $response['body']['next'] ) && is_int( $response['body']['next'] ) ? $response['body']['next'] : 0;
		$types  = Event_Log::event_types();
		?>
		<p><?php esc_html_e( 'The events this site sent to guard25 cloud. They are kept there for a year, even if they are deleted on this site.', 'guard25' ); ?></p>
		<?php if ( ! $events ) : ?>
			<p><?php esc_html_e( 'Nothing has been sent yet.', 'guard25' ); ?></p>
			<?php
			return;
		endif;
		?>
		<table class="widefat striped">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Time', 'guard25' ); ?></th>
					<th><?php esc_html_e( 'Event', 'guard25' ); ?></th>
					<th><?php esc_html_e( 'Details', 'guard25' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $events as $event ) : ?>
					<?php
					$name    = isset( $event['event'] ) ? (string) $event['event'] : '';
					$time    = isset( $event['occurredAt'] ) ? strtotime( (string) $event['occurredAt'] ) : false;
					$context = isset( $event['context'] ) && is_array( $event['context'] ) ? $event['context'] : array();
					?>
					<tr>
						<td><?php echo esc_html( false !== $time ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time ) : '' ); ?></td>
						<td><?php echo esc_html( self::label( $name, $types ) ); ?></td>
						<td><?php echo esc_html( self::details( $context ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<p>
			<?php if ( $before > 0 ) : ?>
				<a class="button" href="<?php echo esc_url( Admin::page_url( Protections_Admin::PAGE_ACTIVITY, array( 'view' => 'cloud' ) ) ); ?>"><?php esc_html_e( 'Newest', 'guard25' ); ?></a>
			<?php endif; ?>
			<?php if ( $next > 0 ) : ?>
				<a class="button" href="<?php echo esc_url( Admin::page_url( Protections_Admin::PAGE_ACTIVITY, array( 'view' => 'cloud', 'before' => $next ) ) ); ?>"><?php esc_html_e( 'Older', 'guard25' ); ?></a>
			<?php endif; ?>
		</p>
		<?php
	}

	/**
	 * Readable name of an event sent to the service.
	 *
	 * @param string                $name  Event name as sent (e.g. admin.user_created or ip_blocked).
	 * @param array<string, string> $types Labels of the site's event types.
	 * @return string
	 */
	private static function label( $name, array $types ) {
		$shared = array(
			'admin.user_created'          => 'admin_created',
			'admin.role_assigned'         => 'role_changed',
			'user.role_changed'           => 'role_changed',
			'admin.user_password_changed' => 'password_changed',
			'user.password_changed'       => 'password_changed',
			'two_factor.disabled'         => 'twofa_disabled',
			'two_factor.cli_reset'        => 'twofa_reset',
			'two_factor.admin_reset'      => 'twofa_reset',
			'config_lock.temporary_unlock' => 'lock_changed',
			'config_lock.disabled'        => 'lock_changed',
			'config_lock.enabled'         => 'lock_changed',
			'config_lock.blocked'         => 'lock_blocked',
			'plugin.lifecycle_blocked'    => 'lock_blocked',
			'license.deactivated'         => 'cloud_disconnected',
			'license.replaced'            => 'license_replaced',
			'scan.new_findings'           => 'scan_finding',
			'update.security_advisory'    => 'vulnerability_found',
			'admin_login.ip_locked'       => 'ip_blocked',
			'configuration.changed'       => 'settings_changed',
			'plugin.installed'            => 'plugin_installed',
			'plugin.updated'              => 'plugin_installed',
			'theme.updated'               => 'plugin_installed',
			'plugin.activated'            => 'plugin_activated',
			'plugin.deactivated'          => 'plugin_deactivated',
			'plugin.deleted'              => 'plugin_deleted',
			'theme.switched'              => 'theme_switched',
		);
		foreach ( array( $name, isset( $shared[ $name ] ) ? $shared[ $name ] : '', (string) preg_replace( '/\./', '_', $name, 1 ) ) as $type ) {
			if ( '' !== $type && isset( $types[ $type ] ) ) {
				return $types[ $type ];
			}
		}
		return $name;
	}

	/**
	 * Short text of an event's context.
	 *
	 * @param array<string, mixed> $context Context.
	 * @return string
	 */
	private static function details( array $context ) {
		$parts = array();
		foreach ( array( 'message', 'actor', 'target', 'role', 'setting', 'extension', 'client_ip', 'severity' ) as $key ) {
			if ( isset( $context[ $key ] ) && is_scalar( $context[ $key ] ) && '' !== (string) $context[ $key ] ) {
				$parts[] = 'message' === $key ? (string) $context[ $key ] : $key . ': ' . $context[ $key ];
			}
		}
		return mb_substr( implode( ' · ', $parts ), 0, 500 );
	}
}
