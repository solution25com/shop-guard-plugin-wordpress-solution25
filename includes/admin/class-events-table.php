<?php
/**
 * List table for the activity log.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\Event_Log;
use guard25\IP_Blocker;

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

/**
 * Activity log table.
 */
final class Events_Table extends \WP_List_Table {

	/**
	 * Constructor.
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'guard25_event',
				'plural'   => 'guard25_events',
				'ajax'     => false,
			)
		);
	}

	/**
	 * Reads a filter from the query string.
	 *
	 * @param string $key Query arg.
	 * @return string
	 */
	private function filter( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list filters.
		return isset( $_GET[ $key ] ) ? sanitize_text_field( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	/**
	 * Columns.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		return array(
			'created_at_gmt' => __( 'Time', 'guard25' ),
			'severity'       => __( 'Severity', 'guard25' ),
			'event_type'     => __( 'Event', 'guard25' ),
			'message'        => __( 'Details', 'guard25' ),
			'username'       => __( 'User', 'guard25' ),
			'ip'             => __( 'IP address', 'guard25' ),
		);
	}

	/**
	 * Sortable columns.
	 *
	 * @return array<string, array>
	 */
	protected function get_sortable_columns() {
		return array(
			'created_at_gmt' => array( 'created_at_gmt', true ),
			'severity'       => array( 'severity', false ),
			'event_type'     => array( 'event_type', false ),
			'username'       => array( 'username', false ),
			'ip'             => array( 'ip', false ),
		);
	}

	/**
	 * Severity and event type filters above the table.
	 *
	 * @param string $which 'top' or 'bottom'.
	 * @return void
	 */
	protected function extra_tablenav( $which ) {
		if ( 'top' !== $which ) {
			return;
		}

		$severity   = $this->filter( 'severity' );
		$event_type = $this->filter( 'event_type' );
		$ip         = $this->filter( 'ip' );
		?>
		<div class="alignleft actions">
			<label class="screen-reader-text" for="guard25-filter-severity"><?php esc_html_e( 'Filter by severity', 'guard25' ); ?></label>
			<select name="severity" id="guard25-filter-severity">
				<option value=""><?php esc_html_e( 'All severities', 'guard25' ); ?></option>
				<?php foreach ( Event_Log::severities() as $key => $label ) : ?>
					<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $severity, $key ); ?>><?php echo esc_html( $label ); ?></option>
				<?php endforeach; ?>
			</select>

			<label class="screen-reader-text" for="guard25-filter-type"><?php esc_html_e( 'Filter by event', 'guard25' ); ?></label>
			<select name="event_type" id="guard25-filter-type">
				<option value=""><?php esc_html_e( 'All events', 'guard25' ); ?></option>
				<?php foreach ( Event_Log::event_types() as $key => $label ) : ?>
					<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $event_type, $key ); ?>><?php echo esc_html( $label ); ?></option>
				<?php endforeach; ?>
			</select>

			<?php if ( '' !== $ip ) : ?>
				<input type="hidden" name="ip" value="<?php echo esc_attr( $ip ); ?>" />
			<?php endif; ?>

			<?php submit_button( __( 'Filter', 'guard25' ), '', 'filter_action', false ); ?>

			<?php if ( '' !== $ip ) : ?>
				<span class="guard25-filter-chip">
					<?php
					/* translators: %s: IP address. */
					printf( esc_html__( 'IP: %s', 'guard25' ), '<code>' . esc_html( $ip ) . '</code>' );
					?>
					<a href="<?php echo esc_url( Admin::page_url( Protections_Admin::PAGE_ACTIVITY ) ); ?>"><?php esc_html_e( 'Clear', 'guard25' ); ?></a>
				</span>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Column output.
	 *
	 * @param object $item        Row.
	 * @param string $column_name Column.
	 * @return string
	 */
	protected function column_default( $item, $column_name ) {
		switch ( $column_name ) {
			case 'created_at_gmt':
				return esc_html( IP_Blocker::format_gmt( $item->created_at_gmt ) );

			case 'severity':
				ob_start();
				Admin::severity_badge( $item->severity );
				return (string) ob_get_clean();

			case 'event_type':
				$types = Event_Log::event_types();
				return esc_html( isset( $types[ $item->event_type ] ) ? $types[ $item->event_type ] : $item->event_type );

			case 'message':
				return esc_html( $item->message );

			case 'username':
				if ( '' === $item->username ) {
					return '&mdash;';
				}
				if ( (int) $item->user_id && current_user_can( 'edit_user', (int) $item->user_id ) ) {
					return sprintf( '<a href="%1$s">%2$s</a>', esc_url( get_edit_user_link( (int) $item->user_id ) ), esc_html( $item->username ) );
				}
				return esc_html( $item->username );

			case 'ip':
				if ( '' === $item->ip ) {
					return '&mdash;';
				}
				return sprintf(
					'<a href="%1$s"><code>%2$s</code></a>',
					esc_url( Admin::page_url( Protections_Admin::PAGE_ACTIVITY, array( 'ip' => $item->ip ) ) ),
					esc_html( $item->ip )
				);
		}
		return '';
	}

	/**
	 * Loads the rows.
	 *
	 * @return void
	 */
	public function prepare_items() {
		$per_page = 50;

		$result = Event_Log::query(
			array(
				'severity'   => $this->filter( 'severity' ),
				'event_type' => $this->filter( 'event_type' ),
				'ip'         => $this->filter( 'ip' ),
				'search'     => $this->filter( 's' ),
				'orderby'    => sanitize_key( $this->filter( 'orderby' ) ),
				'order'      => $this->filter( 'order' ),
				'per_page'   => $per_page,
				'page'       => $this->get_pagenum(),
			)
		);

		$this->items           = $result['items'];
		$this->_column_headers = array( $this->get_columns(), array(), $this->get_sortable_columns(), 'message' );
		$this->set_pagination_args(
			array(
				'total_items' => $result['total'],
				'per_page'    => $per_page,
			)
		);
	}

	/**
	 * Empty message.
	 *
	 * @return void
	 */
	public function no_items() {
		esc_html_e( 'No log entries match.', 'guard25' );
	}
}
