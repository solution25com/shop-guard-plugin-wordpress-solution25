<?php
/**
 * List table for blocked IPs and IPs with failed logins.
 *
 * @package guard25
 */

namespace guard25\Admin;

use guard25\IP_Blocker;

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

/**
 * Blocked IPs table.
 */
final class Blocked_IPs_Table extends \WP_List_Table {

	/**
	 * Plural name; also used in the bulk-action nonce.
	 */
	const PLURAL = 'guard25_ips';

	/**
	 * Constructor.
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'guard25_ip',
				'plural'   => self::PLURAL,
				'ajax'     => false,
			)
		);
	}

	/**
	 * Current view: 'blocked' or 'attempts'.
	 *
	 * @return string
	 */
	public function get_view() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only view switch.
		$view = isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : 'blocked';
		return 'attempts' === $view ? 'attempts' : 'blocked';
	}

	/**
	 * View links.
	 *
	 * @return array<string, string>
	 */
	protected function get_views() {
		$current = $this->get_view();
		$views   = array(
			'blocked'  => sprintf(
				/* translators: %s: number of blocked IPs. */
				__( 'Blocked now (%s)', 'guard25' ),
				number_format_i18n( IP_Blocker::count_active() )
			),
			'attempts' => __( 'Failed logins, not blocked', 'guard25' ),
		);

		$links = array();
		foreach ( $views as $view => $label ) {
			$links[ $view ] = sprintf(
				'<a href="%1$s"%2$s>%3$s</a>',
				esc_url( Admin::page_url( Admin::PAGE_BLOCKED, array( 'view' => $view ) ) ),
				$current === $view ? ' class="current" aria-current="page"' : '',
				esc_html( $label )
			);
		}
		return $links;
	}

	/**
	 * Columns.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		if ( 'attempts' === $this->get_view() ) {
			return array(
				'cb'               => '<input type="checkbox" />',
				'ip'               => __( 'IP address', 'guard25' ),
				'attempts'         => __( 'Failed logins', 'guard25' ),
				'last_username'    => __( 'Last username tried', 'guard25' ),
				'last_attempt_gmt' => __( 'Last attempt', 'guard25' ),
			);
		}

		return array(
			'cb'                => '<input type="checkbox" />',
			'ip'                => __( 'IP address', 'guard25' ),
			'reason'            => __( 'Reason', 'guard25' ),
			'blocked_at_gmt'    => __( 'Blocked', 'guard25' ),
			'blocked_until_gmt' => __( 'Expires', 'guard25' ),
			'hits'              => __( 'Blocked requests', 'guard25' ),
			'block_type'        => __( 'Type', 'guard25' ),
		);
	}

	/**
	 * Sortable columns.
	 *
	 * @return array<string, array>
	 */
	protected function get_sortable_columns() {
		return array(
			'ip'                => array( 'ip', false ),
			'attempts'          => array( 'attempts', true ),
			'last_attempt_gmt'  => array( 'last_attempt_gmt', true ),
			'blocked_at_gmt'    => array( 'blocked_at_gmt', true ),
			'blocked_until_gmt' => array( 'blocked_until_gmt', true ),
			'hits'              => array( 'hits', true ),
		);
	}

	/**
	 * Bulk actions.
	 *
	 * @return array<string, string>
	 */
	protected function get_bulk_actions() {
		return array(
			'unblock' => 'attempts' === $this->get_view() ? __( 'Reset counter', 'guard25' ) : __( 'Unblock', 'guard25' ),
		);
	}

	/**
	 * Checkbox column.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_cb( $item ) {
		return sprintf( '<input type="checkbox" name="ips[]" value="%s" />', esc_attr( $item->ip ) );
	}

	/**
	 * IP column with row actions.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_ip( $item ) {
		$unblock_url = wp_nonce_url(
			Admin::page_url(
				Admin::PAGE_BLOCKED,
				array(
					'guard25_action' => 'unblock',
					'ip'             => $item->ip,
					'view'           => $this->get_view(),
				)
			),
			'guard25_unblock_' . $item->ip
		);

		$actions  = array(
			'unblock' => sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( $unblock_url ),
				'attempts' === $this->get_view() ? esc_html__( 'Reset counter', 'guard25' ) : esc_html__( 'Unblock', 'guard25' )
			),
		);
		$activity = Admin::activity_url( array( 'ip' => (string) $item->ip ) );
		if ( '' !== $activity ) {
			$actions['activity'] = sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( $activity ),
				esc_html__( 'View activity', 'guard25' )
			);
		}

		return sprintf( '<strong><code>%s</code></strong>', esc_html( $item->ip ) ) . $this->row_actions( $actions );
	}

	/**
	 * Other columns.
	 *
	 * @param object $item        Row.
	 * @param string $column_name Column.
	 * @return string
	 */
	protected function column_default( $item, $column_name ) {
		switch ( $column_name ) {
			case 'blocked_until_gmt':
				return (int) $item->is_permanent
					? esc_html__( 'Never', 'guard25' )
					: esc_html( IP_Blocker::format_gmt( $item->blocked_until_gmt ) );

			case 'blocked_at_gmt':
			case 'last_attempt_gmt':
				return $item->$column_name ? esc_html( IP_Blocker::format_gmt( $item->$column_name ) ) : '&mdash;';

			case 'attempts':
			case 'hits':
				return esc_html( number_format_i18n( (int) $item->$column_name ) );

			case 'block_type':
				return 'auto' === $item->block_type ? esc_html__( 'Automatic', 'guard25' ) : esc_html__( 'Manual', 'guard25' );

			case 'reason':
			case 'last_username':
				return '' !== $item->$column_name ? esc_html( $item->$column_name ) : '&mdash;';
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

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only list filters.
		$result = IP_Blocker::query(
			array(
				'view'     => $this->get_view(),
				'search'   => isset( $_REQUEST['s'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) : '',
				'orderby'  => isset( $_GET['orderby'] ) ? sanitize_key( wp_unslash( $_GET['orderby'] ) ) : '',
				'order'    => isset( $_GET['order'] ) ? sanitize_key( wp_unslash( $_GET['order'] ) ) : 'desc',
				'per_page' => $per_page,
				'page'     => $this->get_pagenum(),
			)
		);
		// phpcs:enable

		$this->items           = $result['items'];
		$this->_column_headers = array( $this->get_columns(), array(), $this->get_sortable_columns(), 'ip' );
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
		if ( 'attempts' === $this->get_view() ) {
			esc_html_e( 'No failed logins recorded.', 'guard25' );
			return;
		}
		esc_html_e( 'No IP addresses are blocked right now.', 'guard25' );
	}
}
