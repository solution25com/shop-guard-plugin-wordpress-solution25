<?php
/**
 * Scan findings: what the security and malware scans found, kept until fixed.
 *
 * @package guard25
 */

namespace guard25\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Findings table.
 */
final class Findings {

	const OPEN    = 'open';
	const IGNORED = 'ignored';
	const FIXED   = 'fixed';

	/**
	 * Severity order, worst first.
	 */
	const ORDER = array( 'critical', 'high', 'medium', 'low' );

	/**
	 * Table name for the current site.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'guard25_findings';
	}

	/**
	 * Readable names of the checks.
	 *
	 * @return array<string, string>
	 */
	public static function checks() {
		return array(
			'core'            => __( 'WordPress core files', 'guard25' ),
			'plugins'         => __( 'Plugin files', 'guard25' ),
			'malware'         => __( 'Malware signatures', 'guard25' ),
			'files'           => __( 'File changes', 'guard25' ),
			'threats'         => __( 'Cloud threat check', 'guard25' ),
			'server'          => __( 'Server setup', 'guard25' ),
			'public_files'    => __( 'Public files', 'guard25' ),
			'content'         => __( 'Injected scripts in content', 'guard25' ),
			'passwords'       => __( 'Weak passwords', 'guard25' ),
			'users'           => __( 'User accounts', 'guard25' ),
			'vulnerabilities' => __( 'Known vulnerabilities', 'guard25' ),
		);
	}

	/**
	 * Records a finding seen by the running scan. A finding the
	 * administrator ignored stays ignored; a fixed one opens again.
	 *
	 * @param int    $scan_id   Scan ID.
	 * @param string $check     Check ID.
	 * @param string $key       What makes it unique within the check (path, user ID ...).
	 * @param string $severity  critical, high, medium or low.
	 * @param string $title     Short title.
	 * @param string $detail    What was found and what to do.
	 * @param string $item      Affected item (path, user login, post ID ...).
	 * @param string $item_type file, user, post, option, plugin, theme, core, setting.
	 * @return bool True when the finding is new (or opened again).
	 */
	public static function report( $scan_id, $check, $key, $severity, $title, $detail, $item = '', $item_type = '' ) {
		global $wpdb;
		$table    = self::table();
		$fkey     = sha1( $check . '|' . $key );
		$now      = gmdate( 'Y-m-d H:i:s' );
		$severity = in_array( $severity, self::ORDER, true ) ? $severity : 'medium';

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, status FROM {$table} WHERE fkey = %s", $fkey ) );
		$data = array(
			'check_id'      => substr( $check, 0, 32 ),
			'severity'      => $severity,
			'title'         => substr( wp_strip_all_tags( $title ), 0, 255 ),
			'detail'        => wp_strip_all_tags( $detail ),
			'item'          => substr( (string) $item, 0, 512 ),
			'item_type'     => substr( $item_type, 0, 20 ),
			'scan_id'       => (int) $scan_id,
			'last_seen_gmt' => $now,
		);
		if ( ! $row ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
			$wpdb->insert( $table, $data + array( 'fkey' => $fkey, 'status' => self::OPEN, 'first_seen_gmt' => $now ) );
			return true;
		}
		$reopened = self::FIXED === $row->status;
		if ( $reopened ) {
			$data['status']       = self::OPEN;
			$data['resolved_gmt'] = null;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
		$wpdb->update( $table, $data, array( 'id' => (int) $row->id ) );
		return $reopened;
	}

	/**
	 * Marks open findings of the given checks that this scan did not see again as fixed.
	 *
	 * @param int      $scan_id Scan ID.
	 * @param string[] $checks  Checks that ran completely.
	 * @return int Findings fixed.
	 */
	public static function resolve_unseen( $scan_id, array $checks ) {
		global $wpdb;
		if ( ! $checks ) {
			return 0;
		}
		$table = self::table();
		$in    = implode( ',', array_fill( 0, count( $checks ), '%s' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table; placeholders built above.
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = %s, resolved_gmt = %s WHERE status = %s AND scan_id <> %d AND check_id IN ({$in})", array_merge( array( self::FIXED, gmdate( 'Y-m-d H:i:s' ), self::OPEN, (int) $scan_id ), $checks ) ) );
	}

	/**
	 * Findings for the Scan screen.
	 *
	 * @param string $status open, ignored or fixed.
	 * @param int    $limit  Maximum rows.
	 * @return object[]
	 */
	public static function query( $status = self::OPEN, $limit = 500 ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = %s ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low'), last_seen_gmt DESC LIMIT %d", $status, (int) $limit ) );
		return $rows ? $rows : array();
	}

	/**
	 * Open findings per severity.
	 *
	 * @return array{critical: int, high: int, medium: int, low: int, total: int}
	 */
	public static function counts() {
		global $wpdb;
		$table  = self::table();
		$counts = array_fill_keys( self::ORDER, 0 );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE status = %s GROUP BY severity", self::OPEN ) );
		foreach ( (array) $rows as $row ) {
			if ( isset( $counts[ $row->severity ] ) ) {
				$counts[ $row->severity ] = (int) $row->n;
			}
		}
		$counts['total'] = array_sum( $counts );
		return $counts;
	}

	/**
	 * Ignores a finding, or opens an ignored one again.
	 *
	 * @param int  $id     Finding ID.
	 * @param bool $ignore True to ignore, false to restore.
	 * @return bool
	 */
	public static function set_ignored( $id, $ignore ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
		return false !== $wpdb->update(
			self::table(),
			array( 'status' => $ignore ? self::IGNORED : self::OPEN ),
			array(
				'id'     => (int) $id,
				'status' => $ignore ? self::OPEN : self::IGNORED,
			)
		);
	}

	/**
	 * One finding.
	 *
	 * @param int $id Finding ID.
	 * @return object|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", (int) $id ) );
	}
}
