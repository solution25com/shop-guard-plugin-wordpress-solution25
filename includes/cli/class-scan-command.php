<?php
/**
 * WP-CLI: wp guard25 scan, wp guard25 findings.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\Scan\Findings;
use guard25\Scan\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Runs the security and malware scan and lists what it found.
 */
final class Scan_Command {

	/**
	 * Runs a scan now and waits for it.
	 *
	 * ## OPTIONS
	 *
	 * [--quick]
	 * : Only files changed since the last scan, plus the fast checks.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 scan
	 *     wp guard25 scan --quick
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function scan( $args, $assoc_args ) {
		if ( ! Scanner::available() ) {
			\WP_CLI::error( 'Your guard25 plan does not include the malware or security scan.' );
		}
		$job = Scanner::start( empty( $assoc_args['quick'] ) ? 'full' : 'quick', 'cli' );
		\WP_CLI::log( sprintf( 'Scan #%d (%s) started.', $job['id'], $job['type'] ) );
		$phase = '';
		do {
			delete_transient( Scanner::LOCK );
			$progress = Scanner::step( 15 );
			if ( ! empty( $progress['phase'] ) && $progress['phase'] !== $phase ) {
				$phase = $progress['phase'];
				\WP_CLI::log( sprintf( '  %s… (%d files so far)', $phase, (int) $progress['files'] ) );
			}
		} while ( empty( $progress['done'] ) );

		$last = Scanner::last();
		\WP_CLI::log( sprintf( 'Checked %d files in %d seconds.', (int) $last['files'], (int) $last['finished'] - (int) $last['started'] ) );
		foreach ( $last['new'] as $new ) {
			\WP_CLI::log( sprintf( '  NEW [%s] %s %s', strtoupper( $new['severity'] ), $new['title'], $new['item'] ) );
		}
		$c = $last['counts'];
		$message = sprintf( 'Open problems: %d (critical %d, high %d, medium %d, low %d).', $c['total'], $c['critical'], $c['high'], $c['medium'], $c['low'] );
		if ( $c['critical'] || $c['high'] ) {
			\WP_CLI::warning( $message . ' See: wp guard25 findings' );
		} else {
			\WP_CLI::success( $message );
		}
	}

	/**
	 * Lists open findings.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : open, ignored or fixed.
	 * ---
	 * default: open
	 * ---
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - count
	 * ---
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function findings( $args, $assoc_args ) {
		$rows = array();
		foreach ( Findings::query( (string) $assoc_args['status'] ) as $f ) {
			$rows[] = array(
				'id'       => $f->id,
				'severity' => $f->severity,
				'check'    => $f->check_id,
				'title'    => $f->title,
				'item'     => $f->item,
				'seen'     => $f->last_seen_gmt,
			);
		}
		\WP_CLI\Utils\format_items( $assoc_args['format'], $rows, array( 'id', 'severity', 'check', 'title', 'item', 'seen' ) );
	}
}
