<?php
/**
 * WP-CLI: wp guard25 ip <list|block|unblock>.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\IP_Blocker;
use guard25\Request;

defined( 'ABSPATH' ) || exit;

/**
 * Lists, blocks and unblocks IP addresses. Use it to get back in if you
 * locked yourself out.
 */
final class IP_Command {

	/**
	 * Lists IP addresses that are blocked right now.
	 *
	 * ## OPTIONS
	 *
	 * [--attempts]
	 * : List IPs with failed logins that are not blocked instead.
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
	 * ## EXAMPLES
	 *
	 *     wp guard25 ip list
	 *     wp guard25 ip list --attempts
	 *
	 * @subcommand list
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function list_( $args, $assoc_args ) {
		$attempts = ! empty( $assoc_args['attempts'] );
		$result   = IP_Blocker::query(
			array(
				'view'     => $attempts ? 'attempts' : 'blocked',
				'per_page' => 1000,
			)
		);

		$fields = $attempts
			? array( 'ip', 'attempts', 'last_username', 'last_attempt_gmt' )
			: array( 'ip', 'reason', 'block_type', 'blocked_at_gmt', 'blocked_until_gmt', 'hits' );

		\WP_CLI\Utils\format_items(
			isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table',
			array_map( 'get_object_vars', $result['items'] ),
			$fields
		);
	}

	/**
	 * Blocks an IP address.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : IP address to block.
	 *
	 * [--minutes=<minutes>]
	 * : How long to block. 0 blocks permanently.
	 * ---
	 * default: 1440
	 * ---
	 *
	 * [--reason=<reason>]
	 * : Why the IP is blocked.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 ip block 203.0.113.10 --minutes=60 --reason="Card testing"
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function block( $args, $assoc_args ) {
		$ip = Request::normalize( $args[0] );
		if ( '' === $ip ) {
			\WP_CLI::error( 'That is not a valid IP address.' );
		}
		if ( IP_Blocker::is_allowlisted( $ip ) ) {
			\WP_CLI::error( 'That IP address is on the allowlist. Remove it from the allowlist first.' );
		}

		$minutes = isset( $assoc_args['minutes'] ) ? (int) $assoc_args['minutes'] : 1440;
		$reason  = isset( $assoc_args['reason'] ) ? (string) $assoc_args['reason'] : 'Blocked with WP-CLI';

		if ( ! IP_Blocker::block( $ip, $minutes, $reason, 'manual' ) ) {
			\WP_CLI::error( 'Could not block the IP address.' );
		}
		\WP_CLI::success( $minutes > 0 ? "Blocked {$ip} for {$minutes} minutes." : "Blocked {$ip} permanently." );
	}

	/**
	 * Unblocks IP addresses and resets their failed-login counter.
	 *
	 * ## OPTIONS
	 *
	 * [<ip>...]
	 * : One or more IP addresses.
	 *
	 * [--all]
	 * : Unblock every blocked IP address.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 ip unblock 127.0.0.1
	 *     wp guard25 ip unblock --all
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function unblock( $args, $assoc_args ) {
		if ( ! empty( $assoc_args['all'] ) ) {
			$result = IP_Blocker::query(
				array(
					'view'     => 'blocked',
					'per_page' => 100000,
				)
			);
			$args   = wp_list_pluck( $result['items'], 'ip' );
		}

		if ( ! $args ) {
			\WP_CLI::error( 'Give one or more IP addresses, or --all.' );
		}

		$count = 0;
		foreach ( $args as $ip ) {
			if ( IP_Blocker::unblock( $ip ) ) {
				++$count;
				\WP_CLI::log( "Unblocked {$ip}." );
			} else {
				\WP_CLI::warning( "{$ip} was not blocked." );
			}
		}
		\WP_CLI::success( "{$count} IP address(es) unblocked." );
	}
}
