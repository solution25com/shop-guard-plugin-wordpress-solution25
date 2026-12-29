<?php
/**
 * WP-CLI: wp guard25 lock, wp guard25 unlock.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\Config_Lock;

defined( 'ABSPATH' ) || exit;

/**
 * Unlocks and locks guard25's configuration from the server.
 */
final class Lock_Command {

	/**
	 * Lets administrators change guard25 from the browser for a while.
	 *
	 * ## OPTIONS
	 *
	 * [--minutes=<minutes>]
	 * : How long, 1 to 1440.
	 * ---
	 * default: 30
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 unlock --minutes=30
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function unlock( $args, $assoc_args ) {
		$until = Config_Lock::unlock_from_server( (int) $assoc_args['minutes'] );
		if ( is_wp_error( $until ) ) {
			\WP_CLI::error( $until->get_error_message() );
		}
		\WP_CLI::success( 'Unlocked until ' . wp_date( 'Y-m-d H:i', $until ) . '. It locks again by itself; lock now with: wp guard25 lock' );
	}

	/**
	 * Switches the configuration lock on, or locks again after an unlock.
	 * With --off the lock is switched off.
	 *
	 * ## OPTIONS
	 *
	 * [--off]
	 * : Switch the configuration lock off.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 lock
	 *     wp guard25 lock --off
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function lock( $args = array(), $assoc_args = array() ) {
		if ( ! empty( $assoc_args['off'] ) || ! Config_Lock::is_enabled() ) {
			$on   = empty( $assoc_args['off'] );
			$done = Config_Lock::switch_from_server( $on );
			if ( is_wp_error( $done ) ) {
				\WP_CLI::error( $done->get_error_message() );
			}
			\WP_CLI::success( $on ? 'Configuration lock switched on. Unlock for a while with: wp guard25 unlock --minutes=30' : 'Configuration lock switched off.' );
			return;
		}
		Config_Lock::lock_from_server();
		\WP_CLI::success( 'Locked.' );
	}
}
