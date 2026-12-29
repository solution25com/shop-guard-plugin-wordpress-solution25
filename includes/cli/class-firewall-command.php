<?php
/**
 * WP-CLI: wp guard25 firewall <status|enable|disable>.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * The firewall that runs before WordPress.
 */
final class Firewall_Command {

	/**
	 * Shows whether the firewall is installed.
	 *
	 * @return void
	 */
	public function status() {
		$on = Firewall::is_enabled();
		\WP_CLI::log( 'Installed: ' . ( $on ? 'yes' : 'no' ) );
		\WP_CLI::log( 'Loader:    ' . Firewall::loader_file() . ( file_exists( Firewall::loader_file() ) ? '' : ' (missing)' ) );
		\WP_CLI::log( 'Config:    ' . Firewall::config_file() . ( file_exists( Firewall::config_file() ) ? '' : ' (missing)' ) );
		\WP_CLI::log( 'Method:    ' . Firewall::method() );
		if ( Firewall::is_retiring() ) {
			\WP_CLI::log( 'Removal:   ' . ( '' !== Firewall::retire_failure() ? Firewall::status()['detail'] : 'the empty loader stays until PHP can no longer load it' ) );
		}
		\WP_CLI::log( 'WP-CLI does not run through the firewall; open the site and look at guard25 → Firewall to see it working.' );
	}

	/**
	 * Installs the firewall.
	 *
	 * ## OPTIONS
	 *
	 * [--method=<method>]
	 * : How the web server runs PHP. WP-CLI cannot tell.
	 * ---
	 * default: user_ini
	 * options:
	 *   - user_ini
	 *   - htaccess
	 * ---
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function enable( $args, $assoc_args ) {
		$result = Firewall::enable( (string) $assoc_args['method'] );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( 'Installed. ' . ( 'user_ini' === $assoc_args['method'] ? 'PHP picks up .user.ini within 5 minutes.' : 'Active with the next request.' ) );
	}

	/**
	 * Removes the firewall.
	 *
	 * @return void
	 */
	public function disable() {
		$result = Firewall::disable();
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( 'Removed. Login protection keeps working inside WordPress.' );
	}
}
