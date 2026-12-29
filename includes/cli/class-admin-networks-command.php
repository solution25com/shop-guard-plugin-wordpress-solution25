<?php
/**
 * WP-CLI: wp guard25 admin-networks <list|add|remove|clear>.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\Admin_Allowlist;
use guard25\Request;
use guard25\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Lists and changes the admin network allowlist. Use it to get back in if
 * the list locked you out: wp guard25 admin-networks clear.
 */
final class Admin_Networks_Command {

	/**
	 * Lists the admin networks.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 admin-networks list
	 *
	 * @subcommand list
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function list_( $args, $assoc_args ) {
		$networks = Admin_Allowlist::networks();
		if ( Admin_Allowlist::is_disabled_by_constant() ) {
			\WP_CLI::warning( 'GUARD25_ADMIN_ALLOWLIST_DISABLE is set in wp-config.php: the list is not enforced.' );
		}
		if ( ! $networks ) {
			\WP_CLI::log( 'No admin networks: the admin can be used from anywhere.' );
			return;
		}
		foreach ( $networks as $network ) {
			\WP_CLI::log( $network );
		}
	}

	/**
	 * Adds an IP address or range.
	 *
	 * ## OPTIONS
	 *
	 * <range>
	 * : IP address or CIDR range, for example 203.0.113.0/24.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 admin-networks add 203.0.113.0/24
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function add( $args, $assoc_args ) {
		$range = Request::normalize_range( (string) $args[0] );
		if ( '' === $range ) {
			\WP_CLI::error( 'Not a valid IP address or range.' );
		}
		$networks = Admin_Allowlist::networks();
		if ( in_array( $range, $networks, true ) ) {
			\WP_CLI::success( $range . ' is already listed.' );
			return;
		}
		$networks[] = $range;
		$this->save( $networks );
		\WP_CLI::success( $range . ' added. wp-login.php and the dashboard now work only from the listed networks.' );
	}

	/**
	 * Removes an IP address or range.
	 *
	 * ## OPTIONS
	 *
	 * <range>
	 * : IP address or CIDR range as listed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 admin-networks remove 203.0.113.0/24
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function remove( $args, $assoc_args ) {
		$range    = Request::normalize_range( (string) $args[0] );
		$networks = Admin_Allowlist::networks();
		$left     = array_values( array_diff( $networks, array( $range, (string) $args[0] ) ) );
		if ( count( $left ) === count( $networks ) ) {
			\WP_CLI::error( 'Not listed: ' . $args[0] );
		}
		$this->save( $left );
		\WP_CLI::success( $left ? 'Removed.' : 'Removed. The list is empty: the admin can be used from anywhere.' );
	}

	/**
	 * Empties the list: the admin can be used from anywhere again.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 admin-networks clear
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function clear( $args, $assoc_args ) {
		$this->save( array() );
		\WP_CLI::success( 'Admin networks cleared: the admin can be used from anywhere.' );
	}

	/**
	 * Saves the list (WP-CLI is not held by the configuration lock or the
	 * own address check).
	 *
	 * @param string[] $networks Networks.
	 * @return void
	 */
	private function save( array $networks ) {
		$saved                   = get_option( Settings::OPTION, array() );
		$saved                   = is_array( $saved ) ? $saved : array();
		$saved['admin_networks'] = array_values( array_unique( $networks ) );
		update_option( Settings::OPTION, $saved );
	}
}
