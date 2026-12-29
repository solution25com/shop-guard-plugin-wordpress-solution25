<?php
/**
 * WP-CLI: wp guard25 2fa <list|reset>.
 *
 * @package guard25
 */

namespace guard25\CLI;

use guard25\Two_Factor;

defined( 'ABSPATH' ) || exit;

/**
 * Shows two-factor status and removes two-factor login from an account
 * whose owner lost their phone and recovery codes.
 */
final class Two_Factor_Command {

	/**
	 * Lists users with their two-factor status.
	 *
	 * ## OPTIONS
	 *
	 * [--missing]
	 * : Only users who must use two-factor login but have not set it up.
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
	 *     wp guard25 2fa list
	 *     wp guard25 2fa list --missing
	 *
	 * @subcommand list
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function list_( $args, $assoc_args ) {
		$rows = array();
		foreach ( get_users( array( 'orderby' => 'login' ) ) as $user ) {
			$active   = Two_Factor::is_active_for( $user );
			$required = Two_Factor::is_required( $user );
			if ( ! empty( $assoc_args['missing'] ) && ( $active || ! $required ) ) {
				continue;
			}

			if ( $active ) {
				$status = 'on';
			} elseif ( Two_Factor::is_overdue( $user ) ) {
				$status = 'locked (not set up)';
			} elseif ( $required ) {
				$status = 'required';
			} else {
				$status = 'off';
			}

			$deadline = Two_Factor::deadline( $user );
			if ( $deadline && Two_Factor::REQUIRED_NOW === (int) get_user_meta( $user->ID, Two_Factor::META_REQUIRED, true ) ) {
				$deadline = 'after reset: right away';
			} elseif ( $deadline ) {
				$deadline = wp_date( 'Y-m-d H:i', $deadline );
			}

			$rows[] = array(
				'ID'             => $user->ID,
				'user_login'     => $user->user_login,
				'status'         => $status,
				'deadline'       => $deadline ? $deadline : '',
				'recovery_codes' => $active ? Two_Factor::recovery_count( $user->ID ) : '',
			);
		}

		\WP_CLI\Utils\format_items(
			isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table',
			$rows,
			array( 'ID', 'user_login', 'status', 'deadline', 'recovery_codes' )
		);
	}

	/**
	 * Removes two-factor login from a user and logs out all of their sessions.
	 *
	 * If the account must use two-factor login, it is locked right after its
	 * next login until it is set up again.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, login or email.
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp guard25 2fa reset admin
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 * @return void
	 */
	public function reset( $args, $assoc_args ) {
		$user = $this->get_user( $args[0] );

		if ( ! Two_Factor::is_active_for( $user ) ) {
			\WP_CLI::warning( sprintf( 'Two-factor login is not on for %s.', $user->user_login ) );
			return;
		}

		\WP_CLI::confirm( sprintf( 'Remove two-factor login from %s and log out all of their sessions?', $user->user_login ), $assoc_args );

		Two_Factor::deactivate( $user, 'cli' );
		\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();

		\WP_CLI::success( sprintf( 'Two-factor login removed from %s. All sessions were logged out.', $user->user_login ) );
	}

	/**
	 * Finds a user by ID, login or email.
	 *
	 * @param string $value ID, login or email.
	 * @return \WP_User
	 */
	private function get_user( $value ) {
		$user = is_numeric( $value ) ? get_user_by( 'id', (int) $value ) : false;
		if ( ! $user ) {
			$user = get_user_by( 'login', $value );
		}
		if ( ! $user && is_email( $value ) ) {
			$user = get_user_by( 'email', $value );
		}
		if ( ! $user ) {
			\WP_CLI::error( sprintf( 'User not found: %s', $value ) );
		}
		return $user;
	}
}
