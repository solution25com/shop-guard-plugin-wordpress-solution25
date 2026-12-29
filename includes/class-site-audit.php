<?php
/**
 * Site audit: logs changes that matter for security (plugins, themes,
 * administrators, passwords, core settings, logins from new addresses).
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Audit hooks.
 */
final class Site_Audit {

	/**
	 * User meta with hashes of addresses the user logged in from.
	 */
	const META_KNOWN_IPS = 'guard25_known_ips';

	/**
	 * Core settings attackers change.
	 */
	const WATCHED_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'activated_plugin', array( $this, 'plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'plugin_deactivated' ), 10, 2 );
		add_action( 'deleted_plugin', array( $this, 'plugin_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'upgraded' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'theme_switched' ), 10, 3 );
		add_action( 'user_register', array( $this, 'user_registered' ), 99 );
		add_action( 'set_user_role', array( $this, 'role_changed' ), 10, 3 );
		add_action( 'profile_update', array( $this, 'profile_updated' ), 10, 2 );
		add_action( 'after_password_reset', array( $this, 'password_reset' ) );
		add_action( 'wp_login', array( $this, 'login' ), 30, 2 );
		foreach ( self::WATCHED_OPTIONS as $option ) {
			add_action( 'update_option_' . $option, array( $this, 'option_changed' ), 10, 3 );
		}
	}

	/**
	 * Readable plugin name.
	 *
	 * @param string $file Plugin file.
	 * @return string
	 */
	private function plugin_name( $file ) {
		$path = WP_PLUGIN_DIR . '/' . $file;
		if ( file_exists( $path ) ) {
			if ( ! function_exists( 'get_plugin_data' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$data = get_plugin_data( $path, false, false );
			if ( ! empty( $data['Name'] ) ) {
				return $data['Name'] . ( empty( $data['Version'] ) ? '' : ' ' . $data['Version'] );
			}
		}
		return $file;
	}

	/**
	 * Plugin activated.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $network Network-wide.
	 * @return void
	 */
	public function plugin_activated( $file, $network ) {
		Event_Log::log(
			'plugin_activated',
			Event_Log::MEDIUM,
			/* translators: %s: plugin name. */
			sprintf( __( 'Plugin activated: %s.', 'guard25' ), $this->plugin_name( $file ) ) . ( $network ? ' ' . __( '(network-wide)', 'guard25' ) : '' ),
			array(
				'context' => array(
					'plugin'    => $file,
					'extension' => self::plugin_slug( (string) $file ),
				),
			)
		);
	}

	/**
	 * Plugin deactivated.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $network Network-wide.
	 * @return void
	 */
	public function plugin_deactivated( $file, $network ) {
		$self = plugin_basename( GUARD25_FILE ) === $file;
		Event_Log::log(
			'plugin_deactivated',
			$self ? Event_Log::CRITICAL : Event_Log::MEDIUM,
			$self
				? __( 'guard25 was deactivated. This site is not protected any more.', 'guard25' )
				/* translators: %s: plugin name. */
				: sprintf( __( 'Plugin deactivated: %s.', 'guard25' ), $this->plugin_name( $file ) ),
			array(
				'context' => array(
					'plugin'    => $file,
					'extension' => self::plugin_slug( (string) $file ),
				),
			)
		);
	}

	/**
	 * Plugin deleted.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $deleted Whether it worked.
	 * @return void
	 */
	public function plugin_deleted( $file, $deleted ) {
		if ( $deleted ) {
			Event_Log::log(
				'plugin_deleted',
				Event_Log::MEDIUM,
				/* translators: %s: plugin file. */
				sprintf( __( 'Plugin deleted: %s.', 'guard25' ), $file ),
				array(
					'context' => array(
						'plugin'    => $file,
						'extension' => self::plugin_slug( (string) $file ),
					),
				)
			);
		}
	}

	/**
	 * Plugin, theme or core installed or updated.
	 *
	 * @param \WP_Upgrader $upgrader   Upgrader.
	 * @param array        $hook_extra Details.
	 * @return void
	 */
	public function upgraded( $upgrader, $hook_extra ) {
		$type   = isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '';
		$action = isset( $hook_extra['action'] ) ? (string) $hook_extra['action'] : '';
		if ( ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			return;
		}
		$names = array();
		$slugs = array();
		if ( 'plugin' === $type ) {
			$files = isset( $hook_extra['plugins'] ) ? (array) $hook_extra['plugins'] : ( isset( $hook_extra['plugin'] ) ? array( $hook_extra['plugin'] ) : array() );
			if ( ! $files && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
				$files = array_filter( array( $upgrader->plugin_info() ) );
			}
			foreach ( $files as $file ) {
				$names[] = $this->plugin_name( (string) $file );
				$slugs[] = self::plugin_slug( (string) $file );
			}
		} elseif ( 'theme' === $type ) {
			$names = isset( $hook_extra['themes'] ) ? (array) $hook_extra['themes'] : ( isset( $hook_extra['theme'] ) ? array( $hook_extra['theme'] ) : array() );
			$slugs = $names;
			if ( ! $names && is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) && $upgrader->theme_info() ) {
				$names = array( $upgrader->theme_info()->get( 'Name' ) );
				$slugs = array( $upgrader->theme_info()->get_stylesheet() );
			}
		} else {
			$names = array( 'WordPress ' . get_bloginfo( 'version' ) );
			$slugs = array( 'wordpress' );
		}
		$labels = array(
			'plugin' => 'install' === $action ? __( 'Plugin installed', 'guard25' ) : __( 'Plugin updated', 'guard25' ),
			'theme'  => 'install' === $action ? __( 'Theme installed', 'guard25' ) : __( 'Theme updated', 'guard25' ),
			'core'   => __( 'WordPress updated', 'guard25' ),
		);
		Event_Log::log(
			'plugin_installed',
			'install' === $action ? Event_Log::HIGH : Event_Log::LOW,
			$labels[ $type ] . ': ' . ( $names ? implode( ', ', array_map( 'strval', $names ) ) : __( 'unknown', 'guard25' ) ) . '.',
			array(
				'context' => array(
					'type'      => $type,
					'action'    => $action,
					'extension' => implode( ', ', array_filter( array_map( 'strval', $slugs ) ) ),
				),
			)
		);
	}

	/**
	 * Slug of a plugin file: its folder, or the file name for single-file plugins.
	 *
	 * @param string $file Plugin file, e.g. "akismet/akismet.php".
	 * @return string
	 */
	public static function plugin_slug( $file ) {
		return false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' );
	}

	/**
	 * Theme switched.
	 *
	 * @param string    $name      New theme name.
	 * @param \WP_Theme $new_theme New theme.
	 * @param \WP_Theme $old_theme Old theme.
	 * @return void
	 */
	public function theme_switched( $name, $new_theme, $old_theme ) {
		Event_Log::log(
			'theme_switched',
			Event_Log::MEDIUM,
			/* translators: 1: old theme, 2: new theme. */
			sprintf( __( 'Theme switched from %1$s to %2$s.', 'guard25' ), $old_theme instanceof \WP_Theme ? $old_theme->get( 'Name' ) : '?', $name ),
			array(
				'context' => array(
					'theme'     => $new_theme instanceof \WP_Theme ? $new_theme->get_stylesheet() : (string) get_stylesheet(),
					'old_theme' => $old_theme instanceof \WP_Theme ? $old_theme->get_stylesheet() : '',
				),
			)
		);
	}

	/**
	 * New user: administrators are logged loudly.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function user_registered( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			Event_Log::log(
				'admin_created',
				Event_Log::HIGH,
				/* translators: 1: new user login, 2: email. */
				sprintf( __( 'New administrator created: %1$s (%2$s).', 'guard25' ), $user->user_login, $user->user_email ),
				array( 'context' => array( 'new_user_id' => (int) $user_id ) )
			);
		}
	}

	/**
	 * Role changed to or from administrator.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Old roles.
	 * @return void
	 */
	public function role_changed( $user_id, $role, $old_roles ) {
		if ( ! $old_roles ) {
			return;
		}
		$admin_now = 'administrator' === $role;
		$admin_was = in_array( 'administrator', (array) $old_roles, true );
		if ( ! $admin_now && ! $admin_was && ! in_array( $role, array( 'shop_manager', 'editor' ), true ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		Event_Log::log(
			'role_changed',
			$admin_now ? Event_Log::HIGH : Event_Log::MEDIUM,
			/* translators: 1: user login, 2: old roles, 3: new role. */
			sprintf( __( 'Role of %1$s changed from %2$s to %3$s.', 'guard25' ), $user ? $user->user_login : '#' . $user_id, implode( ', ', (array) $old_roles ), $role ),
			array(
				'context' => array(
					'target_user_id' => (int) $user_id,
					'old_roles'      => implode( ',', array_map( 'strval', (array) $old_roles ) ),
					'new_role'       => (string) $role,
				),
			)
		);
	}

	/**
	 * Password changed in the profile or by an administrator.
	 *
	 * @param int      $user_id  User ID.
	 * @param \WP_User $old_user User before the change.
	 * @return void
	 */
	public function profile_updated( $user_id, $old_user ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! $old_user instanceof \WP_User || $user->user_pass === $old_user->user_pass ) {
			return;
		}
		$this->log_password( $user );
	}

	/**
	 * Password reset with the emailed link.
	 *
	 * @param \WP_User $user User.
	 * @return void
	 */
	public function password_reset( $user ) {
		if ( $user instanceof \WP_User ) {
			$this->log_password( $user );
		}
	}

	/**
	 * Logs a password change.
	 *
	 * @param \WP_User $user User.
	 * @return void
	 */
	private function log_password( \WP_User $user ) {
		$by_self = get_current_user_id() === (int) $user->ID || 0 === get_current_user_id();
		$staff   = array_intersect( array( 'administrator', 'shop_manager', 'editor' ), (array) $user->roles );
		Event_Log::log(
			'password_changed',
			$staff ? Event_Log::MEDIUM : Event_Log::LOW,
			$by_self
				/* translators: %s: user login. */
				? sprintf( __( 'Password of %s changed.', 'guard25' ), $user->user_login )
				/* translators: %s: user login. */
				: sprintf( __( 'Password of %s changed by another user.', 'guard25' ), $user->user_login ),
			array(
				'user_id'  => (int) $user->ID,
				'username' => $user->user_login,
				'context'  => array(
					'changed_by' => get_current_user_id(),
					'roles'      => implode( ',', array_map( 'strval', (array) $user->roles ) ),
				),
			)
		);
	}

	/**
	 * A core setting changed.
	 *
	 * @param mixed  $old_value Old value.
	 * @param mixed  $value     New value.
	 * @param string $option    Option.
	 * @return void
	 */
	public function option_changed( $old_value, $value, $option ) {
		$risky = ( 'users_can_register' === $option && $value ) || ( 'default_role' === $option && ! in_array( $value, array( 'subscriber', 'customer' ), true ) );
		Event_Log::log(
			'core_option_changed',
			$risky ? Event_Log::CRITICAL : Event_Log::HIGH,
			/* translators: 1: option, 2: old value, 3: new value. */
			sprintf( __( 'WordPress setting %1$s changed from "%2$s" to "%3$s".', 'guard25' ), $option, is_scalar( $old_value ) ? (string) $old_value : '…', is_scalar( $value ) ? (string) $value : '…' ),
			array(
				'context' => array(
					'option' => $option,
					'old'    => is_scalar( $old_value ) ? $old_value : null,
					'new'    => is_scalar( $value ) ? $value : null,
				),
			)
		);
	}

	/**
	 * Remembers login addresses; a login from a new one is logged.
	 *
	 * @param string   $login User login.
	 * @param \WP_User $user  User.
	 * @return void
	 */
	public function login( $login, $user ) {
		$ip = Request::client_ip();
		if ( '' === $ip || ! $user instanceof \WP_User ) {
			return;
		}
		$known = get_user_meta( $user->ID, self::META_KNOWN_IPS, true );
		$known = is_array( $known ) ? $known : array();
		$hash  = substr( wp_hash( $ip, 'auth' ), 0, 16 );
		$new   = ! isset( $known[ $hash ] );
		$known = array( $hash => time() ) + $known;
		arsort( $known );
		update_user_meta( $user->ID, self::META_KNOWN_IPS, array_slice( $known, 0, 20, true ) );
		if ( $new && count( $known ) > 1 ) {
			$staff = array_intersect( array( 'administrator', 'shop_manager', 'editor' ), (array) $user->roles );
			Event_Log::log(
				'new_ip_login',
				$staff ? Event_Log::MEDIUM : Event_Log::LOW,
				/* translators: 1: user login, 2: IP address. */
				sprintf( __( '%1$s logged in from a new IP address: %2$s.', 'guard25' ), $user->user_login, $ip ),
				array(
					'user_id'  => (int) $user->ID,
					'username' => $user->user_login,
				)
			);
		}
	}
}
