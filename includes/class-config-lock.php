<?php
/**
 * Configuration lock. Off until it is switched on on the server with
 * WP-CLI (wp guard25 lock); only WP-CLI switches it off again
 * (wp guard25 lock --off).
 *
 * While locked, nobody can change guard25 from the browser, not even an
 * administrator (an attacker with a stolen administrator account is an
 * administrator too):
 * - guard25 settings, license and connection,
 * - deactivating, deleting, updating or replacing guard25,
 * - the plugin and theme file editors,
 * - "anyone can register" and the default role for new users.
 *
 * It unlocks only on the server with WP-CLI, for a limited time:
 * wp guard25 unlock --minutes=30 stores the end of the unlock signed with
 * the site's secret keys.
 * A tampered or missing unlock counts as locked. WP-CLI itself is never
 * locked: whoever runs it already controls the server.
 *
 * Every refused attempt is logged (critical) with old and new values, and
 * emailed with the notifications.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Configuration lock.
 */
final class Config_Lock {

	/**
	 * Option with a server-side (WP-CLI) unlock.
	 */
	const OPTION_UNLOCK = 'guard25_unlock';

	/**
	 * Option that switches the lock on (WP-CLI), signed with the site's secret keys.
	 */
	const OPTION_ENABLED = 'guard25_lock_enabled';

	/**
	 * Longest unlock from WP-CLI, in minutes.
	 */
	const MAX_MINUTES = 1440;

	/**
	 * Core settings that stay locked.
	 */
	const LOCKED_OPTIONS = array( 'users_can_register', 'default_role' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_filter( 'pre_update_option_' . Settings::OPTION, array( $this, 'guard_settings' ), 1, 3 );
		add_filter( 'pre_update_option_' . Cloud\Alert_Channels::OPTION, array( $this, 'guard_channels' ), 1, 2 );
		foreach ( self::LOCKED_OPTIONS as $option ) {
			add_filter( 'pre_update_option_' . $option, array( $this, 'guard_core_option' ), 1, 3 );
		}
		add_filter( 'pre_update_option_' . self::OPTION_ENABLED, array( $this, 'guard_lock_state' ), 1, 2 );
		add_filter( 'pre_update_option_' . self::OPTION_UNLOCK, array( $this, 'guard_lock_state' ), 1, 2 );
		add_action( 'deactivate_plugin', array( $this, 'guard_deactivate' ), 1 );
		add_action( 'delete_plugin', array( $this, 'guard_delete' ), 1 );
		add_filter( 'upgrader_pre_install', array( $this, 'guard_upgrade' ), 1, 2 );
		add_filter( 'upgrader_source_selection', array( $this, 'guard_replace' ), 1, 4 );
		add_filter( 'map_meta_cap', array( $this, 'guard_editors' ), 10, 2 );
		add_filter( 'plugin_action_links_' . plugin_basename( GUARD25_FILE ), array( $this, 'action_links' ), 99 );
		add_action( 'admin_notices', array( $this, 'notice' ) );
	}

	/**
	 * Whether changes from the browser are refused right now.
	 *
	 * @return bool
	 */
	public static function is_locked() {
		return self::is_enabled() && self::unlocked_until() <= time();
	}

	/**
	 * Whether the lock was switched on with WP-CLI. A tampered switch counts
	 * as switched on.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		$switch = get_option( self::OPTION_ENABLED );
		if ( false === $switch ) {
			return false;
		}
		return ! ( is_array( $switch ) && isset( $switch['on'], $switch['sig'] ) && ! $switch['on'] && hash_equals( self::sign_switch( false ), (string) $switch['sig'] ) );
	}

	/**
	 * Switches the lock on or off (WP-CLI only).
	 *
	 * @param bool $on On.
	 * @return true|\WP_Error
	 */
	public static function switch_from_server( $on ) {
		if ( ! Request::is_cli() ) {
			return new \WP_Error( 'guard25_lock', __( 'The configuration lock is switched on and off only on the server, with WP-CLI.', 'guard25' ) );
		}
		update_option(
			self::OPTION_ENABLED,
			array(
				'on'  => (bool) $on,
				'sig' => self::sign_switch( (bool) $on ),
			),
			false
		);
		delete_option( self::OPTION_UNLOCK );
		Event_Log::log(
			'lock_changed',
			$on ? Event_Log::MEDIUM : Event_Log::HIGH,
			$on ? __( 'Configuration lock switched on on the server.', 'guard25' ) : __( 'Configuration lock switched off on the server.', 'guard25' ),
			array( 'context' => array( 'action' => $on ? 'enable' : 'disable' ) )
		);
		return true;
	}

	/**
	 * Signature of the on/off switch.
	 *
	 * @param bool $on On.
	 * @return string
	 */
	private static function sign_switch( $on ) {
		return hash_hmac( 'sha256', 'guard25-lock|' . ( $on ? '1' : '0' ) . '|' . home_url(), wp_salt( 'auth' ) );
	}

	/**
	 * End of the current unlock (0 when locked).
	 *
	 * @return int
	 */
	public static function unlocked_until() {
		$local = get_option( self::OPTION_UNLOCK );
		if ( ! is_array( $local ) || ! isset( $local['until'], $local['sig'] ) || ! hash_equals( self::sign( (int) $local['until'] ), (string) $local['sig'] ) ) {
			return 0;
		}
		$until = (int) $local['until'];
		return $until > time() ? $until : 0;
	}

	/**
	 * Signature of a server-side unlock.
	 *
	 * @param int $until End of the unlock.
	 * @return string
	 */
	private static function sign( $until ) {
		return hash_hmac( 'sha256', 'guard25-unlock|' . (int) $until . '|' . home_url(), wp_salt( 'auth' ) );
	}

	/**
	 * Unlocks from the server (WP-CLI only).
	 *
	 * @param int $minutes Minutes, 1 to MAX_MINUTES.
	 * @return int|\WP_Error End of the unlock.
	 */
	public static function unlock_from_server( $minutes ) {
		if ( ! Request::is_cli() ) {
			return new \WP_Error( 'guard25_lock', __( 'Unlock only works on the server, with WP-CLI.', 'guard25' ) );
		}
		if ( ! self::is_enabled() ) {
			return new \WP_Error( 'guard25_lock', __( 'The configuration lock is off. Switch it on with: wp guard25 lock', 'guard25' ) );
		}
		$minutes = min( self::MAX_MINUTES, max( 1, (int) $minutes ) );
		$until   = time() + $minutes * MINUTE_IN_SECONDS;
		update_option(
			self::OPTION_UNLOCK,
			array(
				'until' => $until,
				'sig'   => self::sign( $until ),
			),
			false
		);
		Event_Log::log(
			'lock_changed',
			Event_Log::HIGH,
			/* translators: %d: minutes. */
			sprintf( __( 'Configuration unlocked on the server for %d minutes.', 'guard25' ), $minutes ),
			array(
				'context' => array(
					'action'  => 'unlock',
					'minutes' => $minutes,
				),
			)
		);
		return $until;
	}

	/**
	 * Locks again from the server.
	 *
	 * @return void
	 */
	public static function lock_from_server() {
		delete_option( self::OPTION_UNLOCK );
		Event_Log::log( 'lock_changed', Event_Log::MEDIUM, __( 'Configuration locked on the server.', 'guard25' ), array( 'context' => array( 'action' => 'lock' ) ) );
	}

	/**
	 * Whether this request must respect the lock.
	 *
	 * @return bool
	 */
	private static function applies() {
		return self::is_locked() && ! Request::is_cli();
	}

	/**
	 * Logs a refused attempt.
	 *
	 * @param string $what    What was attempted.
	 * @param array  $context Old and new values ("changes"), or for guard25
	 *                        itself "lifecycle" (deactivate, delete, update,
	 *                        replace) and "extension".
	 * @return void
	 */
	private static function refused( $what, array $context = array() ) {
		Event_Log::log(
			'lock_blocked',
			Event_Log::CRITICAL,
			/* translators: %s: what was attempted. */
			sprintf( __( 'Refused while the configuration is locked: %s.', 'guard25' ), $what ),
			array( 'context' => $context )
		);
	}

	/**
	 * Context of a refused change to guard25 itself.
	 *
	 * @param string $action deactivate, delete, update or replace.
	 * @param string $plugin Plugin file; empty: guard25.
	 * @return array<string, string>
	 */
	private static function lifecycle( $action, $plugin = '' ) {
		return array(
			'lifecycle' => $action,
			'extension' => dirname( '' !== $plugin ? $plugin : plugin_basename( GUARD25_FILE ) ),
		);
	}

	/**
	 * Whether a plugin file is guard25.
	 *
	 * @param mixed $plugin Plugin file, relative to the plugins folder.
	 * @return bool
	 */
	private static function own( $plugin ) {
		return plugin_basename( GUARD25_FILE ) === $plugin;
	}

	/**
	 * Message for refused changes.
	 *
	 * @return string
	 */
	public static function message() {
		return __( 'LOCKED. guard25\'s configuration lock is on: security settings, guard25 itself and the file editors cannot be changed from the browser, not even by an administrator. Unlock on the server with: wp guard25 unlock --minutes=30', 'guard25' );
	}

	/**
	 * Keeps guard25's settings.
	 *
	 * @param mixed  $value     New value.
	 * @param mixed  $old_value Old value.
	 * @param string $option    Option.
	 * @return mixed
	 */
	public function guard_settings( $value, $old_value, $option ) {
		if ( ! self::applies() || $value === $old_value ) {
			return $value;
		}
		$changes = array();
		$old     = is_array( $old_value ) ? $old_value : array();
		foreach ( (array) $value as $key => $new ) {
			if ( ! array_key_exists( $key, $old ) || $old[ $key ] !== $new ) {
				$changes[ $key ] = array(
					'old' => array_key_exists( $key, $old ) ? $old[ $key ] : null,
					'new' => $new,
				);
			}
		}
		if ( ! $changes ) {
			return $old_value;
		}
		/* translators: %s: setting keys. */
		self::refused( sprintf( __( 'change guard25 settings (%s)', 'guard25' ), implode( ', ', array_keys( $changes ) ) ), array( 'changes' => $changes ) );
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( Settings::OPTION, 'guard25_locked', self::message() );
		}
		return $old_value;
	}

	/**
	 * Keeps the alert channels. Only which channels would have changed is
	 * logged, never an address or the secret.
	 *
	 * @param mixed $value     New value.
	 * @param mixed $old_value Old value.
	 * @return mixed
	 */
	public function guard_channels( $value, $old_value ) {
		if ( ! self::applies() || $value === $old_value ) {
			return $value;
		}
		$old     = is_array( $old_value ) ? $old_value : array();
		$changed = array();
		foreach ( (array) $value as $key => $new ) {
			if ( ( $old[ $key ] ?? '' ) !== $new ) {
				$changed[] = (string) $key;
			}
		}
		if ( ! $changed ) {
			return $old_value;
		}
		/* translators: %s: channel types. */
		self::refused( sprintf( __( 'change the alert channels (%s)', 'guard25' ), implode( ', ', $changed ) ), array( 'channels' => $changed ) );
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( Settings::OPTION, 'guard25_locked_channels', self::message() );
		}
		return $old_value;
	}

	/**
	 * Keeps the registration settings.
	 *
	 * @param mixed  $value     New value.
	 * @param mixed  $old_value Old value.
	 * @param string $option    Option.
	 * @return mixed
	 */
	public function guard_core_option( $value, $old_value, $option ) {
		if ( ! self::applies() || (string) $value === (string) $old_value ) {
			return $value;
		}
		self::refused(
			/* translators: %s: option name. */
			sprintf( __( 'change the WordPress setting %s', 'guard25' ), $option ),
			array(
				'changes' => array(
					$option => array(
						'old' => $old_value,
						'new' => $value,
					),
				),
				'core'    => true,
			)
		);
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( 'general', 'guard25_locked', self::message() );
		}
		return $old_value;
	}

	/**
	 * Stops guard25 from being deactivated.
	 *
	 * @param string $plugin Plugin file.
	 * @return void
	 */
	public function guard_deactivate( $plugin ) {
		if ( self::applies() && self::own( $plugin ) ) {
			self::refused( __( 'deactivate guard25', 'guard25' ), self::lifecycle( 'deactivate', $plugin ) );
			wp_die( esc_html( self::message() ), esc_html__( 'guard25 is locked', 'guard25' ), array( 'response' => 403 ) );
		}
	}

	/**
	 * Stops guard25 from being deleted.
	 *
	 * @param string $plugin Plugin file.
	 * @return void
	 */
	public function guard_delete( $plugin ) {
		if ( self::applies() && self::own( $plugin ) ) {
			self::refused( __( 'delete guard25', 'guard25' ), self::lifecycle( 'delete', $plugin ) );
			wp_die( esc_html( self::message() ), esc_html__( 'guard25 is locked', 'guard25' ), array( 'response' => 403 ) );
		}
	}

	/**
	 * Stops guard25 from being updated from the browser.
	 *
	 * @param bool|\WP_Error $response   Result so far.
	 * @param array          $hook_extra Details.
	 * @return bool|\WP_Error
	 */
	public function guard_upgrade( $response, $hook_extra ) {
		if ( self::applies() && isset( $hook_extra['plugin'] ) && self::own( $hook_extra['plugin'] ) ) {
			self::refused( __( 'update guard25', 'guard25' ), self::lifecycle( 'update', $hook_extra['plugin'] ) );
			return new \WP_Error( 'guard25_locked', self::message() );
		}
		return $response;
	}

	/**
	 * Stops an uploaded zip from replacing guard25.
	 *
	 * @param string|\WP_Error $source        Unpacked folder.
	 * @param string           $remote_source Download folder.
	 * @param \WP_Upgrader     $upgrader      Upgrader.
	 * @param array            $hook_extra    Details.
	 * @return string|\WP_Error
	 */
	public function guard_replace( $source, $remote_source, $upgrader = null, $hook_extra = array() ) {
		if ( ! self::applies() || is_wp_error( $source ) ) {
			return $source;
		}
		$own = array( dirname( plugin_basename( GUARD25_FILE ) ), dirname( plugin_basename( GUARD25_FILE ) ) );
		if ( in_array( basename( untrailingslashit( (string) $source ) ), $own, true ) || ( is_array( $hook_extra ) && isset( $hook_extra['plugin'] ) && self::own( $hook_extra['plugin'] ) ) ) {
			self::refused( __( 'replace guard25 with an uploaded copy', 'guard25' ), self::lifecycle( 'replace' ) );
			return new \WP_Error( 'guard25_locked', self::message() );
		}
		return $source;
	}

	/**
	 * Switches the plugin and theme file editors off.
	 *
	 * @param string[] $caps Primitive capabilities.
	 * @param string   $cap  Capability asked for.
	 * @return string[]
	 */
	public function guard_editors( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) && self::applies() ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	/**
	 * The lock's own state changes only on the server (WP-CLI).
	 *
	 * @param mixed $value     New value.
	 * @param mixed $old_value Old value.
	 * @return mixed
	 */
	public function guard_lock_state( $value, $old_value ) {
		if ( Request::is_cli() || ! self::is_enabled() ) {
			return $value;
		}
		self::refused( __( 'change the configuration lock', 'guard25' ) );
		return $old_value;
	}

	/**
	 * Replaces Deactivate and Delete on the Plugins screen with a lock label.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public function action_links( $links ) {
		if ( ! self::is_locked() ) {
			return $links;
		}
		unset( $links['deactivate'], $links['delete'] );
		$links['guard25_locked'] = '<span title="' . esc_attr( self::message() ) . '">🔒 ' . esc_html__( 'Locked', 'guard25' ) . '</span>';
		return $links;
	}

	/**
	 * Lock banner on guard25 screens and the Plugins screen.
	 *
	 * @return void
	 */
	public function notice() {
		if ( ! self::is_enabled() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$screen = get_current_screen();
		if ( ! $screen || ( false === strpos( (string) $screen->id, 'guard25' ) && 'plugins' !== $screen->id && 'options-general' !== $screen->id ) ) {
			return;
		}
		$until = self::unlocked_until();
		if ( $until ) {
			printf(
				'<div class="notice notice-warning"><p><strong>%1$s</strong> %2$s</p></div>',
				esc_html__( 'UNLOCKED.', 'guard25' ),
				/* translators: %s: date and time. */
				esc_html( sprintf( __( 'guard25\'s configuration can be changed from the browser until %s. It locks again by itself.', 'guard25' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $until ) ) )
			);
			return;
		}
		printf( '<div class="notice notice-info"><p>🔒 %s</p></div>', esc_html( self::message() ) );
	}
}
