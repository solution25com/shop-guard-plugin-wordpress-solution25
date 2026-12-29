<?php
/**
 * Firewall before WordPress: installs, updates and removes the early
 * firewall (firewall/guard25-firewall.php).
 *
 * How it is switched on depends on the server:
 * - PHP-FPM / CGI (nginx, most hosting): a block in the site's .user.ini sets
 *   auto_prepend_file. PHP reads .user.ini every few minutes (user_ini.cache_ttl,
 *   300 seconds by default), so it starts working within 5 minutes.
 * - Apache with mod_php or LiteSpeed: a php_value line in .htaccess, at once.
 *
 * auto_prepend_file points to a small loader in the site root
 * (guard25-waf.php) that includes the firewall only if guard25 is still
 * there, so removing the plugin by hand never breaks the site.
 *
 * @package guard25
 */

namespace guard25;

use guard25\Cloud\Cloud;
use guard25\Cloud\Virtual_Patches;

defined( 'ABSPATH' ) || exit;

/**
 * Early firewall manager.
 */
final class Firewall {

	const OPTION = 'guard25_firewall';
	const LOADER = 'guard25-waf.php';
	const BEGIN  = '; BEGIN guard25 firewall';
	const END    = '; END guard25 firewall';
	const HT_BEGIN = '# BEGIN guard25 firewall';
	const HT_END   = '# END guard25 firewall';

	const RETIRE_FLOOR = HOUR_IN_SECONDS;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( 'guard25_ip_blocks_changed', array( self::class, 'refresh' ) );
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'refresh' ) );
		add_action( 'admin_init', array( self::class, 'import_log' ) );
		add_action( 'admin_init', array( self::class, 'maybe_retire' ) );
		add_action( Plugin::CRON_CLEANUP, array( self::class, 'refresh' ) );
		add_action( Cloud::CRON, array( self::class, 'import_log' ), 5 );
	}

	/**
	 * Folder with the config and the log.
	 *
	 * @return string
	 */
	public static function data_dir() {
		return wp_normalize_path( WP_CONTENT_DIR ) . '/guard25';
	}

	/**
	 * Config file the firewall reads.
	 *
	 * @return string
	 */
	public static function config_file() {
		return self::data_dir() . '/firewall-config.php';
	}

	/**
	 * Loader in the site root.
	 *
	 * @return string
	 */
	public static function loader_file() {
		return trailingslashit( wp_normalize_path( ABSPATH ) ) . self::LOADER;
	}

	/**
	 * The firewall script inside guard25, by the WordPress path (works with symlinked plugins).
	 *
	 * @return string
	 */
	public static function script_file() {
		return wp_normalize_path( WP_PLUGIN_DIR ) . '/' . dirname( plugin_basename( GUARD25_FILE ) ) . '/firewall/guard25-firewall.php';
	}

	/**
	 * Whether it was switched on here.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		$state = get_option( self::OPTION );
		return is_array( $state ) && ! empty( $state['enabled'] );
	}

	/**
	 * Whether the firewall ran before WordPress in this request.
	 *
	 * @return bool
	 */
	public static function is_active() {
		return defined( 'GUARD25_FIREWALL_EARLY' ) && GUARD25_FIREWALL_EARLY;
	}

	/**
	 * How the server runs PHP: user_ini, htaccess or unsupported.
	 *
	 * @return string
	 */
	public static function method() {
		$sapi = PHP_SAPI;
		if ( in_array( $sapi, array( 'apache2handler', 'litespeed' ), true ) ) {
			return 'htaccess';
		}
		if ( in_array( $sapi, array( 'fpm-fcgi', 'cgi-fcgi', 'cgi' ), true ) ) {
			return 'user_ini';
		}
		$state = get_option( self::OPTION );
		// WP-CLI cannot tell: use what the web server chose before.
		return is_array( $state ) && ! empty( $state['method'] ) ? (string) $state['method'] : 'unsupported';
	}

	/**
	 * Status for the screens.
	 *
	 * @return array{state: string, label: string, detail: string}
	 */
	public static function status() {
		$prepend = (string) ini_get( 'auto_prepend_file' );
		if ( ! self::is_enabled() && '' !== self::retire_failure() ) {
			$error = self::retire_error( self::retire_failure() );
			return array(
				'state'  => 'removing',
				'label'  => __( 'Switching off not finished', 'guard25' ),
				'detail' => $error->get_error_message(),
			);
		}
		if ( self::is_active() ) {
			return array(
				'state'  => 'active',
				'label'  => __( 'Active', 'guard25' ),
				'detail' => __( 'Blocked addresses are stopped before WordPress loads.', 'guard25' ),
			);
		}
		if ( '' !== $prepend && false === strpos( $prepend, 'guard25' ) ) {
			return array(
				'state'  => 'conflict',
				'label'  => __( 'Another firewall is in the way', 'guard25' ),
				/* translators: %s: file path. */
				'detail' => sprintf( __( 'PHP already runs %s before every request (auto_prepend_file). Only one file can do that. Switch the other firewall\'s "optimize" or "extended protection" mode off first.', 'guard25' ), $prepend ),
			);
		}
		if ( self::is_enabled() ) {
			return array(
				'state'  => 'pending',
				'label'  => __( 'Starting', 'guard25' ),
				'detail' => 'user_ini' === self::method()
					? __( 'Installed. PHP reads .user.ini every few minutes, so the firewall starts within 5 minutes. Reload this page then.', 'guard25' )
					: __( 'Installed, but this request did not run through it yet. Reload this page. If it stays like this, your host does not allow auto_prepend_file in .htaccess.', 'guard25' ),
			);
		}
		return array(
			'state'  => 'off',
			'label'  => __( 'Off', 'guard25' ),
			'detail' => __( 'Blocked addresses are stopped by WordPress, after it loaded. Switch the firewall on to stop them earlier.', 'guard25' ),
		);
	}

	/**
	 * Switches the firewall on.
	 *
	 * @param string $method user_ini or htaccess; empty to detect (WP-CLI cannot detect the web server's PHP).
	 * @return true|\WP_Error
	 */
	public static function enable( $method = '' ) {
		$method = in_array( $method, array( 'user_ini', 'htaccess' ), true ) ? $method : self::method();
		if ( 'unsupported' === $method ) {
			/* translators: %s: PHP SAPI name. */
			return new \WP_Error( 'guard25_firewall_server', sprintf( __( 'This server runs PHP as "%s", where guard25 cannot install a firewall before WordPress. Login protection keeps working inside WordPress.', 'guard25' ), PHP_SAPI ) );
		}
		$prepend = (string) ini_get( 'auto_prepend_file' );
		if ( '' !== $prepend && false === strpos( $prepend, 'guard25' ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			/* translators: %s: file path. */
			return new \WP_Error( 'guard25_firewall_conflict', sprintf( __( 'PHP already runs %s before every request. Switch that firewall\'s early mode off first.', 'guard25' ), $prepend ) );
		}
		$written = self::write_config() && self::write_loader() && self::write_server_config( $method );
		if ( ! $written ) {
			self::save_retiring(
				array(
					'method'      => $method,
					'clean_since' => 0,
				)
			);
			self::retire();
			return new \WP_Error( 'guard25_firewall_write', __( 'guard25 could not write its files in the site folder (guard25-waf.php, .user.ini or .htaccess, wp-content/guard25). Check the file permissions or ask your host.', 'guard25' ) );
		}
		update_option(
			self::OPTION,
			array(
				'enabled' => true,
				'method'  => $method,
				'at'      => time(),
			),
			false
		);
		Event_Log::log( 'firewall_changed', Event_Log::MEDIUM, __( 'Firewall before WordPress switched on.', 'guard25' ) );
		return true;
	}

	/**
	 * @param bool $log
	 * @return true|\WP_Error
	 */
	public static function disable( $log = true ) {
		$was   = self::is_enabled();
		$state = get_option( self::OPTION );
		self::save_retiring(
			array(
				'method'      => is_array( $state ) && ! empty( $state['method'] ) ? (string) $state['method'] : '',
				'clean_since' => is_array( $state ) && empty( $state['enabled'] ) ? (int) ( $state['clean_since'] ?? 0 ) : 0,
			)
		);
		$result = self::retire();
		if ( $log && $was ) {
			Event_Log::log( 'firewall_changed', Event_Log::HIGH, __( 'Firewall before WordPress switched off.', 'guard25' ) );
		}
		if ( $log && is_wp_error( $result ) ) {
			Event_Log::log( 'firewall_changed', Event_Log::HIGH, $result->get_error_message() );
		}
		return $result;
	}

	/**
	 * @return void
	 */
	public static function refresh() {
		if ( ! self::is_enabled() ) {
			self::maybe_retire();
			return;
		}
		self::write_config();
		if ( ! file_exists( self::loader_file() ) || false === strpos( (string) file_get_contents( self::loader_file() ), self::script_file() ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file of our own.
			self::write_loader();
		}
		$method = self::method();
		if ( 'unsupported' !== $method && ! self::server_config_present( $method ) ) {
			self::write_server_config( $method );
		}
	}

	/**
	 * @return void
	 */
	public static function maybe_retire() {
		if ( self::is_enabled() ) {
			return;
		}
		$loader = self::loader_file();
		if ( self::is_retiring() && 'loader' !== self::retire_failure() && file_exists( $loader ) && ! self::stub_present() ) {
			delete_option( self::OPTION );
			return;
		}
		if ( self::is_retiring() || self::stub_present() ) {
			self::retire();
		}
	}

	/**
	 * @return true|\WP_Error
	 */
	public static function uninstall() {
		if ( ! self::is_retiring() && ! self::is_enabled() && ! file_exists( self::loader_file() ) && ! self::server_config_present( 'user_ini' ) && ! self::server_config_present( 'htaccess' ) ) {
			self::remove_data_files();
			return true;
		}
		if ( ! self::is_retiring() ) {
			$state = get_option( self::OPTION );
			self::save_retiring(
				array(
					'method'      => is_array( $state ) && ! empty( $state['method'] ) ? (string) $state['method'] : '',
					'clean_since' => 0,
				)
			);
		}
		return self::retire();
	}

	/**
	 * @return true|\WP_Error
	 */
	public static function retire() {
		$loader  = self::loader_file();
		$present = file_exists( $loader );
		$stubbed = ! $present || self::stub() === (string) file_get_contents( $loader ) || self::write_stub(); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file of our own.
		$clean   = self::remove_server_config();
		self::remove_data_files();

		$state = get_option( self::OPTION );
		$state = is_array( $state ) ? $state : array();
		$since = $clean ? ( ! empty( $state['clean_since'] ) ? (int) $state['clean_since'] : time() ) : 0;
		$error = '';
		if ( ! $stubbed ) {
			$error = 'loader';
		} elseif ( ! $clean ) {
			$error = 'server_config';
		}

		if ( '' === $error && ( ! $present || ( time() - $since >= self::retention() && ! self::referenced_here() ) ) ) {
			if ( $present ) {
				wp_delete_file( $loader );
			}
			if ( ! file_exists( $loader ) ) {
				delete_option( self::OPTION );
				return true;
			}
		}

		self::save_retiring(
			array(
				'method'      => (string) ( $state['method'] ?? '' ),
				'clean_since' => $since,
				'error'       => $error,
				'tried'       => time(),
			)
		);
		return '' === $error ? true : self::retire_error( $error );
	}

	/**
	 * @return bool
	 */
	public static function is_retiring() {
		$state = get_option( self::OPTION );
		return is_array( $state ) && empty( $state['enabled'] ) && ! empty( $state['retiring'] );
	}

	/**
	 * @return string
	 */
	public static function retire_failure() {
		$state = get_option( self::OPTION );
		return is_array( $state ) && empty( $state['enabled'] ) && ! empty( $state['retiring'] ) ? (string) ( $state['error'] ?? '' ) : '';
	}

	/**
	 * @return int
	 */
	public static function retention() {
		$ttl       = (int) ini_get( 'user_ini.cache_ttl' );
		$retention = max( 2 * ( $ttl > 0 ? $ttl : 300 ), self::RETIRE_FLOOR );
		return 'cli' === PHP_SAPI ? max( $retention, DAY_IN_SECONDS ) : $retention;
	}

	/**
	 * @return string
	 */
	public static function stub() {
		return "<?php\nreturn;\n";
	}

	/**
	 * @param string $content
	 * @return bool
	 */
	private static function is_stub( $content ) {
		if ( self::stub() === $content ) {
			return true;
		}
		return false === strpos( $content, 'include' ) && false !== strpos( $content, 'guard25 firewall is off' );
	}

	/**
	 * @return bool
	 */
	private static function stub_present() {
		$loader = self::loader_file();
		return file_exists( $loader ) && self::is_stub( (string) file_get_contents( $loader ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file of our own.
	}

	/**
	 * @return bool
	 */
	private static function referenced_here() {
		$prepend = (string) ini_get( 'auto_prepend_file' );
		return '' !== $prepend && false !== strpos( wp_normalize_path( $prepend ), self::LOADER );
	}

	/**
	 * @param array<string, mixed> $fields
	 * @return void
	 */
	private static function save_retiring( array $fields ) {
		update_option(
			self::OPTION,
			array(
				'enabled'  => false,
				'retiring' => true,
			) + $fields + array(
				'method'      => '',
				'clean_since' => 0,
				'error'       => '',
				'tried'       => 0,
			),
			false
		);
	}

	/**
	 * @param string $error
	 * @return \WP_Error
	 */
	private static function retire_error( $error ) {
		if ( 'loader' === $error ) {
			/* translators: %s: file name. */
			return new \WP_Error( 'guard25_firewall_loader', sprintf( __( 'guard25 could not replace %s in the site folder with an empty file, so it left the file as it is. Check the file permissions; guard25 tries again later.', 'guard25' ), self::LOADER ) );
		}
		/* translators: %s: file name. */
		return new \WP_Error( 'guard25_firewall_server_config', sprintf( __( 'guard25 could not remove the firewall setting (auto_prepend_file) from .user.ini or .htaccess in the site folder, so it keeps %s in place as an empty file. Check the file permissions or remove the setting by hand; guard25 tries again later.', 'guard25' ), self::LOADER ) );
	}

	/**
	 * @return bool
	 */
	private static function remove_server_config() {
		$root  = trailingslashit( wp_normalize_path( ABSPATH ) );
		$clean = true;
		foreach ( array( $root . '.user.ini' => array( self::BEGIN, self::END ), $root . '.htaccess' => array( self::HT_BEGIN, self::HT_END ) ) as $file => $markers ) {
			self::remove_block( $file, $markers[0], $markers[1] );
			clearstatcache( true, $file );
			if ( ! file_exists( $file ) ) {
				continue;
			}
			$content = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			if ( false === $content || false !== strpos( $content, $markers[0] ) || false !== strpos( $content, self::LOADER ) ) {
				$clean = false;
			}
		}
		return $clean;
	}

	/**
	 * @return void
	 */
	private static function remove_data_files() {
		foreach ( array( self::config_file(), self::data_dir() . '/firewall-log.php', self::data_dir() . '/index.php' ) as $file ) {
			if ( file_exists( $file ) ) {
				wp_delete_file( $file );
			}
		}
		if ( is_dir( self::data_dir() ) && 2 === count( (array) scandir( self::data_dir() ) ) ) {
			@rmdir( self::data_dir() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Empty folder of our own.
		}
	}

	/**
	 * Writes the config: blocked addresses, the feed and how to read the visitor's address.
	 *
	 * @return bool
	 */
	public static function write_config() {
		global $wpdb;
		if ( ! wp_mkdir_p( self::data_dir() ) ) {
			return false;
		}
		if ( ! file_exists( self::data_dir() . '/index.php' ) ) {
			file_put_contents( self::data_dir() . '/index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Before WordPress: plain files.
		}

		$blocked = array();
		if ( ! IP_Blocker::is_disabled() ) {
			$table = IP_Blocker::table();
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT ip, blocked_until_gmt, is_permanent FROM {$table} WHERE blocked_until_gmt IS NOT NULL AND blocked_until_gmt > %s LIMIT 50000", gmdate( 'Y-m-d H:i:s' ) ) );
			foreach ( (array) $rows as $row ) {
				$blocked[ (string) $row->ip ] = (int) $row->is_permanent ? 0 : (int) strtotime( $row->blocked_until_gmt . ' UTC' );
			}
		}
		// The IP reputation feed: single addresses for a quick lookup, networks apart.
		$feed      = IP_Blocker::is_disabled() ? array() : Cloud::ip_feed();
		$feed_nets = array();
		foreach ( array_keys( $feed ) as $entry ) {
			if ( false !== strpos( (string) $entry, '/' ) ) {
				$feed_nets[] = (string) $entry;
				unset( $feed[ $entry ] );
			}
		}
		$uploads = wp_get_upload_dir();
		$real    = realpath( $uploads['basedir'] );
		$config  = array(
			'v'               => 2,
			'scope'           => (string) Settings::get( 'block_scope' ),
			'ip_source'       => (string) Settings::get( 'ip_source' ),
			'trusted_proxies' => array_values( (array) Settings::get( 'trusted_proxies' ) ),
			'allowlist'       => array_values( (array) Settings::get( 'allowlist' ) ),
			'blocked'         => $blocked,
			'feed'            => $feed,
			'feed_nets'       => $feed_nets,
			'vpatches'        => Virtual_Patches::for_firewall(),
			'rules'           => true,
			'uploads'         => false === $real ? '' : trailingslashit( wp_normalize_path( $real ) ),
			'written'         => time(),
		);
		$php  = "<?php\n// guard25 firewall config. Written by guard25; changes here are overwritten.\nreturn " . var_export( $config, true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes a PHP config file.
		$tmp  = self::config_file() . '.' . wp_generate_password( 8, false ) . '.tmp';
		$done = false !== file_put_contents( $tmp, $php, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Read before WordPress.
		if ( $done ) {
			$done = rename( $tmp, self::config_file() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replace.
			if ( function_exists( 'opcache_invalidate' ) ) {
				opcache_invalidate( self::config_file(), true );
			}
		}
		if ( file_exists( $tmp ) ) {
			wp_delete_file( $tmp );
		}
		return $done;
	}

	/**
	 * @return bool
	 */
	private static function write_stub() {
		$loader = self::loader_file();
		$tmp    = $loader . '.' . wp_generate_password( 8, false ) . '.tmp';
		$done   = false !== @file_put_contents( $tmp, self::stub(), LOCK_EX ) && @rename( $tmp, $loader ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replace of a file run before WordPress.
		if ( file_exists( $tmp ) ) {
			wp_delete_file( $tmp );
		}
		clearstatcache( true, $loader );
		if ( $done && function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $loader, true );
		}
		return $done && self::stub() === @file_get_contents( $loader ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Verifies the replacement.
	}

	/**
	 * Writes the loader in the site root.
	 *
	 * @return bool
	 */
	private static function write_loader() {
		$script = self::script_file();
		$php    = "<?php\n"
			. "/*\n * guard25 firewall loader. guard25 created this file to run its firewall before\n * WordPress loads, and removes it when the firewall is switched off.\n */\n"
			. 'if ( file_exists( ' . var_export( $script, true ) . " ) ) {\n" // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes PHP code.
			. "\tdefine( 'GUARD25_FIREWALL_CONFIG', " . var_export( self::config_file(), true ) . " );\n" // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes PHP code.
			. "\tinclude_once " . var_export( $script, true ) . ";\n" // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes PHP code.
			. "}\n";
		return false !== file_put_contents( self::loader_file(), $php, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Runs before WordPress.
	}

	/**
	 * Adds the auto_prepend_file setting for the server.
	 *
	 * @param string $method user_ini or htaccess.
	 * @return bool
	 */
	private static function write_server_config( $method ) {
		$root   = trailingslashit( wp_normalize_path( ABSPATH ) );
		$loader = self::loader_file();
		if ( 'user_ini' === $method ) {
			return self::add_block( $root . '.user.ini', self::BEGIN, self::END, "auto_prepend_file = '" . str_replace( "'", '', $loader ) . "'" );
		}
		$line = "php_value auto_prepend_file '" . str_replace( "'", '', $loader ) . "'";
		return self::add_block(
			$root . '.htaccess',
			self::HT_BEGIN,
			self::HT_END,
			"<IfModule mod_php.c>\n{$line}\n</IfModule>\n<IfModule mod_php7.c>\n{$line}\n</IfModule>\n<IfModule lsapi_module>\n{$line}\n</IfModule>",
			true
		);
	}

	/**
	 * Whether our server setting is in place.
	 *
	 * @param string $method user_ini or htaccess.
	 * @return bool
	 */
	private static function server_config_present( $method ) {
		$root = trailingslashit( wp_normalize_path( ABSPATH ) );
		$file = 'user_ini' === $method ? $root . '.user.ini' : $root . '.htaccess';
		return file_exists( $file ) && false !== strpos( (string) file_get_contents( $file ), 'user_ini' === $method ? self::BEGIN : self::HT_BEGIN ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Adds or replaces a marked block in a file.
	 *
	 * @param string $file    File.
	 * @param string $begin   Start marker.
	 * @param string $end     End marker.
	 * @param string $content Block content.
	 * @param bool   $prepend Put the block first (htaccess).
	 * @return bool
	 */
	private static function add_block( $file, $begin, $end, $content, $prepend = false ) {
		$existing = file_exists( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		$existing = self::strip_block( $existing, $begin, $end );
		$block    = $begin . "\n" . $content . "\n" . $end . "\n";
		$new      = $prepend ? $block . $existing : rtrim( $existing ) . ( '' === trim( $existing ) ? '' : "\n\n" ) . $block;
		return false !== file_put_contents( $file, $new, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Server config file.
	}

	/**
	 * @param string $file
	 * @param string $begin
	 * @param string $end
	 * @return bool
	 */
	private static function remove_block( $file, $begin, $end ) {
		if ( ! file_exists( $file ) ) {
			return true;
		}
		$content = @file_get_contents( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( false === $content ) {
			return false;
		}
		if ( false === strpos( $content, $begin ) ) {
			return true;
		}
		$rest = self::strip_block( $content, $begin, $end );
		if ( '' === trim( $rest ) && '.user.ini' === basename( $file ) ) {
			wp_delete_file( $file );
			clearstatcache( true, $file );
			if ( ! file_exists( $file ) ) {
				return true;
			}
		}
		return false !== @file_put_contents( $file, $rest, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Server config file.
	}

	/**
	 * Text without the marked block.
	 *
	 * @param string $content Text.
	 * @param string $begin   Start marker.
	 * @param string $end     End marker.
	 * @return string
	 */
	private static function strip_block( $content, $begin, $end ) {
		return (string) preg_replace( '/\n*' . preg_quote( $begin, '/' ) . '.*?' . preg_quote( $end, '/' ) . "\n?/s", "\n", $content );
	}

	/**
	 * Adds a line to the firewall log, as the firewall before WordPress does.
	 * Used by the virtual patches while guard25 loads, before the database
	 * log can be written.
	 *
	 * @param array<string, string> $fields Fields of the line (r: reason, and its details).
	 * @return void
	 */
	public static function record( array $fields ) {
		$dir = self::data_dir();
		$log = $dir . '/firewall-log.php';
		if ( ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) || ( file_exists( $log ) && filesize( $log ) >= 1048576 ) ) {
			return;
		}
		$line = wp_json_encode(
			$fields + array(
				't'  => time(),
				'ip' => Request::client_ip(),
				'u'  => isset( $_SERVER['REQUEST_URI'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), 0, 200 ) : '',
				'a'  => substr( Request::user_agent(), 0, 150 ),
			)
		);
		if ( ! file_exists( $log ) ) {
			@file_put_contents( $log, "<?php exit; ?>\n", LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Shared with the firewall before WordPress.
		}
		@file_put_contents( $log, $line . "\n", FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Shared with the firewall before WordPress.
	}

	/**
	 * Copies the firewall's blocks into the activity log, one entry per address.
	 *
	 * @return int Requests imported.
	 */
	public static function import_log() {
		$log = self::data_dir() . '/firewall-log.php';
		if ( ! file_exists( $log ) || filesize( $log ) < 20 ) {
			return 0;
		}
		$handle = fopen( $log, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Shared with the firewall, locked.
		if ( ! $handle || ! flock( $handle, LOCK_EX ) ) {
			return 0;
		}
		$lines = explode( "\n", (string) stream_get_contents( $handle ) );
		ftruncate( $handle, 0 );
		rewind( $handle );
		fwrite( $handle, "<?php exit; ?>\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- See above.
		flock( $handle, LOCK_UN );
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- See above.

		$by_ip    = array();
		$patches  = array();
		$failures = array();
		foreach ( $lines as $line ) {
			$entry = json_decode( $line, true );
			if ( ! is_array( $entry ) ) {
				continue;
			}
			$reason = (string) ( $entry['r'] ?? '' );
			if ( 'vpatch_error' === $reason && ! empty( $entry['p'] ) ) {
				$failures[ sanitize_text_field( (string) $entry['p'] ) ] = true;
				continue;
			}
			if ( 'vpatch' === $reason && ! empty( $entry['p'] ) ) {
				$ip  = Request::normalize( (string) ( $entry['ip'] ?? '' ) );
				$key = $ip . '|' . sanitize_text_field( (string) $entry['p'] );
				if ( ! isset( $patches[ $key ] ) ) {
					$patches[ $key ] = array(
						'ip'     => $ip,
						'patch'  => sanitize_text_field( (string) $entry['p'] ),
						'method' => sanitize_text_field( (string) ( $entry['m'] ?? '' ) ),
						'path'   => sanitize_text_field( (string) ( $entry['pa'] ?? '' ) ),
						'n'      => 0,
					);
				}
				++$patches[ $key ]['n'];
				continue;
			}
			if ( empty( $entry['ip'] ) ) {
				continue;
			}
			$ip = Request::normalize( (string) $entry['ip'] );
			if ( '' === $ip ) {
				continue;
			}
			if ( ! isset( $by_ip[ $ip ] ) ) {
				$by_ip[ $ip ] = array(
					'n'       => 0,
					'reasons' => array(),
					'uri'     => sanitize_text_field( (string) ( $entry['u'] ?? '' ) ),
					'ua'      => sanitize_text_field( (string) ( $entry['a'] ?? '' ) ),
				);
			}
			++$by_ip[ $ip ]['n'];
			$by_ip[ $ip ]['reasons'][ sanitize_key( (string) ( $entry['r'] ?? '' ) ) ] = true;
		}
		$labels = array(
			'blocked'     => __( 'blocked address', 'guard25' ),
			'feed'        => __( 'known attacker (IP reputation feed)', 'guard25' ),
			'uploads_php' => __( 'PHP in uploads', 'guard25' ),
			'traversal'   => __( 'path traversal', 'guard25' ),
			'wrapper'     => __( 'PHP wrapper attack', 'guard25' ),
			'sqli'        => __( 'SQL injection', 'guard25' ),
			'xss'         => __( 'script injection', 'guard25' ),
		);
		$total  = 0;
		foreach ( array_keys( $failures ) as $patch ) {
			Virtual_Patches::log_error( $patch );
		}
		foreach ( $patches as $data ) {
			$total += $data['n'];
			Virtual_Patches::log_block( $data['ip'], $data['patch'], $data['method'], $data['path'], $data['n'] );
		}
		foreach ( $by_ip as $ip => $data ) {
			$total  += $data['n'];
			$reasons = array();
			foreach ( array_keys( $data['reasons'] ) as $r ) {
				$reasons[] = isset( $labels[ $r ] ) ? $labels[ $r ] : $r;
			}
			$attack = array_diff( array_keys( $data['reasons'] ), array( 'blocked', 'feed' ) );
			Event_Log::log(
				'firewall_blocked',
				$attack ? Event_Log::HIGH : Event_Log::LOW,
				sprintf(
					/* translators: 1: number of requests, 2: IP address, 3: reasons. */
					_n( 'Firewall stopped %1$d request from %2$s before WordPress: %3$s.', 'Firewall stopped %1$d requests from %2$s before WordPress: %3$s.', $data['n'], 'guard25' ),
					$data['n'],
					$ip,
					implode( ', ', $reasons )
				),
				array(
					'user_id' => 0,
					'ip'      => $ip,
					'context' => array(
						'requests'   => $data['n'],
						'reasons'    => implode( ',', array_keys( $data['reasons'] ) ),
						'last_uri'   => $data['uri'],
						'user_agent' => $data['ua'],
					),
				)
			);
		}
		return $total;
	}
}
