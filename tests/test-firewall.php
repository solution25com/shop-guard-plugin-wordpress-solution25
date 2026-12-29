<?php
/**
 * Switching the firewall before WordPress off.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Firewall;

$guard25_root   = ABSPATH;
$guard25_loader = Firewall::loader_file();
$guard25_ini    = $guard25_root . '.user.ini';
$guard25_ht     = $guard25_root . '.htaccess';
$guard25_real   = "<?php\nif ( file_exists( '/plugins/guard25/firewall/guard25-firewall.php' ) ) {\n\tdefine( 'GUARD25_FIREWALL_CONFIG', '/x' );\n\tinclude_once '/plugins/guard25/firewall/guard25-firewall.php';\n}\n";
$guard25_block  = Firewall::BEGIN . "\nauto_prepend_file = '" . $guard25_loader . "'\n" . Firewall::END . "\n";

$guard25_reset = static function () use ( $guard25_root, $guard25_loader, $guard25_ini, $guard25_ht, $guard25_real ) {
	@chmod( $guard25_root, 0755 );
	foreach ( array( $guard25_ini, $guard25_ht ) as $file ) {
		if ( file_exists( $file ) ) {
			@chmod( $file, 0644 );
			unlink( $file );
		}
	}
	file_put_contents( $guard25_loader, $guard25_real );
	update_option(
		Firewall::OPTION,
		array(
			'enabled' => true,
			'method'  => 'user_ini',
			'at'      => time(),
		)
	);
};

$guard25_age = static function () {
	$state                = get_option( Firewall::OPTION );
	$state['clean_since'] = time() - Firewall::retention() - 1;
	update_option( Firewall::OPTION, $state );
};

$guard25_stub = Firewall::stub();
guard25_check( false === strpos( $guard25_stub, 'include' ) && false === strpos( $guard25_stub, 'unlink' ), 'empty loader includes nothing and never deletes itself' );
guard25_check( Firewall::retention() >= HOUR_IN_SECONDS, 'empty loader kept at least an hour after the setting is gone' );
guard25_check( 'cli' !== PHP_SAPI || Firewall::retention() >= DAY_IN_SECONDS, 'WP-CLI cannot see the web server PHP settings, so it waits a day before it deletes the empty loader' );

$guard25_reset();
file_put_contents( $guard25_ini, "memory_limit = 256M\n\n" . $guard25_block );
$guard25_result = Firewall::disable( false );
guard25_same( true, $guard25_result, 'switch off succeeds' );
guard25_same( $guard25_stub, file_get_contents( $guard25_loader ), 'loader replaced with the empty loader' );
guard25_same( "memory_limit = 256M\n", file_get_contents( $guard25_ini ), 'only our block removed from .user.ini' );
guard25_check( Firewall::is_retiring() && ! Firewall::is_enabled(), 'removal waits while workers may still load the loader' );
Firewall::maybe_retire();
guard25_check( file_exists( $guard25_loader ), 'empty loader kept before the retention passed' );
$guard25_age();
Firewall::maybe_retire();
guard25_check( ! file_exists( $guard25_loader ), 'empty loader removed after the setting was gone longer than the retention' );
guard25_same( false, get_option( Firewall::OPTION ), 'state cleared after the removal' );

$guard25_reset();
file_put_contents( $guard25_ini, $guard25_block );
Firewall::disable( false );
guard25_check( ! file_exists( $guard25_ini ), '.user.ini with only our block is deleted' );

$guard25_reset();
file_put_contents( $guard25_ht, Firewall::HT_BEGIN . "\nphp_value auto_prepend_file '" . $guard25_loader . "'\n" . Firewall::HT_END . "\n# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n" );
guard25_same( true, Firewall::disable( false ), 'switch off with .htaccess succeeds' );
guard25_check( false === strpos( file_get_contents( $guard25_ht ), 'auto_prepend_file' ) && false !== strpos( file_get_contents( $guard25_ht ), 'RewriteEngine On' ), 'only our block removed from .htaccess' );

$guard25_reset();
file_put_contents( $guard25_ini, "memory_limit = 256M\n\n" . $guard25_block );
chmod( $guard25_root, 0555 );
if ( ! is_writable( $guard25_root ) ) {
	$guard25_result = Firewall::disable( false );
	guard25_check( is_wp_error( $guard25_result ) && 'guard25_firewall_loader' === $guard25_result->get_error_code(), 'failed loader replacement is reported' );
	guard25_same( $guard25_real, file_get_contents( $guard25_loader ), 'loader left intact when it cannot be replaced' );
	guard25_same( 'removing', Firewall::status()['state'], 'screens show the unfinished switch-off' );
	$guard25_age();
	Firewall::maybe_retire();
	guard25_check( file_exists( $guard25_loader ), 'loader never deleted while it cannot be replaced' );
	$guard25_state                = get_option( Firewall::OPTION );
	$guard25_state['clean_since'] = time();
	update_option( Firewall::OPTION, $guard25_state );
	chmod( $guard25_root, 0755 );
	guard25_same( true, Firewall::retire(), 'retry succeeds once the folder is writable' );
	guard25_same( $guard25_stub, file_get_contents( $guard25_loader ), 'retry installs the empty loader' );
	guard25_same( '', Firewall::retire_failure(), 'error cleared after the retry' );
} else {
	chmod( $guard25_root, 0755 );
	guard25_check( true, 'unwritable folder cannot be simulated as this user' );
}

$guard25_reset();
file_put_contents( $guard25_ini, "memory_limit = 256M\n\n" . $guard25_block );
chmod( $guard25_ini, 0444 );
if ( ! is_writable( $guard25_ini ) ) {
	$guard25_result = Firewall::disable( false );
	guard25_check( is_wp_error( $guard25_result ) && 'guard25_firewall_server_config' === $guard25_result->get_error_code(), 'failed .user.ini write is reported' );
	guard25_same( $guard25_stub, file_get_contents( $guard25_loader ), 'empty loader installed even though the setting stays' );
	$guard25_age();
	Firewall::maybe_retire();
	guard25_check( file_exists( $guard25_loader ), 'empty loader kept while .user.ini still references it' );
	guard25_same( 0, (int) get_option( Firewall::OPTION )['clean_since'], 'retention does not start while the setting is present' );
	chmod( $guard25_ini, 0644 );
	Firewall::maybe_retire();
	guard25_check( file_exists( $guard25_loader ) && false === strpos( file_get_contents( $guard25_ini ), 'auto_prepend_file' ), 'retry removes the setting and keeps the empty loader for the retention' );
	$guard25_age();
	Firewall::maybe_retire();
	guard25_check( ! file_exists( $guard25_loader ), 'empty loader removed once the setting was gone long enough' );
} else {
	guard25_check( true, 'read-only file cannot be simulated as this user' );
}

$guard25_reset();
file_put_contents( $guard25_ini, "auto_prepend_file = '" . $guard25_loader . "'\n" );
Firewall::disable( false );
$guard25_age();
Firewall::maybe_retire();
guard25_check( file_exists( $guard25_loader ) && '' !== Firewall::retire_failure(), 'a setting outside our block keeps the empty loader and is reported' );

$guard25_reset();
delete_option( Firewall::OPTION );
file_put_contents( $guard25_loader, "<?php\n/*\n * guard25 firewall is off. PHP may still load this file for a few minutes;\n * it does nothing and removes itself.\n */\nif ( time() > 1 ) {\n\t@unlink( __FILE__ );\n}\n" );
Firewall::refresh();
guard25_same( $guard25_stub, file_get_contents( $guard25_loader ), 'self-deleting loader of an older version replaced' );
guard25_check( Firewall::is_retiring(), 'older empty loader is retired by the same rules' );

$guard25_reset();
delete_option( Firewall::OPTION );
Firewall::refresh();
guard25_same( $guard25_real, file_get_contents( $guard25_loader ), 'a site without state never touches a working loader (multisite)' );

$guard25_reset();
file_put_contents( $guard25_ini, $guard25_block );
guard25_same( true, Firewall::uninstall(), 'uninstall removes the setting' );
guard25_same( $guard25_stub, file_get_contents( $guard25_loader ), 'uninstall leaves the empty loader in place' );

unlink( $guard25_loader );
delete_option( Firewall::OPTION );
guard25_same( true, Firewall::uninstall(), 'uninstall without a firewall does nothing' );
guard25_check( ! file_exists( $guard25_loader ), 'no loader created on uninstall' );

$guard25_reset();
file_put_contents( $guard25_ini, $guard25_block );
Firewall::disable( false );
file_put_contents( $guard25_loader, $guard25_real );
file_put_contents( $guard25_ini, $guard25_block );
Firewall::maybe_retire();
guard25_same( $guard25_real, file_get_contents( $guard25_loader ), 'a loader installed again elsewhere (another site of the network) is left alone' );
guard25_check( false !== strpos( file_get_contents( $guard25_ini ), 'auto_prepend_file' ) && ! Firewall::is_retiring(), 'its setting is kept and the old removal is dropped' );
