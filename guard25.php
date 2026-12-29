<?php
/**
 * Plugin Name:       guard25
 * Description:       Protects your site and store against brute-force logins, account takeover and tampering: two-factor login, IP blocking, a firewall before WordPress, a configuration lock and an activity log, free and without a license. An optional guard25 license adds guard25 cloud services: leaked password protection, malware and security scans, email alerts, uptime monitoring and vulnerability alerts.
 * Version:           0.4.0
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Author:            Solution25
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       guard25
 *
 * @package guard25
 */

defined( 'ABSPATH' ) || exit;

define( 'GUARD25_VERSION', '0.4.0' );
define( 'GUARD25_FILE', __FILE__ );
define( 'GUARD25_PATH', plugin_dir_path( __FILE__ ) );
define( 'GUARD25_URL', plugin_dir_url( __FILE__ ) );

/*
 * Autoloader: guard25\Foo_Bar        -> includes/class-foo-bar.php
 *             guard25\Admin\Foo_Bar  -> includes/admin/class-foo-bar.php
 */
spl_autoload_register(
	static function ( $class_name ) {
		$prefix = 'guard25\\';
		if ( 0 !== strpos( $class_name, $prefix ) ) {
			return;
		}

		$parts = explode( '\\', substr( $class_name, strlen( $prefix ) ) );
		$name  = array_pop( $parts );
		$dir   = $parts ? strtolower( implode( '/', $parts ) ) . '/' : '';
		$file  = GUARD25_PATH . 'includes/' . $dir . 'class-' . strtolower( str_replace( '_', '-', $name ) ) . '.php';

		if ( is_readable( $file ) ) {
			require $file;
		}
	}
);

register_activation_hook( __FILE__, array( 'guard25\\Installer', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'guard25\\Installer', 'deactivate' ) );

guard25\Plugin::instance()->boot();
