<?php
/**
 * Removes the data of guard25 when the plugin is deleted: tables, settings,
 * scan results, the firewall before WordPress and the configuration lock.
 *
 * @package guard25
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * @return void
 */
function guard25_uninstall_site() {
	global $wpdb;

	if ( microtime( true ) < $GLOBALS['guard25_release_until'] ) {
		guard25\Cloud\Cloud::release_seat( 3 );
	}

	// phpcs:disable WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}guard25_events" );
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}guard25_ips" );
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}guard25_findings" );
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}guard25_files" );
	$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_guard25\\_%' OR option_name LIKE '\\_transient\\_timeout\\_guard25\\_%'" );
	// phpcs:enable

	delete_option( 'guard25_settings' );
	delete_option( 'guard25_db_version' );
	delete_option( 'guard25_cloud' );
	delete_option( 'guard25_license' );
	delete_option( 'guard25_install_id' );
	foreach ( array( 'guard25_scan_job', 'guard25_scan_last', 'guard25_scan_started', 'guard25_scan_seq', 'guard25_unlock', 'guard25_lock_enabled', 'guard25_firewall', 'guard25_notify_suppressed', 'guard25_alerts_pending', 'guard25_vulnerabilities', 'guard25_ip_feed', 'guard25_offsite_cursor', 'guard25_services', 'guard25_offsite_log', 'guard25_ip_reputation', 'guard25_admin_ips', 'guard25_security_report', 'guard25_vulnerability_alerts', 'guard25_alert_channels', 'guard25_scripts', 'guard25_virtual_patches', 'guard25_offsite_generation' ) as $guard25_option ) {
		delete_option( $guard25_option );
	}
	delete_transient( 'guard25_register_state' );
	delete_transient( 'guard25_scan_lock' );
	delete_transient( 'guard25_pwned_unavailable' );
	foreach ( array( 'guard25_daily_cleanup', 'guard25_cloud_sync', 'guard25_license_check', 'guard25_offsite_upload', 'guard25_ip_reputation_sync', 'guard25_security_report', 'guard25_vulnerability_check', 'guard25_scan_full', 'guard25_scan_quick', 'guard25_scan_continue', 'guard25_digest', 'guard25_virtual_patches' ) as $guard25_hook ) {
		wp_clear_scheduled_hook( $guard25_hook );
	}
}

defined( 'GUARD25_PATH' ) || define( 'GUARD25_PATH', plugin_dir_path( __FILE__ ) );
defined( 'GUARD25_VERSION' ) || define( 'GUARD25_VERSION', (string) get_file_data( __DIR__ . '/guard25.php', array( 'Version' => 'Version' ) )['Version'] );
require_once __DIR__ . '/includes/class-firewall.php';
require_once __DIR__ . '/includes/cloud/class-secret-box.php';
require_once __DIR__ . '/includes/cloud/class-client.php';
require_once __DIR__ . '/includes/cloud/class-cloud.php';

$GLOBALS['guard25_release_until'] = microtime( true ) + 10;

$guard25_firewall = guard25\Firewall::uninstall();
if ( is_wp_error( $guard25_firewall ) && defined( 'WP_CLI' ) && WP_CLI ) {
	WP_CLI::warning( $guard25_firewall->get_error_message() );
}

if ( is_multisite() ) {
	$guard25_site_ids = get_sites(
		array(
			'number' => 0,
			'fields' => 'ids',
		)
	);
	foreach ( $guard25_site_ids as $guard25_site_id ) {
		switch_to_blog( $guard25_site_id );
		guard25_uninstall_site();
		restore_current_blog();
	}
} else {
	guard25_uninstall_site();
}

delete_metadata( 'user', 0, 'guard25_license_banner_dismissed', '', true );
delete_metadata( 'user', 0, 'guard25_leaked_password', '', true );
delete_metadata( 'user', 0, 'guard25_password_check', '', true );
delete_metadata( 'user', 0, 'guard25_known_ips', '', true );
foreach ( array( 'secret', 'enabled', 'last_step', 'recovery', 'pending', 'required_since', 'login' ) as $guard25_key ) {
	delete_metadata( 'user', 0, 'guard25_2fa_' . $guard25_key, '', true );
}
