<?php
/**
 * Database tables, default settings, activation and upgrades.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Installer.
 */
final class Installer {

	const DB_VERSION = '1.3.0';

	const OFFSITE_SCHEMA = '1.3.0';

	/**
	 * Option holding the installed schema version (per site).
	 */
	const OPTION_DB_VERSION = 'guard25_db_version';

	/**
	 * Activation callback.
	 *
	 * On a network activation only the current site is installed here; every
	 * other site installs itself on its next request through maybe_upgrade().
	 *
	 * @return void
	 */
	public static function activate() {
		self::install();
	}

	/**
	 * Deactivation callback.
	 *
	 * @return void
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( Plugin::CRON_CLEANUP );
		wp_clear_scheduled_hook( Cloud\Cloud::CRON );
		wp_clear_scheduled_hook( 'guard25_cloud_sync' );
		foreach ( Cloud\Services::all_hooks() as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
		wp_clear_scheduled_hook( Scan\Scanner::CRON_FULL );
		wp_clear_scheduled_hook( Scan\Scanner::CRON_QUICK );
		wp_clear_scheduled_hook( Scan\Scanner::CRON_CONTINUE );
		// The firewall runs before WordPress: switch it off with the plugin.
		Firewall::disable();

		/**
		 * Fires when guard25 is deactivated.
		 */
		do_action( 'guard25_deactivated' );
	}

	/**
	 * Runs on every request; installs or upgrades when the schema is outdated.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		if ( version_compare( (string) get_option( self::OPTION_DB_VERSION, '0' ), self::DB_VERSION, '<' ) ) {
			self::install();
		}
	}

	/**
	 * @return bool
	 */
	public static function has_offsite_column() {
		return version_compare( (string) get_option( self::OPTION_DB_VERSION, '0' ), self::OFFSITE_SCHEMA, '>=' );
	}

	/**
	 * Creates or updates tables and adds default settings. Safe to run repeatedly.
	 *
	 * @return void
	 */
	public static function install() {
		self::create_tables();
		Cloud\Offsite_Log::adopt_legacy_cursor();
		add_option( Settings::OPTION, Settings::defaults() );
		wp_clear_scheduled_hook( 'guard25_digest' );
		update_option( self::OPTION_DB_VERSION, self::DB_VERSION, false );
		Firewall::refresh();
	}

	/**
	 * Creates the plugin tables with dbDelta.
	 *
	 * The dbDelta() parser is strict: two spaces after PRIMARY KEY, no trailing comma.
	 *
	 * @return void
	 */
	private static function create_tables() {
		global $wpdb;

		$charset_collate = $wpdb->get_charset_collate();
		$events_table    = Event_Log::table();
		$ips_table       = IP_Blocker::table();
		$findings_table  = Scan\Findings::table();
		$files_table     = Scan\Scanner::files_table();

		$sql = "CREATE TABLE {$events_table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  event_type varchar(64) NOT NULL DEFAULT '',
  severity varchar(16) NOT NULL DEFAULT 'info',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  username varchar(60) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  message text NOT NULL,
  context longtext NULL,
  created_at_gmt datetime NOT NULL,
  offsite tinyint(1) unsigned NOT NULL DEFAULT 0,
  offsite_error varchar(100) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY offsite (offsite,id),
  KEY event_type (event_type),
  KEY severity (severity),
  KEY ip (ip),
  KEY created_at_gmt (created_at_gmt)
) {$charset_collate};
CREATE TABLE {$ips_table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(45) NOT NULL,
  attempts int(10) unsigned NOT NULL DEFAULT 0,
  first_attempt_gmt datetime NULL,
  last_attempt_gmt datetime NULL,
  last_username varchar(60) NOT NULL DEFAULT '',
  blocked_at_gmt datetime NULL,
  blocked_until_gmt datetime NULL,
  is_permanent tinyint(1) unsigned NOT NULL DEFAULT 0,
  block_type varchar(20) NOT NULL DEFAULT '',
  reason varchar(255) NOT NULL DEFAULT '',
  hits bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at_gmt datetime NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY ip (ip),
  KEY blocked_until_gmt (blocked_until_gmt)
) {$charset_collate};
CREATE TABLE {$findings_table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  fkey char(40) NOT NULL,
  check_id varchar(32) NOT NULL DEFAULT '',
  severity varchar(16) NOT NULL DEFAULT 'medium',
  title varchar(255) NOT NULL DEFAULT '',
  detail text NOT NULL,
  item varchar(512) NOT NULL DEFAULT '',
  item_type varchar(20) NOT NULL DEFAULT '',
  status varchar(12) NOT NULL DEFAULT 'open',
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  first_seen_gmt datetime NOT NULL,
  last_seen_gmt datetime NOT NULL,
  resolved_gmt datetime NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY fkey (fkey),
  KEY status (status),
  KEY check_id (check_id)
) {$charset_collate};
CREATE TABLE {$files_table} (
  path_hash char(40) NOT NULL,
  path varchar(1024) NOT NULL DEFAULT '',
  md5 char(32) NOT NULL DEFAULT '',
  sha256 char(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  verified tinyint(1) unsigned NOT NULL DEFAULT 0,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (path_hash),
  KEY scan_id (scan_id)
) {$charset_collate};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}
}
