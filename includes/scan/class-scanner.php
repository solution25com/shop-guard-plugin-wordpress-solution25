<?php
/**
 * Security and malware scan.
 *
 * A scan is a job that runs in steps of a few seconds, so it works on any
 * hosting: from WP-Cron (full scan daily, quick scan hourly), from the Scan
 * screen (the browser asks for one step after the other) and from WP-CLI.
 *
 * The checks that decide whether something is a problem run on guard25
 * cloud; the site only collects what they need:
 *
 * Malware scan (plan):   every file's path, size and hashes go to
 *                        POST /v1/scan/files, which compares them with the
 *                        official WordPress and plugin checksums and returns
 *                        findings; files it cannot verify are sent once so
 *                        the service matches them against its malware
 *                        signatures (it remembers clean fingerprints, so an
 *                        unchanged file is not sent again).
 * Security scan (plan):  versions, settings, administrators, roles, files in
 *                        public folders and the script tags in posts and
 *                        settings go to POST /v1/scan/site.
 * Weak passwords (free): runs on the site, because password hashes never
 *                        leave it.
 *
 * Quick scan: only files that are new or changed since the last scan, plus
 * the fast checks. The first scan does not trust what it finds: the baseline
 * only adds "changed since the last scan" from then on.
 *
 * @package guard25
 */

namespace guard25\Scan;

use guard25\Cloud\Cloud;
use guard25\Cloud\Services;
use guard25\Event_Log;
use guard25\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Scan job.
 */
final class Scanner {

	const CRON_FULL     = 'guard25_scan_full';
	const CRON_QUICK    = 'guard25_scan_quick';
	const CRON_CONTINUE = 'guard25_scan_continue';

	const OPTION_JOB         = 'guard25_scan_job';
	const OPTION_LAST        = 'guard25_scan_last';
	const OPTION_JOB_STARTED = 'guard25_scan_started';
	const OPTION_SEQ         = 'guard25_scan_seq';
	const LOCK               = 'guard25_scan_lock';

	/**
	 * Directories never walked (relative to the site root).
	 */
	const SKIP_DIRS = array( 'wp-content/cache', 'wp-content/upgrade', 'wp-content/upgrade-temp-backup', 'wp-content/guard25', 'wp-content/wflogs' );

	/**
	 * Directory names never walked anywhere.
	 */
	const SKIP_NAMES = array( 'node_modules', '.git', '.svn', '.hg' );

	/**
	 * Most files one scan looks at.
	 */
	const MAX_FILES = 200000;

	/**
	 * Files per request to the file check.
	 */
	const BATCH = 500;

	/**
	 * Bytes of file content per request (one larger file goes alone).
	 */
	const CONTENT_BYTES = 4194304;

	/**
	 * Files per request with content.
	 */
	const CONTENT_FILES = 50;

	/**
	 * Largest file the service reads (bytes).
	 */
	const MAX_CONTENT = 5242880;

	/**
	 * Largest file that is hashed (bytes).
	 */
	const MAX_HASH = 33554432;

	/**
	 * Seconds a request to guard25 cloud may take.
	 */
	const TIMEOUT = 30;

	/**
	 * File check findings: key prefix by finding ID.
	 */
	const FILE_KEYS = array(
		'core.modified'            => 'modified',
		'plugins.modified'         => 'modified',
		'core.unknown_php'         => 'unknown',
		'core.root_php'            => 'root',
		'plugins.extra_php'        => 'extra',
		'malware.upload_php'       => 'upload-php',
		'malware.double_extension' => 'double-ext',
		'malware.signature'        => 'sig',
		'files.changed'            => 'changed',
		'files.new'                => 'new',
	);

	/**
	 * Files table name.
	 *
	 * @return string
	 */
	public static function files_table() {
		global $wpdb;
		return $wpdb->prefix . 'guard25_files';
	}

	/**
	 * Whether scans can run here. Always: the weak password check is free;
	 * the malware and security checks run when the plan includes them.
	 *
	 * @return bool
	 */
	public static function available() {
		return true;
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON_FULL, array( self::class, 'cron_full' ) );
		add_action( self::CRON_QUICK, array( self::class, 'cron_quick' ) );
		add_action( self::CRON_CONTINUE, array( self::class, 'cron_continue' ) );
		add_action( 'init', array( self::class, 'schedule' ) );
	}

	/**
	 * Schedules or removes the automatic scans.
	 *
	 * @return void
	 */
	public static function schedule() {
		$on = (bool) Settings::get( 'scan_auto' );
		foreach ( array(
			self::CRON_FULL  => array( 'daily', 2 * HOUR_IN_SECONDS ),
			self::CRON_QUICK => array( 'hourly', 15 * MINUTE_IN_SECONDS ),
		) as $hook => $schedule ) {
			$next = wp_next_scheduled( $hook );
			if ( $on && ! $next ) {
				wp_schedule_event( time() + $schedule[1], $schedule[0], $hook );
			} elseif ( ! $on && $next ) {
				wp_clear_scheduled_hook( $hook );
			}
		}
	}

	/**
	 * Daily full scan.
	 *
	 * @return void
	 */
	public static function cron_full() {
		if ( ! self::job() ) {
			self::start( 'full', 'schedule' );
			self::run_for( 20 );
		}
	}

	/**
	 * Hourly quick scan (after a first full scan).
	 *
	 * @return void
	 */
	public static function cron_quick() {
		if ( ! self::job() && self::last() ) {
			self::start( 'quick', 'schedule' );
			self::run_for( 20 );
		}
	}

	/**
	 * Continues a scan that did not finish in one cron run.
	 *
	 * @return void
	 */
	public static function cron_continue() {
		if ( self::job() ) {
			self::run_for( 20 );
		}
	}

	/**
	 * Runs the scan for a while and schedules the rest.
	 *
	 * @param int $seconds Seconds.
	 * @return array<string, mixed> Progress.
	 */
	public static function run_for( $seconds ) {
		$progress = self::step( $seconds );
		if ( empty( $progress['done'] ) && ! wp_next_scheduled( self::CRON_CONTINUE ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			wp_schedule_single_event( time() + 30, self::CRON_CONTINUE );
		}
		return $progress;
	}

	/**
	 * The running job, or null.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function job() {
		$job = get_option( self::OPTION_JOB );
		return is_array( $job ) && ! empty( $job['id'] ) ? $job : null;
	}

	/**
	 * Summary of the last finished scan, or null.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last() {
		$last = get_option( self::OPTION_LAST );
		return is_array( $last ) ? $last : null;
	}

	/**
	 * Starts a scan (or returns the running one).
	 *
	 * @param string $type    full or quick.
	 * @param string $trigger schedule, admin or cli.
	 * @return array<string, mixed> Job.
	 */
	public static function start( $type, $trigger ) {
		global $wp_version;
		$running = self::job();
		if ( $running ) {
			// A job that has not moved for 30 minutes died (fatal error, timeout): start over.
			if ( (int) $running['touched'] > time() - 30 * MINUTE_IN_SECONDS ) {
				return $running;
			}
		}
		$type  = 'quick' === $type ? 'quick' : 'full';
		$id    = (int) get_option( self::OPTION_SEQ, 0 ) + 1;
		$steps = array();
		if ( Cloud::has( 'malware_scan' ) ) {
			$steps[] = 'files';
			$steps[] = 'contents';
			if ( Cloud::has( 'cloud_check' ) ) {
				$steps[] = 'threats';
			}
		}
		if ( Cloud::has( 'security_scan' ) ) {
			$steps[] = 'site';
			if ( 'full' === $type ) {
				$steps[] = 'content';
			}
		}
		if ( 'full' === $type ) {
			$steps[] = 'passwords';
		}
		if ( Cloud::has( 'vulnerability_alerts' ) ) {
			$steps[] = 'vulnerabilities';
		}
		$steps[] = 'finish';

		$job = array(
			'id'         => $id,
			'type'       => $type,
			'trigger'    => $trigger,
			'first'      => ! self::has_baseline(),
			'started'    => time(),
			'touched'    => time(),
			'steps'      => $steps,
			'step'       => 0,
			'cursor'     => array(),
			'queue'      => array( '' ),
			'pending'    => array(),
			'visited'    => array(),
			'batch'      => array(),
			'need'       => array(),
			'files'      => 0,
			'read'       => 0,
			'skipped'    => 0,
			'failed'     => false,
			'suspects'   => array(),
			'new'        => array(),
			'checks'     => array(),
			'resolvable' => array(),
			'coverage'   => array(),
			'core'       => array(
				'version' => (string) $wp_version,
				'locale'  => (string) get_locale(),
			),
			'core_ok'    => true,
			'plugins'    => self::plugin_versions(),
			'rules'      => '',
		);
		update_option( self::OPTION_SEQ, $id, false );
		update_option( self::OPTION_JOB_STARTED, time(), false );
		update_option( self::OPTION_JOB, $job, false );
		return $job;
	}

	/**
	 * Version of each plugin folder.
	 *
	 * @return array<string, string>
	 */
	private static function plugin_versions() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$versions = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = dirname( $file );
			if ( '.' !== $slug && '' !== (string) $data['Version'] && preg_match( '/^[a-z0-9][a-z0-9_-]{0,199}$/', $slug ) ) {
				$versions[ $slug ] = substr( (string) $data['Version'], 0, 64 );
			}
		}
		return $versions;
	}

	/**
	 * Runs steps until the time is up.
	 *
	 * @param int $seconds Seconds.
	 * @return array<string, mixed> Progress.
	 */
	public static function step( $seconds = 10 ) {
		$job = self::job();
		if ( ! $job ) {
			return array( 'done' => true ) + self::progress( null );
		}
		if ( get_transient( self::LOCK ) ) {
			return self::progress( $job );
		}
		set_transient( self::LOCK, 1, $seconds + 60 );

		$deadline = microtime( true ) + max( 2, (int) $seconds );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( (int) $seconds + 90 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Not allowed on every host.
		}

		while ( microtime( true ) < $deadline && $job['step'] < count( $job['steps'] ) ) {
			$name     = $job['steps'][ $job['step'] ];
			$finished = call_user_func_array( array( self::class, 'step_' . $name ), array( &$job, $deadline ) );
			if ( $finished ) {
				if ( 'finish' !== $name ) {
					$job['checks'][] = $name;
				}
				++$job['step'];
				$job['cursor'] = array();
			}
			$job['touched'] = time();
			if ( 'finish' === $name && $finished ) {
				delete_option( self::OPTION_JOB );
				delete_transient( self::LOCK );
				return array( 'done' => true ) + self::progress( null );
			}
		}

		update_option( self::OPTION_JOB, $job, false );
		delete_transient( self::LOCK );
		return self::progress( $job );
	}

	/**
	 * Progress for the screen and WP-CLI.
	 *
	 * @param array<string, mixed>|null $job Job.
	 * @return array<string, mixed>
	 */
	private static function progress( $job ) {
		if ( ! $job ) {
			return array(
				'done'    => true,
				'running' => false,
				'last'    => self::last(),
			);
		}
		$names = array(
			'files'           => __( 'Checking files with guard25 cloud', 'guard25' ),
			'contents'        => __( 'Checking unknown files for malware', 'guard25' ),
			'threats'         => __( 'Asking guard25 cloud about suspicious files', 'guard25' ),
			'site'            => __( 'Checking server setup, users and public files', 'guard25' ),
			'content'         => __( 'Looking for injected scripts', 'guard25' ),
			'passwords'       => __( 'Testing for weak passwords', 'guard25' ),
			'vulnerabilities' => __( 'Checking known vulnerabilities', 'guard25' ),
			'finish'          => __( 'Finishing', 'guard25' ),
		);
		$step = isset( $job['steps'][ $job['step'] ] ) ? $job['steps'][ $job['step'] ] : 'finish';
		return array(
			'done'    => false,
			'running' => true,
			'type'    => $job['type'],
			'phase'   => isset( $names[ $step ] ) ? $names[ $step ] : $step,
			'step'    => (int) $job['step'] + 1,
			'steps'   => count( $job['steps'] ),
			'files'   => (int) $job['files'],
			'new'     => count( $job['new'] ),
		);
	}

	/**
	 * Records a finding and remembers new ones for the alert.
	 *
	 * @param array  $job       Job (by reference).
	 * @param string $check     Check ID.
	 * @param string $key       Unique key within the check.
	 * @param string $severity  Severity.
	 * @param string $title     Title.
	 * @param string $detail    Detail.
	 * @param string $item      Affected item.
	 * @param string $item_type Item type.
	 * @return void
	 */
	private static function found( array &$job, $check, $key, $severity, $title, $detail, $item = '', $item_type = '' ) {
		if ( Findings::report( (int) $job['id'], $check, $key, $severity, $title, $detail, $item, $item_type ) && count( $job['new'] ) < 100 ) {
			$job['new'][] = array(
				'severity' => $severity,
				'title'    => $title,
				'item'     => $item,
			);
		}
	}

	/**
	 * Records a finding guard25 cloud returned.
	 *
	 * @param array                $job       Job (by reference).
	 * @param array<string, mixed> $finding   Finding of the service.
	 * @param string               $key       Unique key within the check.
	 * @param string               $item      Affected item.
	 * @param string               $item_type Item type.
	 * @return bool Whether it was recorded.
	 */
	private static function found_cloud( array &$job, array $finding, $key, $item, $item_type ) {
		$id       = isset( $finding['id'] ) ? (string) $finding['id'] : '';
		$check    = isset( $finding['check'] ) ? sanitize_key( (string) $finding['check'] ) : '';
		$severity = isset( $finding['severity'] ) && in_array( $finding['severity'], Findings::ORDER, true ) ? (string) $finding['severity'] : 'medium';
		$params   = isset( $finding['params'] ) && is_array( $finding['params'] ) ? array_map( 'strval', array_filter( $finding['params'], 'is_scalar' ) ) : array();
		$name     = isset( $finding['name'] ) && is_string( $finding['name'] ) ? sanitize_text_field( $finding['name'] ) : '';
		$text     = Finding_Texts::text( $id, $params, $name );
		if ( null === $text || '' === $check || '' === $key ) {
			return false;
		}
		self::found( $job, $check, $key, $severity, $text[0], $text[1], $item, $item_type );
		return true;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Files (malware scan)
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Walks the site's folders and sends every file's fingerprint.
	 *
	 * @param array $job      Job (by reference).
	 * @param float $deadline Stop time.
	 * @return bool Finished.
	 */
	private static function step_files( array &$job, $deadline ) {
		$root = self::root();
		while ( microtime( true ) < $deadline && ! $job['failed'] ) {
			if ( count( $job['batch'] ) >= self::BATCH ) {
				self::send_batch( $job );
				continue;
			}
			if ( $job['pending'] ) {
				self::check_file( $job, $root, array_shift( $job['pending'] ) );
				continue;
			}
			if ( ! $job['queue'] || $job['files'] >= self::MAX_FILES ) {
				if ( $job['files'] >= self::MAX_FILES ) {
					/* translators: %d: number of files. */
					$job['coverage'][] = sprintf( __( 'The scan stopped after %d files.', 'guard25' ), self::MAX_FILES );
				}
				if ( $job['batch'] ) {
					self::send_batch( $job );
					continue;
				}
				return true;
			}
			self::read_dir( $job, $root, array_shift( $job['queue'] ) );
		}
		return $job['failed'];
	}

	/**
	 * Site root with a trailing slash.
	 *
	 * @return string
	 */
	private static function root() {
		return trailingslashit( wp_normalize_path( ABSPATH ) );
	}

	/**
	 * Lists one folder: files go to pending, sub-folders to the queue.
	 *
	 * @param array  $job      Job (by reference).
	 * @param string $root     Site root.
	 * @param string $relative Folder relative to the root.
	 * @return void
	 */
	private static function read_dir( array &$job, $root, $relative ) {
		$dir  = $root . $relative;
		$real = realpath( $dir );
		if ( false === $real || isset( $job['visited'][ md5( $real ) ] ) ) {
			return;
		}
		$job['visited'][ md5( $real ) ] = 1;
		$entries                        = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folders are skipped.
		if ( false === $entries ) {
			return;
		}
		$is_root = '' === $relative;
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$path = ( $is_root ? '' : $relative . '/' ) . $entry;
			if ( is_dir( $root . $path ) ) {
				if ( in_array( $entry, self::SKIP_NAMES, true ) || in_array( $path, self::SKIP_DIRS, true ) ) {
					continue;
				}
				$job['queue'][] = $path;
				continue;
			}
			$job['pending'][] = $path;
		}
	}

	/**
	 * Adds one file's fingerprint to the batch. Hashes of a file that did not
	 * change since the last scan are reused.
	 *
	 * @param array  $job      Job (by reference).
	 * @param string $root     Site root.
	 * @param string $relative Path relative to the root.
	 * @return void
	 */
	private static function check_file( array &$job, $root, $relative ) {
		$path = $root . $relative;
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanishing files are skipped.
		if ( false === $size || ! is_file( $path ) || strlen( $relative ) > 1024 ) {
			return;
		}
		++$job['files'];
		$mtime   = (int) @filemtime( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- See above.
		$known   = self::known( $relative );
		$changed = null === $known || (int) $known->size !== (int) $size || (int) $known->mtime !== $mtime;
		if ( 'quick' === $job['type'] && ! $changed ) {
			return;
		}
		if ( $size > self::MAX_HASH ) {
			++$job['skipped'];
			return;
		}
		if ( ! $changed && 64 === strlen( (string) $known->sha256 ) && 32 === strlen( (string) $known->md5 ) ) {
			$md5    = (string) $known->md5;
			$sha256 = (string) $known->sha256;
		} else {
			$md5    = (string) @md5_file( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- See above.
			$sha256 = (string) @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- See above.
			if ( 32 !== strlen( $md5 ) || 64 !== strlen( $sha256 ) ) {
				return;
			}
		}
		if ( null === $known ) {
			$state = 'new';
		} else {
			$state = $changed && $sha256 !== (string) $known->sha256 ? 'changed' : 'unchanged';
		}
		$job['batch'][] = array(
			'path'   => $relative,
			'size'   => (int) $size,
			'md5'    => $md5,
			'sha256' => $sha256,
			'state'  => $state,
			'mtime'  => $mtime,
		);
	}

	/**
	 * Plugin folders (with version) of some paths.
	 *
	 * @param array $job   Job.
	 * @param array $files Batch entries.
	 * @return array<int, array{slug: string, version: string}>
	 */
	private static function batch_plugins( array $job, array $files ) {
		$slugs = array();
		foreach ( $files as $file ) {
			if ( preg_match( '#^wp-content/plugins/([^/]+)/#', $file['path'], $m ) && isset( $job['plugins'][ $m[1] ] ) ) {
				$slugs[ $m[1] ] = array(
					'slug'    => $m[1],
					'version' => $job['plugins'][ $m[1] ],
				);
			}
		}
		return array_slice( array_values( $slugs ), 0, 200 );
	}

	/**
	 * Sends the batch of fingerprints and records the answer.
	 *
	 * @param array $job Job (by reference).
	 * @return void
	 */
	private static function send_batch( array &$job ) {
		$batch        = $job['batch'];
		$job['batch'] = array();
		$files        = array();
		foreach ( $batch as $entry ) {
			unset( $entry['mtime'] );
			$files[] = $entry;
		}
		$answer = self::check_files( $job, $files );
		if ( null === $answer ) {
			return;
		}
		foreach ( $batch as $index => $entry ) {
			$result   = isset( $answer[ $index ] ) && is_array( $answer[ $index ] ) ? $answer[ $index ] : array();
			$verified = ! empty( $result['verified'] );
			self::record_file( $job, $entry, $result );
			$pending = ! empty( $result['needContent'] ) && $entry['size'] <= self::MAX_CONTENT;
			if ( $pending ) {
				$job['need'][] = array(
					'path'   => $entry['path'],
					'size'   => $entry['size'],
					'md5'    => $entry['md5'],
					'sha256' => $entry['sha256'],
					'state'  => $entry['state'],
					'mtime'  => $entry['mtime'],
				);
			}
			self::remember( $entry['path'], $entry['md5'], $entry['sha256'], $entry['size'], $pending ? 0 : $entry['mtime'], $verified, (int) $job['id'] );
		}
	}

	/**
	 * POST /v1/scan/files.
	 *
	 * @param array $job   Job (by reference).
	 * @param array $files Files (with content when needed).
	 * @return array<int, mixed>|null Results in request order, or null when the service did not answer.
	 */
	private static function check_files( array &$job, array $files ) {
		$response = Services::call(
			'malware_scan',
			'/v1/scan/files',
			array(
				'core'      => $job['core'],
				'plugins'   => self::batch_plugins( $job, $files ),
				'firstScan' => (bool) $job['first'],
				'files'     => $files,
			),
			self::TIMEOUT
		);
		if ( 200 !== $response['status'] || ! isset( $response['body']['files'] ) || ! is_array( $response['body']['files'] ) ) {
			Services::failed( 'malware_scan', $response );
			$job['failed']     = true;
			$job['coverage'][] = sprintf(
				/* translators: %s: error message. */
				__( 'The malware scan stopped: guard25 cloud did not answer (%s). It runs again with the next scan.', 'guard25' ),
				Cloud::error( Services::error_code( $response ) )->get_error_message()
			);
			return null;
		}
		Services::succeeded( 'malware_scan' );
		$job['rules'] = isset( $response['body']['rulesVersion'] ) ? substr( sanitize_text_field( (string) $response['body']['rulesVersion'] ), 0, 32 ) : '';
		foreach ( isset( $response['body']['coverage'] ) && is_array( $response['body']['coverage'] ) ? $response['body']['coverage'] : array() as $note ) {
			self::coverage( $job, is_array( $note ) ? $note : array() );
		}
		return array_values( $response['body']['files'] );
	}

	/**
	 * Notes about what the file check could not verify.
	 *
	 * @param array                $job  Job (by reference).
	 * @param array<string, mixed> $note Note of the service.
	 * @return void
	 */
	private static function coverage( array &$job, array $note ) {
		$code = isset( $note['code'] ) ? (string) $note['code'] : '';
		if ( 'core_checksums_unavailable' === $code ) {
			$job['core_ok']    = false;
			$job['coverage'][] = __( 'The official WordPress checksums could not be loaded, so core files were only checked against malware signatures.', 'guard25' );
		} elseif ( 'plugin_checksums_unavailable' === $code && isset( $note['slug'] ) ) {
			$job['coverage'][] = sprintf(
				/* translators: %s: plugin folder. */
				__( '%s has no official checksums on WordPress.org (or they could not be loaded); its files were checked against malware signatures only.', 'guard25' ),
				sanitize_text_field( (string) $note['slug'] )
			);
		}
	}

	/**
	 * Records the findings of one file.
	 *
	 * @param array                $job    Job (by reference).
	 * @param array                $entry  Batch entry.
	 * @param array<string, mixed> $result Result of the service.
	 * @return void
	 */
	private static function record_file( array &$job, array $entry, array $result ) {
		foreach ( isset( $result['findings'] ) && is_array( $result['findings'] ) ? $result['findings'] : array() as $finding ) {
			$id = is_array( $finding ) && isset( $finding['id'] ) ? (string) $finding['id'] : '';
			if ( ! isset( self::FILE_KEYS[ $id ] ) ) {
				continue;
			}
			$key = self::FILE_KEYS[ $id ] . ':' . $entry['path'];
			if ( in_array( $id, array( 'files.changed', 'files.new' ), true ) ) {
				$key .= ':' . $entry['sha256'];
			}
			if ( self::found_cloud( $job, $finding, $key, $entry['path'], 'file' ) ) {
				$job['suspects'][ $entry['path'] ] = $entry['sha256'];
			}
		}
	}

	/**
	 * Sends the files guard25 cloud could not verify, with their content, for
	 * the malware signatures.
	 *
	 * @param array $job      Job (by reference).
	 * @param float $deadline Stop time.
	 * @return bool Finished.
	 */
	private static function step_contents( array &$job, $deadline ) {
		$root = self::root();
		while ( $job['need'] && microtime( true ) < $deadline && ! $job['failed'] ) {
			$files  = array();
			$mtimes = array();
			$bytes  = 0;
			while ( $job['need'] && count( $files ) < self::CONTENT_FILES ) {
				$next = $job['need'][0];
				if ( $files && $bytes + (int) $next['size'] > self::CONTENT_BYTES ) {
					break;
				}
				array_shift( $job['need'] );
				$mtime = isset( $next['mtime'] ) ? (int) $next['mtime'] : 0;
				unset( $next['mtime'] );
				$content = @file_get_contents( $root . $next['path'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
				if ( false === $content || strlen( $content ) > self::MAX_CONTENT || hash( 'sha256', $content ) !== $next['sha256'] ) {
					continue;
				}
				$next['content'] = base64_encode( $content ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- File content for the malware signatures of guard25 cloud.
				$files[]         = $next;
				$mtimes[]        = $mtime;
				$bytes          += strlen( $content );
			}
			if ( ! $files ) {
				continue;
			}
			$answer = self::check_files( $job, $files );
			if ( null === $answer ) {
				break;
			}
			$job['read'] += count( $files );
			foreach ( $files as $index => $file ) {
				$result = isset( $answer[ $index ] ) && is_array( $answer[ $index ] ) ? $answer[ $index ] : array();
				self::record_file( $job, $file, $result );
				if ( empty( $result['needContent'] ) && $mtimes[ $index ] > 0 ) {
					self::remember( $file['path'], $file['md5'], $file['sha256'], $file['size'], $mtimes[ $index ], ! empty( $result['verified'] ), (int) $job['id'] );
				}
			}
		}
		if ( $job['failed'] ) {
			$job['need'] = array();
			return true;
		}
		if ( ! $job['need'] ) {
			if ( 'full' === $job['type'] ) {
				$job['resolvable'] = array_merge( $job['resolvable'], $job['core_ok'] ? array( 'core', 'plugins', 'malware' ) : array( 'plugins', 'malware' ) );
			}
			if ( $job['skipped'] ) {
				/* translators: %d: number of files. */
				$job['coverage'][] = sprintf( _n( '%d file larger than 32 MB was not checked.', '%d files larger than 32 MB were not checked.', (int) $job['skipped'], 'guard25' ), (int) $job['skipped'] );
			}
			return true;
		}
		return false;
	}

	/**
	 * Whether an earlier scan recorded the files, so files it did not see
	 * count as new.
	 *
	 * @return bool
	 */
	private static function has_baseline() {
		global $wpdb;
		$table = self::files_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return null !== $wpdb->get_var( "SELECT path_hash FROM {$table} LIMIT 1" );
	}

	/**
	 * Fingerprint of a file from the last scan.
	 *
	 * @param string $relative Path.
	 * @return object|null
	 */
	private static function known( $relative ) {
		global $wpdb;
		$table = self::files_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return $wpdb->get_row( $wpdb->prepare( "SELECT md5, sha256, size, mtime, verified FROM {$table} WHERE path_hash = %s", sha1( $relative ) ) );
	}

	/**
	 * Stores a file's fingerprint for the next scan.
	 *
	 * @param string $relative Path.
	 * @param string $md5      MD5.
	 * @param string $sha256   SHA-256.
	 * @param int    $size     Size.
	 * @param int    $mtime    Modification time.
	 * @param bool   $verified Same as the official release.
	 * @param int    $scan_id  Scan.
	 * @return void
	 */
	private static function remember( $relative, $md5, $sha256, $size, $mtime, $verified, $scan_id ) {
		global $wpdb;
		$table = self::files_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$wpdb->query( $wpdb->prepare( "REPLACE INTO {$table} (path_hash, path, md5, sha256, size, mtime, verified, scan_id) VALUES (%s, %s, %s, %s, %d, %d, %d, %d)", sha1( $relative ), $relative, (string) $md5, (string) $sha256, (int) $size, (int) $mtime, $verified ? 1 : 0, (int) $scan_id ) );
	}

	/**
	 * Asks guard25 cloud's malware intelligence about the files that had a
	 * finding.
	 *
	 * @param array $job Job (by reference).
	 * @return bool Finished.
	 */
	private static function step_threats( array &$job ) {
		$suspects = array_filter( (array) $job['suspects'] );
		if ( ! $suspects ) {
			return true;
		}
		$suspects = array_slice( $suspects, 0, 500, true );
		$results  = Threat_Check::check( array_values( array_unique( $suspects ) ) );
		if ( is_wp_error( $results ) ) {
			/* translators: %s: error message. */
			$job['coverage'][] = sprintf( __( 'The cloud threat check failed: %s', 'guard25' ), $results->get_error_message() );
			return true;
		}
		foreach ( $suspects as $relative => $hash ) {
			if ( isset( $results[ $hash ] ) && 'malicious' === $results[ $hash ]['verdict'] ) {
				self::found(
					$job,
					'threats',
					'hash:' . $relative . ':' . $hash,
					'critical',
					/* translators: %s: malware name. */
					sprintf( __( 'Known malware: %s', 'guard25' ), '' !== $results[ $hash ]['name'] ? $results[ $hash ]['name'] : __( 'malicious file', 'guard25' ) ),
					__( 'guard25 cloud knows this exact file as malware. Delete it, change all passwords, and look for how it got there.', 'guard25' ),
					$relative,
					'file'
				);
			}
		}
		return true;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Site (security scan)
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Sends the site's facts and records the findings.
	 *
	 * @param array $job Job (by reference).
	 * @return bool Finished.
	 */
	private static function step_site( array &$job ) {
		$facts    = Site_Facts::collect( self::root() );
		$findings = self::check_site( $job, $facts );
		if ( null === $findings ) {
			return true;
		}
		foreach ( $findings as $finding ) {
			self::found_cloud( $job, $finding, isset( $finding['key'] ) ? (string) $finding['key'] : '', isset( $finding['item'] ) ? sanitize_text_field( (string) $finding['item'] ) : '', isset( $finding['itemType'] ) ? sanitize_key( (string) $finding['itemType'] ) : '' );
		}
		$checked   = array( 'server', 'users', 'public_files' );
		$hardening = isset( $facts['hardening'] ) && is_array( $facts['hardening'] ) ? $facts['hardening'] : array();
		if ( ! empty( $hardening['headers'] ) ) {
			$checked[] = 'headers';
		}
		if ( isset( $hardening['xmlrpc'], $hardening['userEnumeration'] ) ) {
			$checked[] = 'hardening';
		}
		$job['resolvable'] = array_merge( $job['resolvable'], $checked );
		return true;
	}

	/**
	 * Sends the script tags of posts and settings and records the findings.
	 *
	 * @param array $job      Job (by reference).
	 * @param float $deadline Stop time.
	 * @return bool Finished.
	 */
	private static function step_content( array &$job, $deadline ) {
		while ( microtime( true ) < $deadline ) {
			if ( ! empty( $job['cursor']['options'] ) ) {
				$job['resolvable'][] = 'content';
				return true;
			}
			$after = isset( $job['cursor']['post'] ) ? (int) $job['cursor']['post'] : 0;
			$batch = Site_Facts::post_tags( $after );
			$items = $batch['items'];
			if ( $batch['done'] ) {
				$items = array_merge( $items, Site_Facts::option_tags() );
			}
			if ( $items && ! self::send_content( $job, $items ) ) {
				return true;
			}
			$job['cursor']['post'] = $batch['last'];
			if ( $batch['done'] ) {
				$job['cursor']['options'] = true;
			}
		}
		return false;
	}

	/**
	 * POST /v1/scan/site with tags only.
	 *
	 * @param array $job   Job (by reference).
	 * @param array $items Posts and settings with their tags.
	 * @return bool Whether the service answered.
	 */
	private static function send_content( array &$job, array $items ) {
		$where  = array();
		$chunks = array();
		$chunk  = array();
		$bytes  = 0;
		foreach ( $items as $item ) {
			$where[ $item['ref'] ] = $item;
			unset( $item['item'] );
			$size = strlen( (string) wp_json_encode( $item ) );
			if ( $chunk && ( count( $chunk ) >= 100 || $bytes + $size > 2097152 ) ) {
				$chunks[] = $chunk;
				$chunk    = array();
				$bytes    = 0;
			}
			$chunk[] = $item;
			$bytes  += $size;
		}
		if ( $chunk ) {
			$chunks[] = $chunk;
		}
		foreach ( $chunks as $chunk ) {
			$findings = self::check_site(
				$job,
				array(
					'siteUrl' => home_url( '/' ),
					'content' => $chunk,
				)
			);
			if ( null === $findings ) {
				return false;
			}
			foreach ( $findings as $finding ) {
				$ref = isset( $finding['key'] ) ? (string) $finding['key'] : '';
				if ( isset( $where[ $ref ] ) ) {
					self::found_cloud( $job, $finding, $ref, $where[ $ref ]['item'], $where[ $ref ]['kind'] );
				}
			}
		}
		return true;
	}

	/**
	 * POST /v1/scan/site.
	 *
	 * @param array                $job   Job (by reference).
	 * @param array<string, mixed> $facts Facts.
	 * @return array<int, array<string, mixed>>|null Findings, or null when the service did not answer.
	 */
	private static function check_site( array &$job, array $facts ) {
		$response = Services::call( 'security_scan', '/v1/scan/site', $facts, self::TIMEOUT );
		if ( 200 !== $response['status'] || ! isset( $response['body']['findings'] ) || ! is_array( $response['body']['findings'] ) ) {
			Services::failed( 'security_scan', $response );
			$job['coverage'][] = sprintf(
				/* translators: %s: error message. */
				__( 'The security scan was incomplete: guard25 cloud did not answer (%s). It runs again with the next scan.', 'guard25' ),
				Cloud::error( Services::error_code( $response ) )->get_error_message()
			);
			return null;
		}
		Services::succeeded( 'security_scan' );
		return array_values( array_filter( $response['body']['findings'], 'is_array' ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Passwords and vulnerabilities
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Weak passwords on accounts that can change the site.
	 *
	 * @param array $job      Job (by reference).
	 * @param float $deadline Stop time.
	 * @return bool Finished.
	 */
	private static function step_passwords( array &$job, $deadline ) {
		$users = get_users(
			array(
				'role__in' => array( 'administrator', 'shop_manager', 'editor' ),
				'number'   => 200,
				'orderby'  => 'ID',
				'fields'   => 'all',
			)
		);
		$from = isset( $job['cursor']['user'] ) ? (int) $job['cursor']['user'] : 0;
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$site = strtolower( preg_replace( '/[^a-z0-9]/i', '', (string) get_bloginfo( 'name' ) ) );
		foreach ( $users as $user ) {
			if ( (int) $user->ID <= $from ) {
				continue;
			}
			if ( microtime( true ) >= $deadline ) {
				return false;
			}
			$login      = strtolower( $user->user_login );
			$candidates = array_unique(
				array_filter(
					array(
						$login,
						$login . '123',
						$login . '1',
						$login . '2026',
						ucfirst( $login ) . '1!',
						$site,
						$site . '123',
						strtok( $host, '.' ),
						'password',
						'password1',
						'Password1!',
						'admin',
						'admin123',
						'123456',
						'12345678',
						'123456789',
						'qwerty',
						'qwerty123',
						'letmein',
						'welcome',
						'welcome1',
						'shop123',
						'changeme',
						'iloveyou',
						'secret',
					)
				)
			);
			foreach ( $candidates as $candidate ) {
				if ( wp_check_password( (string) $candidate, $user->user_pass, $user->ID ) ) {
					/* translators: %s: user login. */
					self::found( $job, 'passwords', 'weak:' . $user->ID, 'critical', sprintf( __( 'Guessable password on %s', 'guard25' ), $user->user_login ), __( 'This account can change the site and its password is on every attack list or matches its own name. Change it now to a long, unique password.', 'guard25' ), $user->user_login, 'user' );
					break;
				}
			}
			$job['cursor']['user'] = (int) $user->ID;
		}
		$job['resolvable'][] = 'passwords';
		return true;
	}

	/**
	 * Known vulnerabilities guard25 cloud reported for the installed versions.
	 *
	 * @param array $job Job (by reference).
	 * @return bool Finished.
	 */
	private static function step_vulnerabilities( array &$job ) {
		foreach ( Cloud::vulnerabilities() as $v ) {
			$fixed = '' !== $v['fixedIn']
				/* translators: %s: version. */
				? sprintf( __( 'Fixed in version %s: update now.', 'guard25' ), $v['fixedIn'] )
				: __( 'No fixed version yet: deactivate and remove it until there is one, or protect it with a firewall rule.', 'guard25' );
			self::found(
				$job,
				'vulnerabilities',
				$v['type'] . ':' . $v['slug'] . ':' . $v['version'] . ':' . md5( $v['title'] ),
				in_array( $v['severity'], Findings::ORDER, true ) ? $v['severity'] : 'high',
				/* translators: 1: component name, 2: version, 3: vulnerability title. */
				sprintf( __( '%1$s %2$s: %3$s', 'guard25' ), $v['name'], $v['version'], $v['title'] ),
				$fixed . ( '' !== $v['cve'] ? ' ' . $v['cve'] . '.' : '' ),
				$v['name'],
				$v['type']
			);
		}
		$job['resolvable'][] = 'vulnerabilities';
		return true;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Finish
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Resolves findings that are gone, stores the summary and logs the result.
	 *
	 * @param array $job Job (by reference).
	 * @return bool Finished.
	 */
	private static function step_finish( array &$job ) {
		global $wpdb;

		// Findings about files that no longer exist are fixed, whatever scan this is.
		foreach ( Findings::query( Findings::OPEN, 2000 ) as $finding ) {
			if ( 'file' === $finding->item_type && '' !== $finding->item && 'wp-config.php' !== $finding->item && ! file_exists( self::root() . $finding->item ) ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
				$wpdb->update(
					Findings::table(),
					array(
						'status'       => Findings::FIXED,
						'resolved_gmt' => gmdate( 'Y-m-d H:i:s' ),
					),
					array( 'id' => (int) $finding->id )
				);
			}
		}
		// Checks that ran completely confirm what is gone. "File changed" stays until reviewed.
		Findings::resolve_unseen( (int) $job['id'], array_values( array_unique( $job['resolvable'] ) ) );

		if ( 'full' === $job['type'] && in_array( 'malware', $job['resolvable'], true ) ) {
			$table = self::files_table();
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE scan_id <> %d", (int) $job['id'] ) );
		}

		$coverage = array_values( array_unique( $job['coverage'] ) );
		if ( Cloud::has( 'malware_scan' ) ) {
			$coverage[] = __( 'Themes have no official checksums: their files were checked against malware signatures only.', 'guard25' );
			if ( ! Cloud::has( 'cloud_check' ) ) {
				$coverage[] = __( 'Suspicious files were not checked against guard25 cloud\'s malware intelligence: not in your plan.', 'guard25' );
			}
		} else {
			$coverage[] = __( 'Files are not checked for malware and changes: the malware scan runs on guard25 cloud and needs a guard25 license.', 'guard25' );
		}
		if ( ! Cloud::has( 'security_scan' ) ) {
			$coverage[] = __( 'Server setup, public files, user accounts and injected scripts are not checked: the security scan runs on guard25 cloud and needs a guard25 plan that includes it.', 'guard25' );
		}
		if ( ! Cloud::has( 'vulnerability_alerts' ) ) {
			$coverage[] = __( 'Installed versions are not checked against known vulnerabilities: not in your plan.', 'guard25' );
		}
		$coverage[] = __( 'Not covered by any WordPress plugin: files outside the WordPress folder, the server\'s own software, and malware that only lives in memory. Ask your host about server-level scanning.', 'guard25' );

		$counts  = Findings::counts();
		$summary = array(
			'id'       => (int) $job['id'],
			'type'     => $job['type'],
			'trigger'  => $job['trigger'],
			'started'  => (int) $job['started'],
			'finished' => time(),
			'files'    => (int) $job['files'],
			'read'     => (int) $job['read'],
			'checks'   => $job['checks'],
			'counts'   => $counts,
			'new'      => $job['new'],
			'coverage' => $coverage,
		);
		update_option( self::OPTION_LAST, $summary, false );

		$worst = 'info';
		foreach ( array_reverse( Findings::ORDER ) as $severity ) {
			foreach ( $job['new'] as $new ) {
				if ( $new['severity'] === $severity ) {
					$worst = $severity;
				}
			}
		}
		$message = $job['new']
			/* translators: 1: scan type, 2: number of new problems, 3: list of problems. */
			? sprintf( _n( '%1$s scan found %2$d new problem: %3$s', '%1$s scan found %2$d new problems: %3$s', count( $job['new'] ), 'guard25' ), 'full' === $job['type'] ? __( 'Full', 'guard25' ) : __( 'Quick', 'guard25' ), count( $job['new'] ), implode( '; ', array_slice( wp_list_pluck( $job['new'], 'title' ), 0, 5 ) ) )
			/* translators: 1: scan type, 2: number of files, 3: number of open problems. */
			: sprintf( __( '%1$s scan finished: %2$d files, no new problems, %3$d open.', 'guard25' ), 'full' === $job['type'] ? __( 'Full', 'guard25' ) : __( 'Quick', 'guard25' ), (int) $job['files'], $counts['total'] );
		Event_Log::log(
			'scan_finished',
			$worst,
			$message,
			array(
				'user_id'  => 0,
				'username' => 'admin' === $job['trigger'] ? '' : 'guard25',
				'ip'       => '',
				'context'  => array(
					'new'    => array_slice( $job['new'], 0, 20 ),
					'counts' => $counts,
				),
			)
		);

		do_action( 'guard25_scan_finished', $summary );
		return true;
	}
}
