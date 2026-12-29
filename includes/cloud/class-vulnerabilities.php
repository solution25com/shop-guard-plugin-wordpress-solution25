<?php
/**
 * Vulnerability alerts: once a day the site sends the names
 * and versions of WordPress, its plugins and its themes to the license
 * service (POST /v1/vulnerabilities/check), which answers with the known
 * vulnerabilities that affect them and emails new ones to the site's alert
 * recipients, also on the days it re-checks by itself.
 *
 * Package names, as agreed with the service: wp-core/wordpress (with the
 * version exactly as WordPress reports it), wp-plugin/<folder, or file name
 * without .php> and wp-theme/<stylesheet>; at most 500 per request. The
 * service looks them up in the WPVulnerability database (CC0); a severity
 * the source does not give is "unknown".
 *
 * The answer feeds the Dashboard card and the scan (Cloud::vulnerabilities());
 * a new advisory is logged once. When the service cannot check right now
 * (503), the last answer stays.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Known vulnerabilities of the installed versions.
 */
final class Vulnerabilities {

	/**
	 * Daily cron hook.
	 */
	const CRON = 'guard25_vulnerability_check';

	/**
	 * Option with the last answer (not autoloaded).
	 */
	const OPTION = 'guard25_vulnerability_alerts';

	/**
	 * Most packages per check (the service takes at most 500 WordPress packages).
	 */
	const MAX_PACKAGES = 500;

	/**
	 * Seconds to wait for the answer: the first check of a site's plugins
	 * takes the service a few seconds. Runs in WP-Cron only.
	 */
	const TIMEOUT = 30;

	/**
	 * Attribution of the vulnerability data, shown where the list is.
	 */
	const SOURCE_URL = 'https://www.wpvulnerability.com/';

	/**
	 * Package names the service accepts.
	 */
	const NAME_PATTERN = '/^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/';

	/**
	 * Severities, lowest first. "unknown" when the source gives none; it is
	 * listed and logged like "high", never played down.
	 */
	const SEVERITIES = array( 'low', 'medium', 'unknown', 'high', 'critical' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( self::CRON, array( self::class, 'check' ) );
	}

	/**
	 * Checks the installed versions (cron). A failure is tried again an
	 * hour later; the last answer stays until then.
	 *
	 * @return void
	 */
	public static function check() {
		if ( ! Cloud::is_licensed() || ! Cloud::has( 'vulnerability_alerts' ) ) {
			return;
		}
		$inventory = self::inventory();
		if ( ! $inventory ) {
			return;
		}
		$packages = array();
		foreach ( $inventory as $name => $item ) {
			$packages[] = array(
				'name'    => $name,
				'version' => $item['version'],
			);
		}

		$response = Services::call( 'vulnerability_alerts', '/v1/vulnerabilities/check', array( 'packages' => $packages ), self::TIMEOUT );
		if ( 200 !== $response['status'] ) {
			Services::failed( 'vulnerability_alerts', $response );
			if ( Cloud::has( 'vulnerability_alerts' ) ) {
				Services::retry_later( self::CRON );
			}
			return;
		}
		Services::succeeded( 'vulnerability_alerts' );

		$affected = array();
		$found    = isset( $response['body']['affected'] ) && is_array( $response['body']['affected'] ) ? $response['body']['affected'] : array();
		foreach ( $found as $advisory ) {
			$item = is_array( $advisory ) ? self::read_advisory( $advisory, $inventory ) : null;
			if ( null !== $item ) {
				$affected[ $item['key'] ] = $item;
			}
		}

		$known = array();
		foreach ( self::state()['affected'] as $item ) {
			$known[ (string) ( $item['key'] ?? '' ) ] = true;
		}
		update_option(
			self::OPTION,
			array(
				'checked_at' => time(),
				'packages'   => count( $packages ),
				'affected'   => array_values( $affected ),
			),
			false
		);
		foreach ( $affected as $key => $item ) {
			if ( ! isset( $known[ $key ] ) ) {
				self::log( $item );
			}
		}
	}

	/**
	 * Known vulnerabilities of the installed versions, worst first, in the
	 * shape the Dashboard and the scan use. Empty without the feature.
	 *
	 * @return list<array<string, string>>
	 */
	public static function affected() {
		if ( ! Cloud::has( 'vulnerability_alerts' ) ) {
			return array();
		}
		$items = self::state()['affected'];
		usort(
			$items,
			static function ( $a, $b ) {
				return array_search( $b['severity'], self::SEVERITIES, true ) <=> array_search( $a['severity'], self::SEVERITIES, true );
			}
		);
		return $items;
	}

	/**
	 * Stored answer.
	 *
	 * @return array{checked_at: int, packages: int, affected: list<array<string, string>>}
	 */
	public static function state() {
		$state    = get_option( self::OPTION, array() );
		$state    = is_array( $state ) ? $state : array();
		$affected = array();
		foreach ( isset( $state['affected'] ) && is_array( $state['affected'] ) ? $state['affected'] : array() as $item ) {
			if ( is_array( $item ) && isset( $item['key'], $item['type'], $item['slug'], $item['name'], $item['version'], $item['title'], $item['severity'], $item['fixedIn'], $item['cve'] ) ) {
				$affected[] = array_map( 'strval', $item );
			}
		}
		return array(
			'checked_at' => (int) ( $state['checked_at'] ?? 0 ),
			'packages'   => (int) ( $state['packages'] ?? 0 ),
			'affected'   => $affected,
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Inventory
	 * ---------------------------------------------------------------------
	 */

	/**
	 * WordPress, the installed plugins and themes: package name => type,
	 * slug, readable name and version. Names the service does not accept,
	 * empty and development versions are left out.
	 *
	 * @return array<string, array{type: string, slug: string, label: string, version: string}>
	 */
	public static function inventory() {
		$items = array();
		self::add( $items, 'core', 'wordpress', __( 'WordPress', 'guard25' ), (string) get_bloginfo( 'version' ) ); // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Slug, lowercase on purpose.

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $data ) {
			$slug = false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' );
			self::add( $items, 'plugin', $slug, (string) ( $data['Name'] ?? $slug ), (string) ( $data['Version'] ?? '' ) );
		}
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			self::add( $items, 'theme', (string) $stylesheet, (string) $theme->get( 'Name' ), (string) $theme->get( 'Version' ) );
		}
		return $items;
	}

	/**
	 * Adds one component to the inventory, if the service accepts it.
	 *
	 * @param array<string, array<string, string>> $items   Inventory (by reference).
	 * @param string                               $type    core, plugin or theme.
	 * @param string                               $slug    Slug.
	 * @param string                               $label   Readable name.
	 * @param string                               $version Version.
	 * @return void
	 */
	private static function add( array &$items, $type, $slug, $label, $version ) {
		$prefixes = array(
			'core'   => 'wp-core/',
			'plugin' => 'wp-plugin/',
			'theme'  => 'wp-theme/',
		);
		$name     = strtolower( $prefixes[ $type ] . $slug );
		$version  = trim( $version );
		if ( count( $items ) >= self::MAX_PACKAGES || isset( $items[ $name ] ) || strlen( $name ) > 214 || ! preg_match( self::NAME_PATTERN, $name ) ) {
			return;
		}
		if ( '' === $version || strlen( $version ) > 64 || preg_match( '/\s/', $version ) || 0 === stripos( $version, 'dev-' ) ) {
			return;
		}
		$items[ $name ] = array(
			'type'    => $type,
			'slug'    => strtolower( $slug ),
			'label'   => '' !== trim( $label ) ? wp_strip_all_tags( $label ) : $slug,
			'version' => $version,
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Answer
	 * ---------------------------------------------------------------------
	 */

	/**
	 * One affected package of the answer, or null when it is not one of ours.
	 *
	 * @param array<string, mixed>                 $advisory  Advisory.
	 * @param array<string, array<string, string>> $inventory Inventory.
	 * @return array<string, string>|null
	 */
	private static function read_advisory( array $advisory, array $inventory ) {
		$package = isset( $advisory['package'] ) && is_string( $advisory['package'] ) ? strtolower( $advisory['package'] ) : '';
		if ( ! isset( $inventory[ $package ] ) ) {
			return null;
		}
		$item     = $inventory[ $package ];
		$id       = self::text( $advisory['advisoryId'] ?? '', 128 );
		$title    = self::text( $advisory['title'] ?? '', 255 );
		$severity = strtolower( self::text( $advisory['severity'] ?? '', 16 ) );
		$version  = self::text( $advisory['version'] ?? '', 64 );
		$version  = '' !== $version ? $version : $item['version'];
		$link     = isset( $advisory['link'] ) && is_string( $advisory['link'] ) && preg_match( '#^https?://#i', $advisory['link'] ) ? esc_url_raw( substr( $advisory['link'], 0, 500 ) ) : '';
		$range    = self::text( $advisory['affectedVersions'] ?? '', 255 );
		return array(
			'key'      => $package . '|' . ( '' !== $id ? $id : md5( $title ) ),
			'package'  => $package,
			'type'     => $item['type'],
			'slug'     => $item['slug'],
			'name'     => $item['label'],
			'version'  => $version,
			'advisory' => $id,
			'title'    => '' !== $title ? $title : __( 'Known vulnerability', 'guard25' ),
			'severity' => in_array( $severity, self::SEVERITIES, true ) ? $severity : 'unknown',
			'cve'      => self::text( $advisory['cve'] ?? '', 32 ),
			'link'     => (string) $link,
			'affects'  => $range,
			'fixedIn'  => self::fixed_in( $version, $range ),
		);
	}

	/**
	 * The first version without the vulnerability: the upper bound ("<x") of
	 * the affected range the installed version is in, or '' when unknown.
	 * Ranges are Composer constraints: "," for and, "|" for or.
	 *
	 * @param string $version     Installed version.
	 * @param string $constraints Affected versions, e.g. ">=5.0,<5.0.4|>=4.0,<4.9.20".
	 * @return string
	 */
	private static function fixed_in( $version, $constraints ) {
		foreach ( explode( '|', $constraints ) as $range ) {
			$parts = preg_split( '/\s*,\s*|\s+/', trim( $range ), -1, PREG_SPLIT_NO_EMPTY );
			$upper = '';
			$match = (bool) $parts;
			foreach ( (array) $parts as $part ) {
				if ( ! preg_match( '/^(>=|<=|>|<|==|=|!=)?v?([0-9][0-9A-Za-z.+-]*)$/', $part, $m ) ) {
					$match = false;
					break;
				}
				$operator = in_array( $m[1], array( '', '=' ), true ) ? '==' : $m[1];
				if ( ! version_compare( $version, $m[2], $operator ) ) {
					$match = false;
					break;
				}
				if ( '<' === $operator ) {
					$upper = $m[2];
				}
			}
			if ( $match ) {
				return $upper;
			}
		}
		return '';
	}

	/**
	 * Logs a vulnerability the site did not know before.
	 *
	 * @param array<string, string> $item Affected package.
	 * @return void
	 */
	private static function log( array $item ) {
		$severities = array(
			'low'      => Event_Log::LOW,
			'medium'   => Event_Log::MEDIUM,
			'unknown'  => Event_Log::HIGH,
			'high'     => Event_Log::HIGH,
			'critical' => Event_Log::CRITICAL,
		);
		Event_Log::log(
			'vulnerability_found',
			$severities[ $item['severity'] ] ?? Event_Log::HIGH,
			'' !== $item['fixedIn']
				/* translators: 1: plugin, theme or WordPress, 2: version, 3: vulnerability title, 4: fixed version. */
				? sprintf( __( '%1$s %2$s has a known vulnerability: %3$s. Update to %4$s or later.', 'guard25' ), $item['name'], $item['version'], $item['title'], $item['fixedIn'] )
				/* translators: 1: plugin, theme or WordPress, 2: version, 3: vulnerability title. */
				: sprintf( __( '%1$s %2$s has a known vulnerability: %3$s.', 'guard25' ), $item['name'], $item['version'], $item['title'] ),
			array(
				'user_id'  => 0,
				'username' => 'guard25',
				'ip'       => '',
				'context'  => array(
					'package'  => $item['package'],
					'severity' => $item['severity'],
					'version'  => $item['version'],
					'advisory' => $item['advisory'],
					'cve'      => $item['cve'],
					'fixed_in' => $item['fixedIn'],
					'link'     => $item['link'],
				),
			)
		);
	}

	/**
	 * Trimmed plain text up to a length.
	 *
	 * @param mixed $value Value.
	 * @param int   $max   Length.
	 * @return string
	 */
	private static function text( $value, $max ) {
		return is_string( $value ) ? sanitize_text_field( mb_substr( trim( $value ), 0, $max ) ) : '';
	}
}
