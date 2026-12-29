<?php
/**
 * Facts about the site that guard25 cloud checks in the security scan:
 * versions, settings, administrators, roles, files in public folders and the
 * script tags in posts and settings. Nothing here decides whether something
 * is a problem; the service does (POST /v1/scan/site).
 *
 * Password hashes, email addresses and page content other than script,
 * iframe and redirect tags are never collected.
 *
 * Hardening: the site asks itself, with short timeouts, whether XML-RPC
 * answers, whether user names can be listed (/?author=1, the REST users
 * list without login) and which security headers its home page sends. A
 * check whose request fails is left out (not checked); the headers are null
 * when the home page could not be fetched.
 *
 * @package guard25
 */

namespace guard25\Scan;

use guard25\Cloud\Cloud;
use guard25\Two_Factor;

defined( 'ABSPATH' ) || exit;

/**
 * Collects the facts of the security scan.
 */
final class Site_Facts {

	/**
	 * Folders whose entries are listed (public_files).
	 */
	const PUBLIC_PLACES = array( '', 'wp-content', 'wp-content/uploads' );

	/**
	 * Tags sent per post or setting.
	 */
	const MAX_TAGS = 20;

	/**
	 * Characters sent per tag.
	 */
	const MAX_TAG_LENGTH = 6000;

	/**
	 * Security headers sent with the hardening facts.
	 */
	const HEADERS = array( 'strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy' );

	/**
	 * Seconds each request to the site itself may take.
	 */
	const SELF_TIMEOUT = 5;

	/**
	 * Server, users and public files.
	 *
	 * @param string $root Site root with a trailing slash.
	 * @return array<string, mixed>
	 */
	public static function collect( $root ) {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		return array(
			'php'           => PHP_VERSION,
			'core'          => array(
				'version' => (string) get_bloginfo( 'version' ),
				'update'  => self::core_update(),
			),
			'pluginUpdates' => self::plugin_updates(),
			'config'        => array(
				'debugDisplay' => defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ),
				'fileEdit'     => ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT,
				'configMode'   => self::config_mode(),
				'tablePrefix'  => (string) $wpdb->prefix,
				'autoPrepend'  => (string) ini_get( 'auto_prepend_file' ),
			),
			'registration'  => array(
				'open'        => (bool) get_option( 'users_can_register' ),
				'defaultRole' => (string) get_option( 'default_role' ),
			),
			'siteUrl'       => home_url( '/' ),
			'development'   => self::is_development(),
			'admins'        => self::admins(),
			'roles'         => self::roles(),
			'publicEntries' => self::public_entries( $root ),
			'hardening'     => self::hardening(),
		);
	}

	/**
	 * Hardening facts: XML-RPC, user enumeration and security headers.
	 *
	 * @return array<string, mixed>
	 */
	public static function hardening() {
		$facts = array();
		$home  = self::fetch( home_url( '/' ), 'GET', 3 );
		if ( null === $home || $home['status'] < 200 || $home['status'] >= 400 ) {
			$facts['headers'] = null;
			return $facts;
		}
		$facts['headers'] = self::security_headers( $home['headers'] );
		$xmlrpc           = self::xmlrpc_enabled();
		if ( null !== $xmlrpc ) {
			$facts['xmlrpc'] = $xmlrpc;
		}
		$enumeration = self::user_enumeration();
		if ( null !== $enumeration ) {
			$facts['userEnumeration'] = $enumeration;
		}
		return $facts;
	}

	/**
	 * The five security headers of an answer: trimmed, at most 2000
	 * characters, null when missing.
	 *
	 * @param array<string, string|string[]> $headers Headers, names in any case.
	 * @return array<string, string|null>
	 */
	public static function security_headers( array $headers ) {
		$lower = array();
		foreach ( $headers as $name => $value ) {
			$lower[ strtolower( (string) $name ) ] = is_array( $value ) ? implode( ', ', array_map( 'strval', $value ) ) : (string) $value;
		}
		$out = array();
		foreach ( self::HEADERS as $name ) {
			$value        = isset( $lower[ $name ] ) ? trim( $lower[ $name ] ) : '';
			$out[ $name ] = '' === $value ? null : substr( $value, 0, 2000 );
		}
		return $out;
	}

	/**
	 * Whether XML-RPC answers method calls, or null when it could not be checked.
	 *
	 * @return bool|null
	 */
	private static function xmlrpc_enabled() {
		$answer = self::fetch( site_url( 'xmlrpc.php' ), 'POST', 0, '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>' );
		if ( null === $answer ) {
			return null;
		}
		$works = 200 === $answer['status'] && false !== strpos( $answer['body'], '<methodResponse' ) && false === strpos( $answer['body'], '<fault>' );
		/** This filter is documented in wp-includes/class-wp-xmlrpc-server.php */
		return $works && (bool) apply_filters( 'xmlrpc_enabled', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter.
	}

	/**
	 * Whether user names can be listed without login: /?author=1 redirects
	 * to an author address, or the REST API lists users. Null when neither
	 * could be checked.
	 *
	 * @return bool|null
	 */
	private static function user_enumeration() {
		$checked = false;
		$author  = self::fetch( add_query_arg( 'author', 1, home_url( '/' ) ), 'GET', 0 );
		if ( null !== $author ) {
			$checked  = true;
			$location = isset( $author['headers']['location'] ) ? (string) ( is_array( $author['headers']['location'] ) ? reset( $author['headers']['location'] ) : $author['headers']['location'] ) : '';
			if ( $author['status'] >= 300 && $author['status'] < 400 && preg_match( '#/author/[^/?]+#i', $location ) ) {
				return true;
			}
		}
		$users = self::fetch( rest_url( 'wp/v2/users' ), 'GET', 0 );
		if ( null !== $users ) {
			$checked = true;
			$list    = json_decode( $users['body'], true );
			if ( 200 === $users['status'] && is_array( $list ) && isset( $list[0] ) && is_array( $list[0] ) && ( isset( $list[0]['slug'] ) || isset( $list[0]['name'] ) ) ) {
				return true;
			}
		}
		return $checked ? false : null;
	}

	/**
	 * A request to the site itself without cookies, or null when it failed.
	 *
	 * @param string      $url       Address.
	 * @param string      $method    GET or POST.
	 * @param int         $redirects Redirects to follow.
	 * @param string|null $body      Body (POST).
	 * @return array{status: int, headers: array<string, mixed>, body: string}|null
	 */
	private static function fetch( $url, $method, $redirects, $body = null ) {
		$args = array(
			'method'              => $method,
			'timeout'             => self::SELF_TIMEOUT,
			'redirection'         => (int) $redirects,
			/** This filter is documented in wp-includes/class-wp-http-streams.php */
			'sslverify'           => (bool) apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter.
			'limit_response_size' => 262144,
			'user-agent'          => 'guard25/' . GUARD25_VERSION . ' (security scan)',
		);
		if ( null !== $body ) {
			$args['body']    = $body;
			$args['headers'] = array( 'Content-Type' => 'text/xml' );
		}
		$response = wp_remote_request( $url, $args );
		if ( is_wp_error( $response ) ) {
			return null;
		}
		$headers = wp_remote_retrieve_headers( $response );
		$list    = array();
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			$list = (array) $headers->getAll();
		} elseif ( is_array( $headers ) ) {
			$list = $headers;
		}
		return array(
			'status'  => (int) wp_remote_retrieve_response_code( $response ),
			'headers' => array_change_key_case( $list, CASE_LOWER ),
			'body'    => (string) wp_remote_retrieve_body( $response ),
		);
	}

	/**
	 * Newer WordPress version offered, or null.
	 *
	 * @return string|null
	 */
	private static function core_update() {
		$core = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates ) ) {
			foreach ( $core->updates as $update ) {
				if ( isset( $update->response ) && 'upgrade' === $update->response ) {
					return (string) $update->current;
				}
			}
		}
		return null;
	}

	/**
	 * Plugins with an update.
	 *
	 * @return array<int, array{file: string, name: string, newVersion: string}>
	 */
	private static function plugin_updates() {
		$updates = get_site_transient( 'update_plugins' );
		if ( ! is_object( $updates ) || empty( $updates->response ) ) {
			return array();
		}
		$all  = get_plugins();
		$list = array();
		foreach ( $updates->response as $file => $update ) {
			$list[] = array(
				'file'       => (string) $file,
				'name'       => isset( $all[ $file ]['Name'] ) ? (string) $all[ $file ]['Name'] : (string) $file,
				'newVersion' => isset( $update->new_version ) ? (string) $update->new_version : '',
			);
		}
		return array_slice( $list, 0, 500 );
	}

	/**
	 * Permissions of wp-config.php (octal), or null where they mean nothing.
	 *
	 * @return string|null
	 */
	private static function config_mode() {
		$config = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		if ( ! file_exists( $config ) || '\\' === DIRECTORY_SEPARATOR ) {
			return null;
		}
		return sprintf( '%03o', fileperms( $config ) & 0777 );
	}

	/**
	 * Whether this is a development copy (no HTTPS expected).
	 *
	 * @return bool
	 */
	private static function is_development() {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		return 'local' === wp_get_environment_type() || in_array( $host, array( 'localhost', '127.0.0.1' ), true ) || (bool) preg_match( '/\.(?:local|test|localhost)$/', $host );
	}

	/**
	 * Administrators: login, registration date and whether two-factor login
	 * is set up (null while two-factor login is switched off).
	 *
	 * @return array<int, array{id: int, login: string, registeredAt: string, twoFactor: bool|null}>
	 */
	private static function admins() {
		$users = get_users(
			array(
				'role'   => 'administrator',
				'number' => 500,
				'fields' => array( 'ID', 'user_login', 'user_registered' ),
			)
		);
		$two_factor = Cloud::has( 'two_factor' ) && Two_Factor::is_enabled();
		$list       = array();
		foreach ( $users as $user ) {
			$list[] = array(
				'id'           => (int) $user->ID,
				'login'        => (string) $user->user_login,
				'registeredAt' => gmdate( 'Y-m-d\TH:i:s\Z', (int) strtotime( $user->user_registered . ' UTC' ) ),
				'twoFactor'    => $two_factor ? Two_Factor::is_active_for( (int) $user->ID ) : null,
			);
		}
		return $list;
	}

	/**
	 * Roles other than Administrator that can change site settings.
	 *
	 * @return array<int, array{name: string, manageOptions: bool}>
	 */
	private static function roles() {
		$list = array();
		foreach ( wp_roles()->roles as $role => $data ) {
			if ( 'administrator' !== $role && ! empty( $data['capabilities']['manage_options'] ) ) {
				$list[] = array(
					'name'          => (string) $role,
					'manageOptions' => true,
				);
			}
		}
		return array_slice( $list, 0, 200 );
	}

	/**
	 * Entries of the public folders.
	 *
	 * @param string $root Site root.
	 * @return array<int, array{path: string, type: string}>
	 */
	private static function public_entries( $root ) {
		$list = array();
		foreach ( self::PUBLIC_PLACES as $place ) {
			$entries = @scandir( $root . $place ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folders are skipped.
			foreach ( (array) $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry || count( $list ) >= 3000 ) {
					continue;
				}
				$relative = ( '' === $place ? '' : $place . '/' ) . $entry;
				$list[]   = array(
					'path' => $relative,
					'type' => is_dir( $root . $relative ) ? 'dir' : 'file',
				);
			}
		}
		return $list;
	}

	/**
	 * Posts with script, iframe or redirect tags, after a post ID.
	 *
	 * @param int $after Last post ID done.
	 * @param int $limit Posts per batch.
	 * @return array{items: array<int, array<string, mixed>>, last: int, done: bool}
	 */
	public static function post_tags( $after, $limit = 200 ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Read-only scan in batches.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_title, post_type, post_content FROM {$wpdb->posts} WHERE ID > %d AND post_type NOT IN ('revision', 'attachment', 'shop_order', 'shop_order_placehold') AND (post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s) ORDER BY ID LIMIT %d", (int) $after, '%<script%', '%<iframe%', '%http-equiv%', (int) $limit ) );
		$items = array();
		$last  = (int) $after;
		foreach ( (array) $rows as $row ) {
			$last = (int) $row->ID;
			$tags = self::tags( (string) $row->post_content );
			if ( $tags ) {
				$items[] = array(
					'ref'   => 'post:' . $row->ID,
					'label' => mb_substr( '' !== $row->post_title ? (string) $row->post_title : '#' . $row->ID, 0, 200 ),
					'kind'  => 'post',
					'tags'  => $tags,
					'item'  => '#' . $row->ID . ' (' . $row->post_type . ')',
				);
			}
		}
		return array(
			'items' => $items,
			'last'  => $last,
			'done'  => count( (array) $rows ) < $limit,
		);
	}

	/**
	 * Settings (widgets, theme options) with script or iframe tags.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function option_tags() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Read-only scan.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} WHERE (option_value LIKE %s OR option_value LIKE %s) AND option_name NOT LIKE %s AND option_name NOT LIKE %s LIMIT 200", '%<script%', '%<iframe%', $wpdb->esc_like( '_transient' ) . '%', $wpdb->esc_like( '_site_transient' ) . '%' ) );
		$items = array();
		foreach ( (array) $rows as $row ) {
			$tags = self::tags( (string) $row->option_value );
			if ( $tags ) {
				$items[] = array(
					'ref'   => 'option:' . mb_substr( (string) $row->option_name, 0, 190 ),
					'label' => mb_substr( (string) $row->option_name, 0, 200 ),
					'kind'  => 'option',
					'tags'  => $tags,
					'item'  => (string) $row->option_name,
				);
			}
		}
		return $items;
	}

	/**
	 * Script, iframe and redirect tags of a piece of HTML, shortened.
	 *
	 * @param string $html HTML.
	 * @return string[]
	 */
	private static function tags( $html ) {
		preg_match_all( '#<script\b[^>]*>.*?(?:</script>|$)|<iframe\b[^>]*>|<meta\b[^>]+http-equiv[^>]*>#is', $html, $matches );
		$tags = array();
		foreach ( array_slice( $matches[0], 0, self::MAX_TAGS ) as $tag ) {
			$tags[] = mb_substr( $tag, 0, self::MAX_TAG_LENGTH );
		}
		return $tags;
	}
}
