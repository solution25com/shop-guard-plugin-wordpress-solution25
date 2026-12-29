<?php
/**
 * Payment page script monitoring (PCI DSS 4.0 requirements 6.4.3 and
 * 11.6.1): guard25 records the scripts in the HTML this site actually
 * serves on its sensitive pages and reports them to guard25 cloud
 * (POST /v1/scripts/report), which alerts on new script hosts, new inline
 * scripts on the checkout and skimmer code.
 *
 * Pages: the front page (home), the WooCommerce cart (cart), checkout
 * without the order received page (checkout) and My Account (account), and
 * wp-login.php (login). Only GET requests with status 200 and an HTML
 * answer, each page at most once every 10 minutes, and never for visitors
 * who see the admin bar. The page is buffered as it is sent and read after
 * the answer went out; any error skips the page and never changes it.
 *
 * Per page: the absolute address of every executable external script and
 * whether it has an integrity attribute, and a shape hash of each inline
 * script (string literals emptied, numbers replaced, whitespace removed,
 * SHA-256), the same as guard25 for Shopware computes. The script content
 * itself is never sent.
 *
 * The report goes out after the answer was sent (PHP-FPM or LiteSpeed),
 * otherwise with the hourly check-in, so a visitor never waits for it.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Collects and reports the scripts of the sensitive pages.
 */
final class Scripts {

	/**
	 * Option with the observed pages and the report state.
	 */
	const OPTION = 'guard25_scripts';

	/**
	 * Seconds between two observations of the same page.
	 */
	const OBSERVE_EVERY = 600;

	/**
	 * Seconds between two reports when the inventory changed.
	 */
	const REPORT_CHANGED = 900;

	/**
	 * Seconds after which the inventory is reported again unchanged.
	 */
	const REPORT_ANYWAY = 21600;

	/**
	 * Seconds a report may take.
	 */
	const TIMEOUT = 5;

	/**
	 * Largest page that is read (bytes).
	 */
	const MAX_HTML = 2097152;

	/**
	 * Most scripts and inline hashes per page.
	 */
	const MAX_ITEMS = 200;

	/**
	 * Script types that run.
	 */
	const EXECUTABLE = array( '', 'module', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'application/x-ecmascript', 'application/x-javascript', 'text/javascript1.0', 'text/javascript1.1', 'text/javascript1.2', 'text/javascript1.3', 'text/javascript1.4', 'text/javascript1.5', 'text/jscript', 'text/livescript', 'text/x-ecmascript', 'text/x-javascript' );

	/**
	 * Name of the MySQL lock around a report.
	 */
	const LOCK = 'guard25_scripts_report';

	/**
	 * Page being buffered, or ''.
	 *
	 * @var string
	 */
	private static $page = '';

	/**
	 * Address of the page being buffered.
	 *
	 * @var string
	 */
	private static $url = '';

	/**
	 * HTML captured so far, or null when nothing is captured.
	 *
	 * @var string|null
	 */
	private static $html = null;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( 'template_redirect', array( self::class, 'start_page' ), 9999 );
		add_action( 'login_init', array( self::class, 'start_login' ), 9999 );
		add_action( 'shutdown', array( self::class, 'after_response' ), 1000 );
		add_action( Cloud::CRON, array( self::class, 'report_if_due' ), 30 );
	}

	/**
	 * Starts buffering a storefront page that is monitored.
	 *
	 * @return void
	 */
	public static function start_page() {
		try {
			if ( ! self::may_observe() || is_feed() || is_preview() || is_customize_preview() || is_robots() || ( function_exists( 'is_embed' ) && is_embed() ) ) {
				return;
			}
			$page = '';
			if ( is_front_page() ) {
				$page = 'home';
			} elseif ( function_exists( 'is_cart' ) && is_cart() ) {
				$page = 'cart';
			} elseif ( function_exists( 'is_checkout' ) && is_checkout() && ! ( function_exists( 'is_wc_endpoint_url' ) && is_wc_endpoint_url( 'order-received' ) ) ) {
				$page = 'checkout';
			} elseif ( function_exists( 'is_account_page' ) && is_account_page() ) {
				$page = 'account';
			}
			self::start( $page );
		} catch ( \Throwable $e ) {
			self::$page = '';
		}
	}

	/**
	 * Starts buffering the login form of wp-login.php.
	 *
	 * @return void
	 */
	public static function start_login() {
		try {
			$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only reads which form is shown.
			if ( 'login' === $action && self::may_observe() ) {
				self::start( 'login' );
			}
		} catch ( \Throwable $e ) {
			self::$page = '';
		}
	}

	/**
	 * Whether this request may be observed at all.
	 *
	 * @return bool
	 */
	private static function may_observe() {
		if ( '' !== self::$page || ! isset( $_SERVER['REQUEST_METHOD'] ) || 'GET' !== $_SERVER['REQUEST_METHOD'] ) {
			return false;
		}
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || \guard25\Request::is_cli() ) {
			return false;
		}
		if ( is_admin_bar_showing() || ! Cloud::has( 'script_monitoring' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Starts the buffer for a page that was not observed in the last 10 minutes.
	 *
	 * @param string $page Page key, or '' for none.
	 * @return void
	 */
	private static function start( $page ) {
		if ( '' === $page ) {
			return;
		}
		$state = self::state();
		if ( (int) ( $state['observed'][ $page ] ?? 0 ) > time() - self::OBSERVE_EVERY ) {
			return;
		}
		$url = self::page_url();
		if ( null === $url ) {
			return;
		}
		self::$page = $page;
		self::$url  = $url;
		self::$html = '';
		ob_start( array( self::class, 'capture' ) );
	}

	/**
	 * Address of the current page: the site's scheme and host with the
	 * requested path, without the query string.
	 *
	 * @return string|null
	 */
	private static function page_url() {
		$home = wp_parse_url( home_url( '/' ) );
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_parse_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH ) : '/';
		if ( ! is_array( $home ) || empty( $home['host'] ) || ! in_array( $home['scheme'] ?? '', array( 'http', 'https' ), true ) ) {
			return null;
		}
		$scheme = is_ssl() ? 'https' : $home['scheme'];
		$url    = $scheme . '://' . strtolower( $home['host'] ) . ( isset( $home['port'] ) ? ':' . (int) $home['port'] : '' ) . ( '' !== $uri && '/' === $uri[0] ? $uri : '/' );
		return strlen( $url ) <= 1024 ? $url : null;
	}

	/**
	 * Output buffer callback: keeps a copy of the page and passes it on unchanged.
	 *
	 * @param string $buffer Output.
	 * @param int    $phase  PHP_OUTPUT_HANDLER_* flags.
	 * @return string
	 */
	public static function capture( $buffer, $phase ) {
		try {
			if ( null !== self::$html ) {
				if ( $phase & PHP_OUTPUT_HANDLER_CLEAN ) {
					self::$html = ( $phase & PHP_OUTPUT_HANDLER_FINAL ) ? null : '';
				} elseif ( strlen( self::$html ) + strlen( (string) $buffer ) > self::MAX_HTML ) {
					self::$html = null;
				} else {
					self::$html .= (string) $buffer;
				}
			}
		} catch ( \Throwable $e ) {
			self::$html = null;
		}
		return $buffer;
	}

	/**
	 * After the answer: reads the captured page and reports when due.
	 *
	 * @return void
	 */
	public static function after_response() {
		if ( '' === self::$page || null === self::$html || '' === self::$html ) {
			return;
		}
		$page       = self::$page;
		$url        = self::$url;
		$html       = self::$html;
		self::$html = null;
		try {
			if ( 200 !== http_response_code() || ! self::is_html_response() ) {
				return;
			}
			$finished = false;
			if ( function_exists( 'fastcgi_finish_request' ) ) {
				$finished = fastcgi_finish_request();
			} elseif ( function_exists( 'litespeed_finish_request' ) ) {
				$finished = litespeed_finish_request();
			}
			self::observe( $page, $url, $html );
			if ( $finished ) {
				self::report_if_due();
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Whether the answer is HTML (no Content-Type header counts as HTML).
	 *
	 * @return bool
	 */
	private static function is_html_response() {
		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'content-type:' ) ) {
				return false !== stripos( $header, 'text/html' );
			}
		}
		return true;
	}

	/**
	 * Records the scripts of a page.
	 *
	 * @param string $page Page key.
	 * @param string $url  Page address.
	 * @param string $html HTML.
	 * @return void
	 */
	public static function observe( $page, $url, $html ) {
		$found                      = self::extract( $html, $url );
		$state                      = self::state();
		$state['observed'][ $page ] = time();
		$state['pages'][ $page ]    = array(
			'page'       => $page,
			'url'        => $url,
			'observedAt' => gmdate( 'Y-m-d\TH:i:s\Z' ),
			'scripts'    => $found['scripts'],
			'inline'     => $found['inline'],
		);
		self::save( $state );
	}

	/**
	 * Executable scripts of a page: external addresses (absolute, resolved
	 * against the page address or its base element) with whether they have
	 * an integrity attribute, and the shape hashes of inline scripts.
	 *
	 * @param string $html     HTML.
	 * @param string $page_url Page address.
	 * @return array{scripts: list<array{src: string, integrity: bool}>, inline: list<string>}
	 */
	public static function extract( $html, $page_url ) {
		$scripts = array();
		$inline  = array();
		$base    = $page_url;
		$html    = (string) $html;
		if ( preg_match( '#<base\b([^>]*)>#i', $html, $match ) ) {
			$attrs = self::attributes( $match[1] );
			if ( isset( $attrs['href'] ) && '' !== trim( $attrs['href'] ) ) {
				$resolved = self::resolve( $attrs['href'], $page_url );
				if ( null !== $resolved ) {
					$base = $resolved;
				}
			}
		}
		$offset = 0;
		$length = strlen( $html );
		while ( $offset < $length ) {
			$comment = strpos( $html, '<!--', $offset );
			$script  = stripos( $html, '<script', $offset );
			if ( false === $script ) {
				break;
			}
			if ( false !== $comment && $comment < $script ) {
				$end    = strpos( $html, '-->', $comment + 4 );
				$offset = false === $end ? $length : $end + 3;
				continue;
			}
			$after = substr( $html, $script + 7, 1 );
			if ( '' !== $after && ! preg_match( '#[\s/>]#', $after ) ) {
				$offset = $script + 7;
				continue;
			}
			$open_end = strpos( $html, '>', $script );
			if ( false === $open_end ) {
				break;
			}
			$close  = stripos( $html, '</script', $open_end + 1 );
			$text   = false === $close ? substr( $html, $open_end + 1 ) : substr( $html, $open_end + 1, $close - $open_end - 1 );
			$attrs  = self::attributes( substr( $html, $script + 7, $open_end - $script - 7 ) );
			$offset = false === $close ? $length : $close + 8;
			if ( ! self::is_executable( $attrs ) ) {
				continue;
			}
			if ( array_key_exists( 'src', $attrs ) ) {
				$src = trim( $attrs['src'] );
				if ( '' === $src || count( $scripts ) >= self::MAX_ITEMS ) {
					continue;
				}
				$absolute = self::resolve( $src, $base );
				if ( null === $absolute || strlen( $absolute ) > 2048 || isset( $scripts[ $absolute ] ) ) {
					continue;
				}
				$scripts[ $absolute ] = array(
					'src'       => $absolute,
					'integrity' => isset( $attrs['integrity'] ) && '' !== trim( $attrs['integrity'] ),
				);
				continue;
			}
			$hash = self::shape_hash( $text );
			if ( null !== $hash && count( $inline ) < self::MAX_ITEMS ) {
				$inline[ $hash ] = $hash;
			}
		}
		return array(
			'scripts' => array_values( $scripts ),
			'inline'  => array_values( $inline ),
		);
	}

	/**
	 * Whether a script element runs: type missing, empty, module or one of
	 * the JavaScript MIME types browsers execute (HTML standard).
	 *
	 * @param array<string, string> $attrs Attributes.
	 * @return bool
	 */
	private static function is_executable( array $attrs ) {
		$type = isset( $attrs['type'] ) ? strtolower( trim( $attrs['type'] ) ) : '';
		return in_array( $type, self::EXECUTABLE, true );
	}

	/**
	 * Shape hash of an inline script, identical in guard25 for Shopware:
	 * string literals emptied ("…" → "", '…' → '', `…` → ``, in this order),
	 * numbers replaced with 0, all whitespace removed, then the lowercase hex
	 * SHA-256. Null when nothing is left or a pattern fails.
	 *
	 * @param string $text Script text.
	 * @return string|null
	 */
	public static function shape_hash( $text ) {
		$replacements = array(
			'/"(?:\\\\.|[^"\\\\])*"/' => '""',
			"/'(?:\\\\.|[^'\\\\])*'/" => "''",
			'/`(?:\\\\.|[^`\\\\])*`/' => '``',
			'/\b\d+(?:\.\d+)?\b/'     => '0',
			'/\s+/'                   => '',
		);
		$text = (string) $text;
		foreach ( $replacements as $pattern => $replacement ) {
			$text = preg_replace( $pattern, $replacement, $text );
			if ( null === $text ) {
				return null;
			}
		}
		return '' === $text ? null : hash( 'sha256', $text );
	}

	/**
	 * Attributes of a tag, names lowercase, values with entities decoded.
	 *
	 * @param string $source Text between the tag name and ">".
	 * @return array<string, string>
	 */
	private static function attributes( $source ) {
		$attrs = array();
		if ( ! preg_match_all( '#([^\s"\'>/=]+)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+)))?#', (string) $source, $matches, PREG_SET_ORDER ) ) {
			return $attrs;
		}
		foreach ( $matches as $match ) {
			$name = strtolower( $match[1] );
			if ( isset( $attrs[ $name ] ) ) {
				continue;
			}
			$value          = $match[2] ?? '';
			$value          = '' !== $value ? $value : ( $match[3] ?? '' );
			$value          = '' !== $value ? $value : ( $match[4] ?? '' );
			$attrs[ $name ] = html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		}
		return $attrs;
	}

	/**
	 * Absolute http(s) address of a script address, or null.
	 *
	 * @param string $src  Address as written.
	 * @param string $base Base address.
	 * @return string|null
	 */
	public static function resolve( $src, $base ) {
		$src = trim( (string) preg_replace( '/[\t\n\r]/', '', (string) $src ) );
		if ( '' === $src ) {
			return null;
		}
		$base_parts = wp_parse_url( $base );
		if ( ! is_array( $base_parts ) || empty( $base_parts['host'] ) || ! in_array( strtolower( (string) ( $base_parts['scheme'] ?? '' ) ), array( 'http', 'https' ), true ) ) {
			return null;
		}
		$scheme    = strtolower( $base_parts['scheme'] );
		$authority = strtolower( $base_parts['host'] ) . ( isset( $base_parts['port'] ) ? ':' . (int) $base_parts['port'] : '' );
		if ( preg_match( '#^([a-z][a-z0-9+.-]*):#i', $src, $match ) ) {
			$src_scheme = strtolower( $match[1] );
			if ( ! in_array( $src_scheme, array( 'http', 'https' ), true ) ) {
				return null;
			}
			$parts = wp_parse_url( $src );
			if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
				return null;
			}
			return self::build( $src_scheme, strtolower( $parts['host'] ) . ( isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '' ), self::remove_dots( (string) ( $parts['path'] ?? '/' ) ), $parts['query'] ?? null );
		}
		if ( 0 === strpos( $src, '//' ) ) {
			return self::resolve( $scheme . ':' . $src, $base );
		}
		$query = null;
		$hash  = strpos( $src, '#' );
		if ( false !== $hash ) {
			$src = substr( $src, 0, $hash );
		}
		$question = strpos( $src, '?' );
		if ( false !== $question ) {
			$query = substr( $src, $question + 1 );
			$src   = substr( $src, 0, $question );
		}
		if ( '' === $src ) {
			$path  = (string) ( $base_parts['path'] ?? '/' );
			$query = null !== $query ? $query : ( $base_parts['query'] ?? null );
		} elseif ( '/' === $src[0] ) {
			$path = $src;
		} else {
			$dir  = (string) ( $base_parts['path'] ?? '/' );
			$dir  = substr( $dir, 0, (int) strrpos( $dir, '/' ) + 1 );
			$path = ( '' === $dir ? '/' : $dir ) . $src;
		}
		return self::build( $scheme, $authority, self::remove_dots( $path ), $query );
	}

	/**
	 * Joins the parts of an address.
	 *
	 * @param string      $scheme    Scheme.
	 * @param string      $authority Host and port.
	 * @param string      $path      Path.
	 * @param string|null $query     Query string.
	 * @return string
	 */
	private static function build( $scheme, $authority, $path, $query ) {
		return $scheme . '://' . $authority . ( '' === $path ? '/' : $path ) . ( null !== $query && '' !== $query ? '?' . $query : '' );
	}

	/**
	 * Removes "." and ".." segments from a path (RFC 3986, 5.2.4).
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function remove_dots( $path ) {
		$out = array();
		foreach ( explode( '/', $path ) as $segment ) {
			if ( '.' === $segment ) {
				continue;
			}
			if ( '..' === $segment ) {
				if ( count( $out ) > 1 ) {
					array_pop( $out );
				}
				continue;
			}
			$out[] = $segment;
		}
		$result = implode( '/', $out );
		if ( preg_match( '#/\.\.?$#', $path ) ) {
			$result .= '/';
		}
		return '' === $result || '/' !== $result[0] ? '/' . ltrim( $result, '/' ) : $result;
	}

	/**
	 * The inventory as sent, and its fingerprint (without the observation times).
	 *
	 * @param array<string, mixed> $state State.
	 * @return array{pages: list<array<string, mixed>>, hash: string}
	 */
	private static function inventory( array $state ) {
		$pages = array();
		$shape = array();
		foreach ( (array) ( $state['pages'] ?? array() ) as $page ) {
			if ( ! is_array( $page ) || empty( $page['page'] ) ) {
				continue;
			}
			$pages[] = $page;
			$shape[] = array( $page['page'], $page['url'], $page['scripts'], $page['inline'] );
		}
		$pages = array_slice( $pages, 0, 10 );
		return array(
			'pages' => $pages,
			'hash'  => hash( 'sha256', (string) wp_json_encode( $shape ) ),
		);
	}

	/**
	 * Reports the inventory when 15 minutes passed and it changed, or 6
	 * hours passed. Runs after a page was observed and with the hourly
	 * check-in. A failure never affects the page; the feature then waits
	 * before it tries again.
	 *
	 * @return void
	 */
	public static function report_if_due() {
		if ( ! Cloud::is_licensed() || ! Cloud::has( 'script_monitoring' ) || Services::waiting( 'script_monitoring' ) ) {
			return;
		}
		$state     = self::state();
		$inventory = self::inventory( $state );
		if ( ! $inventory['pages'] ) {
			return;
		}
		$since   = time() - (int) ( $state['reported_at'] ?? 0 );
		$changed = (string) ( $state['reported_hash'] ?? '' ) !== $inventory['hash'];
		if ( ! ( ( $changed && $since >= self::REPORT_CHANGED ) || $since >= self::REPORT_ANYWAY ) || ! self::lock() ) {
			return;
		}
		try {
			$response = Services::call( 'script_monitoring', '/v1/scripts/report', array( 'pages' => $inventory['pages'] ), self::TIMEOUT );
			if ( 204 === $response['status'] || 200 === $response['status'] ) {
				Services::succeeded( 'script_monitoring' );
				$state                  = self::state();
				$state['reported_at']   = time();
				$state['reported_hash'] = $inventory['hash'];
				self::save( $state );
				return;
			}
			Services::failed( 'script_monitoring', $response );
		} finally {
			self::unlock();
		}
	}

	/**
	 * The inventory on guard25 cloud (POST /v1/scripts/list).
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function inventory_from_cloud() {
		if ( ! Cloud::has( 'script_monitoring' ) ) {
			return Cloud::error( 'feature_not_in_plan' );
		}
		$response = Services::call( 'script_monitoring', '/v1/scripts/list', array() );
		if ( 200 !== $response['status'] ) {
			Services::failed( 'script_monitoring', $response );
			return Cloud::error( Services::error_code( $response ) );
		}
		Services::succeeded( 'script_monitoring' );
		return self::read_list( $response['body'] );
	}

	/**
	 * The list answer, checked.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array{learning_until: int, last_report: int, scripts: list<array<string, mixed>>, inline: list<array<string, mixed>>}
	 */
	public static function read_list( array $body ) {
		$time    = static function ( $value ) {
			$time = is_string( $value ) && '' !== $value ? strtotime( $value ) : false;
			return false === $time ? 0 : (int) $time;
		};
		$status  = static function ( $value ) {
			return in_array( $value, array( 'new', 'known', 'approved' ), true ) ? $value : 'new';
		};
		$text    = static function ( $value, $max ) {
			return is_string( $value ) ? mb_substr( sanitize_text_field( $value ), 0, $max ) : '';
		};
		$scripts = array();
		foreach ( isset( $body['scripts'] ) && is_array( $body['scripts'] ) ? array_slice( $body['scripts'], 0, 1000 ) : array() as $item ) {
			if ( ! is_array( $item ) || ! isset( $item['src'] ) || ! is_string( $item['src'] ) || ! preg_match( '#^https?://#i', $item['src'] ) ) {
				continue;
			}
			$pages = array();
			foreach ( isset( $item['pages'] ) && is_array( $item['pages'] ) ? $item['pages'] : array() as $page ) {
				if ( is_string( $page ) && preg_match( '/^[a-z][a-z0-9_]{0,31}$/', $page ) ) {
					$pages[] = $page;
				}
			}
			$scripts[] = array(
				'src'         => esc_url_raw( substr( $item['src'], 0, 2048 ) ),
				'host'        => $text( $item['host'] ?? '', 253 ),
				'pages'       => $pages,
				'integrity'   => ! empty( $item['integrity'] ),
				'status'      => $status( $item['status'] ?? null ),
				'reason'      => $text( $item['reason'] ?? '', 300 ),
				'approved_at' => $time( $item['approvedAt'] ?? null ),
				'changed_at'  => $time( $item['changedAt'] ?? null ),
				'first_seen'  => $time( $item['firstSeenAt'] ?? null ),
				'last_seen'   => $time( $item['lastSeenAt'] ?? null ),
			);
		}
		$inline = array();
		foreach ( isset( $body['inline'] ) && is_array( $body['inline'] ) ? array_slice( $body['inline'], 0, 1000 ) : array() as $item ) {
			if ( ! is_array( $item ) || ! isset( $item['hash'] ) || ! is_string( $item['hash'] ) || ! preg_match( '/^[0-9a-f]{64}$/', $item['hash'] ) ) {
				continue;
			}
			$inline[] = array(
				'page'       => isset( $item['page'] ) && is_string( $item['page'] ) && preg_match( '/^[a-z][a-z0-9_]{0,31}$/', $item['page'] ) ? $item['page'] : '',
				'hash'       => $item['hash'],
				'status'     => $status( $item['status'] ?? null ),
				'reason'     => $text( $item['reason'] ?? '', 300 ),
				'first_seen' => $time( $item['firstSeenAt'] ?? null ),
				'last_seen'  => $time( $item['lastSeenAt'] ?? null ),
			);
		}
		return array(
			'learning_until' => $time( $body['learningUntil'] ?? null ),
			'last_report'    => $time( $body['lastReportAt'] ?? null ),
			'scripts'        => $scripts,
			'inline'         => $inline,
		);
	}

	/**
	 * Approves items, or removes their approval (POST /v1/scripts/approve),
	 * and logs it.
	 *
	 * @param list<array<string, string>> $items    Items: host, src or inline.
	 * @param bool                        $approved Approve, or remove the approval.
	 * @param string                      $reason   Reason (3 to 300 characters; needed to approve).
	 * @return true|\WP_Error
	 */
	public static function approve( array $items, $approved, $reason ) {
		$reason = trim( (string) $reason );
		if ( ! $items || count( $items ) > 50 ) {
			return new \WP_Error( 'invalid_request', __( 'Choose between 1 and 50 items.', 'guard25' ) );
		}
		if ( $approved && ( mb_strlen( $reason ) < 3 || mb_strlen( $reason ) > 300 ) ) {
			return new \WP_Error( 'invalid_request', __( 'Give a reason of 3 to 300 characters, such as "Payment provider SDK".', 'guard25' ) );
		}
		$body = array(
			'items'    => array_values( $items ),
			'approved' => (bool) $approved,
		);
		if ( '' !== $reason ) {
			$body['reason'] = mb_substr( $reason, 0, 300 );
		}
		$response = Services::call( 'script_monitoring', '/v1/scripts/approve', $body );
		if ( 204 !== $response['status'] && 200 !== $response['status'] ) {
			Services::failed( 'script_monitoring', $response );
			return Cloud::error( Services::error_code( $response ) );
		}
		Services::succeeded( 'script_monitoring' );
		$names = array();
		foreach ( $items as $item ) {
			$names[] = (string) reset( $item );
		}
		Event_Log::log(
			$approved ? 'scripts_approved' : 'scripts_unapproved',
			Event_Log::HIGH,
			$approved
				/* translators: 1: approved items, 2: reason. */
				? sprintf( __( 'Scripts approved on guard25 cloud: %1$s. Reason: %2$s', 'guard25' ), implode( ', ', $names ), $reason )
				/* translators: %s: items. */
				: sprintf( __( 'Script approval removed on guard25 cloud: %s.', 'guard25' ), implode( ', ', $names ) ),
			array(
				'context' => array(
					'items'  => $items,
					'reason' => $reason,
				),
			)
		);
		return true;
	}

	/**
	 * Local state: when each page was observed, its scripts, the last report.
	 *
	 * @return array<string, mixed>
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		foreach ( array( 'observed', 'pages' ) as $key ) {
			if ( ! isset( $state[ $key ] ) || ! is_array( $state[ $key ] ) ) {
				$state[ $key ] = array();
			}
		}
		return $state;
	}

	/**
	 * Saves the state.
	 *
	 * @param array<string, mixed> $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, true );
	}

	/**
	 * A MySQL lock, so two reports never run at once.
	 *
	 * @return bool
	 */
	private static function lock() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Named lock, nothing to cache.
		return 1 === (int) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $wpdb->prefix . self::LOCK ) );
	}

	/**
	 * Releases the lock.
	 *
	 * @return void
	 */
	private static function unlock() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Named lock, nothing to cache.
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $wpdb->prefix . self::LOCK ) );
	}
}
