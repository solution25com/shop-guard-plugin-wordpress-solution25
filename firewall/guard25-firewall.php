<?php
/**
 * guard25 firewall. Runs before WordPress loads (PHP auto_prepend_file), so a
 * blocked address costs no WordPress boot, no database query and no plugin.
 *
 * No WordPress function is available here. Everything it needs is in the
 * config file that guard25 writes (blocked addresses, the IP reputation
 * feed, the virtual patches, the allowlist, how to read the visitor's
 * address). Virtual patches apply to every address, allowlisted or not, and
 * never block the address itself. With a broken or
 * missing config or the emergency switch, it does nothing and WordPress runs
 * as usual.
 *
 * Emergency switch: create an empty file named "disabled" next to the
 * config file (wp-content/guard25/disabled).
 *
 * @package guard25
 */

if ( defined( 'GUARD25_FIREWALL_EARLY' ) ) {
	return;
}
define( 'GUARD25_FIREWALL_EARLY', true );

// phpcs:disable WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification, WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- Runs before WordPress: no WordPress functions exist yet.

( static function () {
	if ( PHP_SAPI === 'cli' || ! defined( 'GUARD25_FIREWALL_CONFIG' ) ) {
		return;
	}
	$dir = dirname( GUARD25_FIREWALL_CONFIG );
	if ( ! is_file( GUARD25_FIREWALL_CONFIG ) || file_exists( $dir . '/disabled' ) ) {
		return;
	}
	$config = @include GUARD25_FIREWALL_CONFIG;
	if ( ! is_array( $config ) ) {
		return;
	}
	if ( ! defined( 'GUARD25_FIREWALL_VPATCHES' ) ) {
		define( 'GUARD25_FIREWALL_VPATCHES', true );
	}

	$normalize = static function ( $ip ) {
		$ip = trim( (string) $ip );
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		if ( 16 === strlen( $packed ) && 0 === strpos( $packed, str_repeat( "\0", 10 ) . "\xff\xff" ) ) {
			$packed = substr( $packed, 12 );
		}
		$out = inet_ntop( $packed );
		return false === $out ? '' : $out;
	};

	$in_range = static function ( $ip, $range ) use ( $normalize ) {
		if ( false === strpos( $range, '/' ) ) {
			return $normalize( $range ) === $ip;
		}
		list( $subnet, $bits ) = explode( '/', $range, 2 );
		$ip_bin                = inet_pton( $ip );
		$subnet_bin            = inet_pton( $normalize( $subnet ) );
		if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}
		$bits      = (int) $bits;
		$bytes     = intdiv( $bits, 8 );
		$remainder = $bits % 8;
		if ( $bytes > 0 && substr( $ip_bin, 0, $bytes ) !== substr( $subnet_bin, 0, $bytes ) ) {
			return false;
		}
		if ( $remainder > 0 ) {
			$mask = ( 0xFF << ( 8 - $remainder ) ) & 0xFF;
			return ( ord( $ip_bin[ $bytes ] ) & $mask ) === ( ord( $subnet_bin[ $bytes ] ) & $mask );
		}
		return true;
	};

	$in_ranges = static function ( $ip, $ranges ) use ( $in_range ) {
		foreach ( (array) $ranges as $range ) {
			if ( $in_range( $ip, (string) $range ) ) {
				return true;
			}
		}
		return false;
	};

	// The visitor's address, read exactly like guard25 does inside WordPress.
	$ip     = isset( $_SERVER['REMOTE_ADDR'] ) ? $normalize( $_SERVER['REMOTE_ADDR'] ) : '';
	$source = isset( $config['ip_source'] ) ? (string) $config['ip_source'] : 'REMOTE_ADDR';
	if ( 'REMOTE_ADDR' !== $source && ! empty( $_SERVER[ $source ] ) ) {
		$candidates = array_map( 'trim', explode( ',', (string) $_SERVER[ $source ] ) );
		if ( 'HTTP_X_FORWARDED_FOR' === $source ) {
			foreach ( array_reverse( $candidates ) as $candidate ) {
				$candidate = $normalize( $candidate );
				if ( '' === $candidate || $in_ranges( $candidate, isset( $config['trusted_proxies'] ) ? $config['trusted_proxies'] : array() ) ) {
					continue;
				}
				$ip = $candidate;
				break;
			}
		} else {
			$candidate = $normalize( $candidates[0] );
			if ( '' !== $candidate ) {
				$ip = $candidate;
			}
		}
	}
	$uri    = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '/';
	$path   = (string) parse_url( $uri, PHP_URL_PATH );
	$script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? str_replace( '\\', '/', (string) $_SERVER['SCRIPT_FILENAME'] ) : '';
	$post   = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
	$login  = (bool) preg_match( '#/(?:wp-login|xmlrpc)\.php$#i', $path )
		|| ( $post && ( isset( $_POST['log'], $_POST['pwd'] ) || isset( $_POST['username'], $_POST['password'] ) ) );

	$record = static function ( array $fields ) use ( $ip, $uri, $dir ) {
		$log = $dir . '/firewall-log.php';
		if ( file_exists( $log ) && filesize( $log ) >= 1048576 ) {
			return;
		}
		$line = json_encode(
			$fields + array(
				't'  => time(),
				'ip' => $ip,
				'u'  => substr( $uri, 0, 200 ),
				'a'  => isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( (string) $_SERVER['HTTP_USER_AGENT'], 0, 150 ) : '',
			)
		);
		if ( ! file_exists( $log ) ) {
			@file_put_contents( $log, "<?php exit; ?>\n", LOCK_EX );
		}
		@file_put_contents( $log, $line . "\n", FILE_APPEND | LOCK_EX );
	};

	if ( ! empty( $config['vpatches'] ) && is_array( $config['vpatches'] ) && is_readable( __DIR__ . '/guard25-vpatch.php' ) ) {
		require_once __DIR__ . '/guard25-vpatch.php';
		$errors  = array();
		$request = guard25_vpatch_request( guard25_vpatch_needs_body( $config['vpatches'] ) );
		$patch   = guard25_vpatch_match( $config['vpatches'], $request, $errors );
		foreach ( array_unique( $errors ) as $error ) {
			$record(
				array(
					'r' => 'vpatch_error',
					'p' => substr( (string) $error, 0, 64 ),
				)
			);
		}
		if ( null !== $patch ) {
			$record(
				array(
					'r'  => 'vpatch',
					'p'  => substr( (string) $patch['id'], 0, 64 ),
					'm'  => substr( $request['method'], 0, 10 ),
					'pa' => substr( $request['path'], 0, 200 ),
				)
			);
			guard25_vpatch_deny( guard25_vpatch_wants_json( $request ) );
		}
	}

	if ( '' === $ip || $in_ranges( $ip, isset( $config['allowlist'] ) ? $config['allowlist'] : array() ) ) {
		return;
	}

	$deny = static function ( $reason, $message ) use ( $ip, $record ) {
		$record( array( 'r' => $reason ) );
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-Robots-Tag: noindex' );
		}
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>403 – Access denied</title></head>'
			. '<body style="font:16px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:640px;margin:80px auto;padding:0 20px;color:#1d2327">'
			. '<h1 style="color:#b32d2e">403 – Access denied</h1><p>' . htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' ) . '</p>'
			. '<p style="color:#646970;font-size:13px">guard25 firewall · ' . htmlspecialchars( $ip, ENT_QUOTES, 'UTF-8' ) . '</p></body></html>';
		exit;
	};

	// Addresses blocked on this site.
	if ( isset( $config['blocked'][ $ip ] ) ) {
		$until = (int) $config['blocked'][ $ip ];
		if ( ( 0 === $until || $until > time() ) && ( ( isset( $config['scope'] ) && 'site' === $config['scope'] ) || $login ) ) {
			$deny( 'blocked', 'ACCESS DENIED. Your IP address ' . $ip . ' has been blocked after repeated failed login attempts. This incident has been logged.' );
		}
	}

	// Known attackers from guard25 cloud: kept away from the login. Never
	// private or reserved addresses (guard25 leaves administrators' own
	// addresses out of the feed when it writes this config).
	$listed = static function ( $ip ) use ( $config, $in_ranges ) {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) || $in_ranges( $ip, array( '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', 'fc00::/7', 'fe80::/10' ) ) ) {
			return false;
		}
		return isset( $config['feed'][ $ip ] ) || ( ! empty( $config['feed_nets'] ) && $in_ranges( $ip, $config['feed_nets'] ) );
	};
	if ( $login && $listed( $ip ) ) {
		$deny( 'feed', 'ACCESS DENIED. Your IP address ' . $ip . ' is on guard25\'s list of addresses that attack websites, so it cannot log in here. If you are a customer, contact the shop.' );
	}

	if ( empty( $config['rules'] ) ) {
		return;
	}

	// PHP files in uploads never run.
	if ( '' !== $script && isset( $config['uploads'] ) && '' !== $config['uploads'] && 0 === strpos( $script, (string) $config['uploads'] ) ) {
		$deny( 'uploads_php', 'ACCESS DENIED. Running PHP files from the uploads folder is not allowed on this site.' );
	}

	// A few attacks that are never a legitimate request.
	$query = rawurldecode( rawurldecode( isset( $_SERVER['QUERY_STRING'] ) ? (string) $_SERVER['QUERY_STRING'] : '' ) );
	$rules = array(
		'traversal' => '#(?:\.\./|\.\.\\\\){2,}.*(?:etc/passwd|wp-config|proc/self)#i',
		'wrapper'   => '#(?:php://(?:input|filter)|data://text/plain;base64|expect://|phar://)#i',
		'sqli'      => '#\bunion(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select\b|\b(?:sleep|benchmark)\s*\(\s*\d#i',
		'xss'       => '#<\s*script\b|javascript\s*:\s*[a-z]|\bon(?:error|load)\s*=#i',
	);
	foreach ( $rules as $name => $regex ) {
		if ( '' !== $query && preg_match( $regex, $query ) ) {
			$deny( $name, 'ACCESS DENIED. This request looks like an attack and was stopped by the guard25 firewall.' );
		}
	}
} )();
