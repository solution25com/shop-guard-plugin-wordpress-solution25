<?php
/**
 * Visitor IP detection and IP/CIDR helpers.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Request helpers.
 */
final class Request {

	/**
	 * Per-request cache of the client IP.
	 *
	 * @var string|null
	 */
	private static $client_ip = null;

	/**
	 * Returns the visitor's IP address, or '' when it cannot be determined.
	 *
	 * Proxy headers are only read when the site owner selected one in the
	 * settings, because any visitor can send them. For X-Forwarded-For the
	 * list is read from the right, skipping trusted proxies, so a client
	 * cannot spoof its address by adding entries on the left.
	 *
	 * @return string
	 */
	public static function client_ip() {
		if ( null !== self::$client_ip ) {
			return self::$client_ip;
		}

		// WP-CLI fakes REMOTE_ADDR as 127.0.0.1; there is no visitor.
		if ( self::is_cli() ) {
			self::$client_ip = '';
			return '';
		}

		$remote = isset( $_SERVER['REMOTE_ADDR'] )
			? self::normalize( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) )
			: '';

		$source = (string) Settings::get( 'ip_source' );
		$ip     = $remote;

		if ( 'REMOTE_ADDR' !== $source && ! empty( $_SERVER[ $source ] ) ) {
			$raw        = sanitize_text_field( wp_unslash( $_SERVER[ $source ] ) );
			$candidates = array_map( 'trim', explode( ',', $raw ) );

			if ( 'HTTP_X_FORWARDED_FOR' === $source ) {
				$trusted = (array) Settings::get( 'trusted_proxies' );
				foreach ( array_reverse( $candidates ) as $candidate ) {
					$candidate = self::normalize( $candidate );
					if ( '' === $candidate || self::ip_in_ranges( $candidate, $trusted ) ) {
						continue;
					}
					$ip = $candidate;
					break;
				}
			} else {
				$candidate = self::normalize( $candidates[0] );
				if ( '' !== $candidate ) {
					$ip = $candidate;
				}
			}
		}

		self::$client_ip = $ip;
		return $ip;
	}

	/**
	 * Whether this request runs in WP-CLI.
	 *
	 * @return bool
	 */
	public static function is_cli() {
		return defined( 'WP_CLI' ) && WP_CLI;
	}

	/**
	 * Returns the visitor's user agent, shortened.
	 *
	 * @return string
	 */
	public static function user_agent() {
		if ( empty( $_SERVER['HTTP_USER_AGENT'] ) ) {
			return '';
		}
		return substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 );
	}

	/**
	 * Validates and normalizes an IP address. IPv4-mapped IPv6 addresses
	 * (::ffff:1.2.3.4) become plain IPv4.
	 *
	 * @param string $ip Raw IP.
	 * @return string Normalized IP, or '' if invalid.
	 */
	public static function normalize( $ip ) {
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

		$normalized = inet_ntop( $packed );
		return false === $normalized ? '' : $normalized;
	}

	/**
	 * Validates and normalizes an IP address or CIDR range (1.2.3.0/24, 2001:db8::/32).
	 *
	 * @param string $range Raw value.
	 * @return string Normalized value, or '' if invalid.
	 */
	public static function normalize_range( $range ) {
		$range = trim( (string) $range );
		if ( false === strpos( $range, '/' ) ) {
			return self::normalize( $range );
		}

		list( $subnet, $bits ) = explode( '/', $range, 2 );
		$subnet                = self::normalize( $subnet );
		if ( '' === $subnet || ! ctype_digit( $bits ) ) {
			return '';
		}

		$max  = false === strpos( $subnet, ':' ) ? 32 : 128;
		$bits = (int) $bits;
		if ( $bits < 0 || $bits > $max ) {
			return '';
		}

		return $subnet . '/' . $bits;
	}

	/**
	 * Whether an IP matches any entry in a list of IPs and CIDR ranges.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IPs and ranges.
	 * @return bool
	 */
	public static function ip_in_ranges( $ip, $ranges ) {
		foreach ( (array) $ranges as $range ) {
			if ( self::ip_in_range( $ip, $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an IP matches one IP address or CIDR range.
	 *
	 * @param string $ip    IP address.
	 * @param string $range IP address or CIDR range.
	 * @return bool
	 */
	public static function ip_in_range( $ip, $range ) {
		$ip    = self::normalize( $ip );
		$range = self::normalize_range( $range );
		if ( '' === $ip || '' === $range ) {
			return false;
		}

		if ( false === strpos( $range, '/' ) ) {
			return $ip === $range;
		}

		list( $subnet, $bits ) = explode( '/', $range, 2 );
		$ip_bin                = inet_pton( $ip );
		$subnet_bin            = inet_pton( $subnet );
		if ( strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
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
			if ( ( ord( $ip_bin[ $bytes ] ) & $mask ) !== ( ord( $subnet_bin[ $bytes ] ) & $mask ) ) {
				return false;
			}
		}

		return true;
	}
}
