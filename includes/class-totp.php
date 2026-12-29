<?php
/**
 * Time-based one-time passwords (RFC 6238), as used by authenticator apps.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * TOTP: SHA-1, 6 digits, 30-second steps (what every authenticator app supports).
 */
final class Totp {

	/**
	 * Digits per code.
	 */
	const DIGITS = 6;

	/**
	 * Seconds per code.
	 */
	const PERIOD = 30;

	/**
	 * Steps accepted before and after the current one, for clock drift.
	 */
	const WINDOW = 1;

	/**
	 * Base32 alphabet (RFC 4648).
	 */
	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * A new random secret: 160 bits, base32-encoded (32 characters).
	 *
	 * @return string
	 */
	public static function generate_secret() {
		return self::base32_encode( random_bytes( 20 ) );
	}

	/**
	 * Base32-encodes binary data, without padding.
	 *
	 * @param string $data Binary data.
	 * @return string
	 */
	public static function base32_encode( $data ) {
		$bits = '';
		$len  = strlen( $data );
		for ( $i = 0; $i < $len; $i++ ) {
			$bits .= str_pad( decbin( ord( $data[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}

		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= self::ALPHABET[ bindec( str_pad( $chunk, 5, '0', STR_PAD_RIGHT ) ) ];
		}
		return $out;
	}

	/**
	 * Decodes base32. Spaces, dashes and padding are ignored; case does not matter.
	 *
	 * @param string $text Base32 text.
	 * @return string|false Binary data, or false when the text is not base32.
	 */
	public static function base32_decode( $text ) {
		$text = strtoupper( preg_replace( '/[\s=-]+/', '', (string) $text ) );
		if ( '' === $text || strspn( $text, self::ALPHABET ) !== strlen( $text ) ) {
			return false;
		}

		$bits = '';
		$len  = strlen( $text );
		for ( $i = 0; $i < $len; $i++ ) {
			$bits .= str_pad( decbin( strpos( self::ALPHABET, $text[ $i ] ) ), 5, '0', STR_PAD_LEFT );
		}

		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( bindec( $byte ) );
			}
		}
		return $out;
	}

	/**
	 * The time step for a Unix timestamp.
	 *
	 * @param int|null $time Timestamp. Defaults to now.
	 * @return int
	 */
	public static function step( $time = null ) {
		return (int) floor( ( null === $time ? time() : (int) $time ) / self::PERIOD );
	}

	/**
	 * The code for one time step.
	 *
	 * @param string $key    Binary key (decoded secret).
	 * @param int    $step   Time step.
	 * @param int    $digits Number of digits.
	 * @return string
	 */
	public static function code( $key, $step, $digits = self::DIGITS ) {
		// 8-byte big-endian counter; pack('J') needs 64-bit PHP, so build it from two halves.
		$counter = pack( 'NN', ( $step >> 32 ) & 0xFFFFFFFF, $step & 0xFFFFFFFF );
		$hash    = hash_hmac( 'sha1', $counter, $key, true );
		$offset  = ord( $hash[19] ) & 0x0F;
		$value   = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xFF );

		return str_pad( (string) ( $value % ( 10 ** $digits ) ), $digits, '0', STR_PAD_LEFT );
	}

	/**
	 * Checks a code against the current step and its neighbours.
	 *
	 * @param string   $secret    Base32 secret.
	 * @param string   $code      Code typed by the user.
	 * @param int      $last_step Last step that was accepted; it and older steps are refused (no replay).
	 * @param int|null $time      Timestamp. Defaults to now.
	 * @return int|false The matching step, or false.
	 */
	public static function verify( $secret, $code, $last_step = 0, $time = null ) {
		$code = preg_replace( '/\s+/', '', (string) $code );
		if ( ! preg_match( '/^\d{' . self::DIGITS . '}$/', $code ) ) {
			return false;
		}

		$key = self::base32_decode( $secret );
		if ( false === $key || '' === $key ) {
			return false;
		}

		$now     = self::step( $time );
		$matched = false;
		for ( $step = $now - self::WINDOW; $step <= $now + self::WINDOW; $step++ ) {
			// Compare every step, so the time taken does not reveal which one matched.
			if ( hash_equals( self::code( $key, $step ), $code ) && $step > (int) $last_step && false === $matched ) {
				$matched = $step;
			}
		}
		return $matched;
	}

	/**
	 * The otpauth:// URI that authenticator apps read from the QR code.
	 *
	 * @param string $secret  Base32 secret.
	 * @param string $account Account name shown in the app.
	 * @param string $issuer  Site name shown in the app.
	 * @return string
	 */
	public static function uri( $secret, $account, $issuer ) {
		$issuer = str_replace( ':', '', $issuer );
		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account )
			. '?secret=' . $secret
			. '&issuer=' . rawurlencode( $issuer )
			. '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
	}
}
