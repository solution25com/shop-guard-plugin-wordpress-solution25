<?php
/**
 * Leaked password lookup on guard25 cloud (POST /v1/passwords/range).
 *
 * @package guard25
 */

namespace guard25;

use guard25\Cloud\Services;

defined( 'ABSPATH' ) || exit;

/**
 * Leaked password client.
 *
 * Uses k-anonymity: only the first 5 characters of the password's SHA-1
 * hash are sent. guard25 cloud answers with every hash suffix of passwords
 * from known data breaches in that range (padded, so the size of the answer
 * reveals nothing) and the match is done here, so neither the password nor
 * its full hash leaves the server.
 */
final class Pwned_Passwords {

	/**
	 * Seconds a lookup may take (it runs during a login or password change).
	 */
	const TIMEOUT = 4;

	/**
	 * Results for this request, keyed by full SHA-1 hash, so one password
	 * validated by several hooks costs one request.
	 *
	 * @var array<string, int>
	 */
	private static $results = array();

	/**
	 * How often a password appears in known data breaches.
	 *
	 * @param string $password Plain-text password.
	 * @return int|null Number of times seen (0 = not found), or null when guard25 cloud could not answer.
	 */
	public static function times_seen( $password ) {
		$password = (string) $password;
		if ( '' === $password ) {
			return 0;
		}

		$hash = strtoupper( sha1( $password ) );
		if ( isset( self::$results[ $hash ] ) ) {
			return self::$results[ $hash ];
		}

		$prefix   = substr( $hash, 0, 5 );
		$suffix   = substr( $hash, 5 );
		$response = Services::call( 'leaked_passwords', '/v1/passwords/range', array( 'prefix' => $prefix ), self::TIMEOUT );
		if ( 200 !== $response['status'] || ! isset( $response['body']['suffixes'] ) || ! is_string( $response['body']['suffixes'] ) ) {
			Services::failed( 'leaked_passwords', $response );
			return null;
		}
		Services::succeeded( 'leaked_passwords' );

		$count = 0;
		foreach ( preg_split( '/\r\n|\r|\n/', $response['body']['suffixes'] ) as $line ) {
			$parts = explode( ':', trim( $line ), 2 );
			if ( 2 === count( $parts ) && hash_equals( $suffix, strtoupper( $parts[0] ) ) ) {
				$count = (int) $parts[1]; // Padding entries have a count of 0.
				break;
			}
		}

		self::$results[ $hash ] = $count;
		return $count;
	}
}
