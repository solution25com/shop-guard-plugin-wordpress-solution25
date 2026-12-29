<?php
/**
 * Cloud check of suspicious files: asks guard25 cloud about the
 * SHA-256 fingerprints of files the scan found suspicious. Never sends the
 * files.
 *
 * @package guard25
 */

namespace guard25\Scan;

use guard25\Cloud\Client;
use guard25\Cloud\Cloud;

defined( 'ABSPATH' ) || exit;

/**
 * Threat check.
 */
final class Threat_Check {

	/**
	 * Hashes per request (the service accepts at most 50).
	 */
	const BATCH = 50;

	/**
	 * Asks the license service about file fingerprints (Cloud check of
	 * suspicious files). Never sends the files.
	 *
	 * @param list<string> $hashes SHA-256 hashes, at most 500.
	 * @return array<string, array{verdict: string, name: string}>|\WP_Error Verdict by hash.
	 */
	public static function check( array $hashes ) {
		if ( ! Cloud::has( 'cloud_check' ) ) {
			return new \WP_Error( 'feature_not_in_plan', __( 'The cloud check of suspicious files is not in your plan.', 'guard25' ) );
		}
		$hashes = array_values( array_unique( array_filter( array_map( 'strtolower', array_map( 'strval', $hashes ) ), static function ( $hash ) {
			return (bool) preg_match( '/^[a-f0-9]{64}$/', $hash );
		} ) ) );
		$hashes = array_slice( $hashes, 0, 500 );
		if ( ! $hashes ) {
			return array();
		}
		$token = Cloud::access_token();
		if ( null === $token ) {
			return Cloud::error( 'license_inactive' );
		}

		$results = array();
		foreach ( array_chunk( $hashes, self::BATCH ) as $batch ) {
			$response = Client::post( '/v1/threat-check', array( 'hashes' => $batch ), $token );
			if ( in_array( $response['status'], array( 401, 403 ), true ) ) {
				$token = Cloud::access_token( true );
				if ( null === $token ) {
					return Cloud::error( 'license_inactive' );
				}
				$response = Client::post( '/v1/threat-check', array( 'hashes' => $batch ), $token );
			}
			if ( 200 !== $response['status'] ) {
				if ( $results ) {
					break;
				}
				return Cloud::error( Cloud::error_code( $response ) );
			}
			$found = isset( $response['body']['results'] ) && is_array( $response['body']['results'] ) ? $response['body']['results'] : array();
			foreach ( $found as $hash => $result ) {
				if ( is_string( $hash ) && preg_match( '/^[a-f0-9]{64}$/', $hash ) && is_array( $result ) && isset( $result['verdict'] ) ) {
					$results[ $hash ] = array(
						'verdict' => sanitize_key( (string) $result['verdict'] ),
						'name'    => '',
					);
				}
			}
		}
		return $results;
	}
}
