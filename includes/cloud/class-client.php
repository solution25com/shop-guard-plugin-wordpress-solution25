<?php
/**
 * HTTP calls to the license service.
 *
 * @package guard25
 */

namespace guard25\Cloud;

defined( 'ABSPATH' ) || exit;

/**
 * JSON client, as the Shopware plugin's BackendClient: the answer is the HTTP
 * status and the decoded body; status 0 when the service cannot be reached.
 */
final class Client {

	/**
	 * @param string              $path
	 * @param array<string,mixed> $body
	 * @param string|null         $token
	 * @param int                 $timeout
	 * @return array{status: int, body: array<string, mixed>}
	 */
	public static function post( $path, array $body, $token = null, $timeout = 10 ) {
		return self::request( 'POST', $path, $body ? wp_json_encode( $body ) : '{}', $token, $timeout );
	}

	/**
	 * @param string $path
	 * @param int    $timeout
	 * @return array{status: int, body: array<string, mixed>}
	 */
	public static function get( $path, $timeout = 5 ) {
		return self::request( 'GET', $path, null, null, $timeout );
	}

	/**
	 * @param string      $method
	 * @param string      $path
	 * @param string|null $body
	 * @param string|null $token
	 * @param int         $timeout
	 * @return array{status: int, body: array<string, mixed>}
	 */
	private static function request( $method, $path, $body, $token, $timeout ) {
		$headers = array(
			'Accept'     => 'application/json',
			'User-Agent' => 'guard25/' . GUARD25_VERSION . ' (WordPress)',
		);
		if ( null !== $body ) {
			$headers['Content-Type'] = 'application/json';
		}
		if ( null !== $token ) {
			$headers['Authorization'] = 'Bearer ' . $token;
		}
		$args = array(
			'method'              => $method,
			'headers'             => $headers,
			'timeout'             => max( 1, (int) $timeout ),
			'redirection'         => 0,
			'sslverify'           => true,
			'limit_response_size' => 1048576,
		);
		if ( null !== $body ) {
			$args['body'] = $body;
		}

		$response = wp_remote_request( Cloud::api_url() . $path, $args );
		if ( is_wp_error( $response ) ) {
			return array(
				'status' => 0,
				'body'   => array(),
			);
		}

		$status = (int) wp_remote_retrieve_response_code( $response );
		$data   = 204 === $status ? array() : json_decode( (string) wp_remote_retrieve_body( $response ), true );
		return array(
			'status' => $status,
			'body'   => is_array( $data ) ? $data : array(),
		);
	}
}
