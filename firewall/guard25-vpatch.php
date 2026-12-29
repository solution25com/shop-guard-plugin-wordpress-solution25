<?php
/**
 * Virtual patches of guard25 cloud: request matching shared by the firewall
 * before WordPress and by guard25 inside WordPress. No WordPress function is
 * used here.
 *
 * @package guard25
 */

// phpcs:disable WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification, WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- Runs before WordPress: no WordPress functions exist yet.

if ( ! function_exists( 'guard25_vpatch_valid_pattern' ) ) {
	/**
	 * Whether a pattern of a virtual patch is accepted: "#" delimiter, flags
	 * from imsxu, at most 2000 characters, and it compiles.
	 *
	 * @param mixed $pattern Pattern.
	 * @return bool
	 */
	function guard25_vpatch_valid_pattern( $pattern ) {
		if ( ! is_string( $pattern ) || strlen( $pattern ) < 2 || strlen( $pattern ) > 2000 ) {
			return false;
		}
		if ( 1 !== preg_match( '/^#.*#[imsxu]*$/s', $pattern ) ) {
			return false;
		}
		return false !== @preg_match( $pattern, '' );
	}
}

if ( ! function_exists( 'guard25_vpatch_request' ) ) {
	/**
	 * The current request as the virtual patches see it.
	 *
	 * @param bool $with_body Whether to read the body (first 64 KiB).
	 * @return array{method: string, path: string, query: string, body: string, headers: array<string, string>}
	 */
	function guard25_vpatch_request( $with_body ) {
		$uri     = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '/';
		$path    = (string) parse_url( $uri, PHP_URL_PATH );
		$headers = array();
		foreach ( $_SERVER as $key => $value ) {
			if ( ! is_string( $key ) || ! is_scalar( $value ) ) {
				continue;
			}
			if ( 0 === strpos( $key, 'HTTP_' ) ) {
				$headers[ strtolower( str_replace( '_', '-', substr( $key, 5 ) ) ) ] = (string) $value;
			} elseif ( 'CONTENT_TYPE' === $key || 'CONTENT_LENGTH' === $key ) {
				$headers[ strtolower( str_replace( '_', '-', $key ) ) ] = (string) $value;
			}
		}
		$body = '';
		if ( $with_body ) {
			$raw  = @file_get_contents( 'php://input', false, null, 0, 65536 );
			$body = is_string( $raw ) ? $raw : '';
			if ( '' === $body && ! empty( $_POST ) && is_array( $_POST ) ) {
				$body = substr( http_build_query( $_POST ), 0, 65536 );
			}
		}
		return array(
			'method'  => isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET',
			'path'    => rawurldecode( '' === $path ? '/' : $path ),
			'query'   => isset( $_SERVER['QUERY_STRING'] ) ? (string) $_SERVER['QUERY_STRING'] : '',
			'body'    => $body,
			'headers' => $headers,
		);
	}
}

if ( ! function_exists( 'guard25_vpatch_needs_body' ) ) {
	/**
	 * Whether any patch looks at the body.
	 *
	 * @param array<int, array<string, mixed>> $patches Patches.
	 * @return bool
	 */
	function guard25_vpatch_needs_body( array $patches ) {
		foreach ( $patches as $patch ) {
			if ( is_array( $patch ) && isset( $patch['body'] ) && is_string( $patch['body'] ) && '' !== $patch['body'] ) {
				return true;
			}
		}
		return false;
	}
}

if ( ! function_exists( 'guard25_vpatch_test' ) ) {
	/**
	 * Matches one pattern against one or more values.
	 *
	 * @param string   $pattern Pattern.
	 * @param string[] $values  Values; one match is enough.
	 * @return bool|null True on a match, false without one, null on a regex error.
	 */
	function guard25_vpatch_test( $pattern, array $values ) {
		foreach ( $values as $value ) {
			$result = @preg_match( $pattern, (string) $value );
			if ( false === $result ) {
				return null;
			}
			if ( 1 === $result ) {
				return true;
			}
		}
		return false;
	}
}

if ( ! function_exists( 'guard25_vpatch_match' ) ) {
	/**
	 * The first patch the request matches. A patch matches when its methods
	 * are empty or contain the method (HEAD also counts as GET, and a method
	 * override by _method or X-HTTP-Method-Override, which the REST API
	 * honours, counts as well), its path pattern matches the decoded
	 * path, and each of its query, body and header patterns that is set
	 * matches as well. A regex error counts as no match; the patch is added
	 * to $errors.
	 *
	 * @param array<int, array<string, mixed>> $patches Patches.
	 * @param array<string, mixed>             $request Request (guard25_vpatch_request()).
	 * @param string[]                         $errors  Patch IDs with a regex error (filled in).
	 * @return array<string, mixed>|null
	 */
	function guard25_vpatch_match( array $patches, array $request, array &$errors ) {
		$method  = strtoupper( (string) ( $request['method'] ?? 'GET' ) );
		$query   = (string) ( $request['query'] ?? '' );
		$body    = substr( (string) ( $request['body'] ?? '' ), 0, 65536 );
		$headers = isset( $request['headers'] ) && is_array( $request['headers'] ) ? array_change_key_case( $request['headers'], CASE_LOWER ) : array();
		$as      = array( $method );
		if ( 'HEAD' === $method ) {
			$as[] = 'GET';
		}
		$params = array();
		parse_str( $query, $params );
		if ( isset( $params['_method'] ) && is_string( $params['_method'] ) ) {
			$as[] = strtoupper( trim( $params['_method'] ) );
		}
		if ( isset( $headers['x-http-method-override'] ) ) {
			$as[] = strtoupper( trim( (string) $headers['x-http-method-override'] ) );
		}
		foreach ( $patches as $patch ) {
			if ( ! is_array( $patch ) || empty( $patch['id'] ) || ! isset( $patch['path'] ) || ! is_string( $patch['path'] ) ) {
				continue;
			}
			$methods = isset( $patch['methods'] ) && is_array( $patch['methods'] ) ? array_map( 'strtoupper', array_map( 'strval', $patch['methods'] ) ) : array();
			if ( $methods && ! array_intersect( $as, $methods ) ) {
				continue;
			}
			$checks = array( array( $patch['path'], array( (string) ( $request['path'] ?? '/' ) ) ) );
			if ( isset( $patch['query'] ) && is_string( $patch['query'] ) ) {
				$checks[] = array( $patch['query'], array( $query, urldecode( $query ) ) );
			}
			if ( isset( $patch['body'] ) && is_string( $patch['body'] ) ) {
				$checks[] = array( $patch['body'], array( $body, urldecode( $body ) ) );
			}
			if ( isset( $patch['headers'] ) && is_array( $patch['headers'] ) ) {
				foreach ( $patch['headers'] as $name => $pattern ) {
					if ( is_string( $pattern ) ) {
						$checks[] = array( $pattern, array( (string) ( $headers[ strtolower( (string) $name ) ] ?? '' ) ) );
					}
				}
			}
			$matched = true;
			foreach ( $checks as $check ) {
				$result = guard25_vpatch_test( (string) $check[0], $check[1] );
				if ( null === $result ) {
					$errors[] = (string) $patch['id'];
					$matched  = false;
					break;
				}
				if ( false === $result ) {
					$matched = false;
					break;
				}
			}
			if ( $matched ) {
				return $patch;
			}
		}
		return null;
	}
}

if ( ! function_exists( 'guard25_vpatch_wants_json' ) ) {
	/**
	 * Whether the blocked request expects JSON: REST API, AJAX or a JSON request.
	 *
	 * @param array<string, mixed> $request Request (guard25_vpatch_request()).
	 * @return bool
	 */
	function guard25_vpatch_wants_json( array $request ) {
		$path    = (string) ( $request['path'] ?? '' );
		$headers = isset( $request['headers'] ) && is_array( $request['headers'] ) ? $request['headers'] : array();
		if ( false !== strpos( $path, '/wp-json/' ) || '/wp-json' === substr( $path, -8 ) || '/admin-ajax.php' === substr( $path, -15 ) ) {
			return true;
		}
		if ( false !== strpos( (string) ( $request['query'] ?? '' ), 'rest_route=' ) ) {
			return true;
		}
		$accept = strtolower( (string) ( $headers['accept'] ?? '' ) );
		$type   = strtolower( (string) ( $headers['content-type'] ?? '' ) );
		return false !== strpos( $accept, 'json' ) || false !== strpos( $type, 'json' ) || 'xmlhttprequest' === strtolower( (string) ( $headers['x-requested-with'] ?? '' ) );
	}
}

if ( ! function_exists( 'guard25_vpatch_deny' ) ) {
	/**
	 * Answers a blocked request with 403 and stops.
	 *
	 * @param bool $json JSON answer.
	 * @return void
	 */
	function guard25_vpatch_deny( $json ) {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: ' . ( $json ? 'application/json' : 'text/plain' ) . '; charset=utf-8' );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-Robots-Tag: noindex' );
		}
		echo $json ? '{"errors":[{"status":"403","code":"GUARD25_REQUEST_BLOCKED"}]}' : "403 Forbidden\nThis request was blocked by the guard25 firewall.\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed text.
		exit;
	}
}
