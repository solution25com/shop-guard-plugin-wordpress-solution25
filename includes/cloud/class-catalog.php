<?php
/**
 * @package guard25
 */

namespace guard25\Cloud;

defined( 'ABSPATH' ) || exit;

final class Catalog {

	const TRANSIENT = 'guard25_catalog';

	const CACHE_SECONDS = HOUR_IN_SECONDS;

	const RETRY_SECONDS = 5 * MINUTE_IN_SECONDS;

	const MAX_PLANS = 12;

	const MAX_FEATURES = 64;

	const MAX_TEXT = 128;

	/**
	 * @return array{available: bool, features: array<string, array{en: string, de: string}>}
	 */
	public static function get() {
		$cached = get_transient( self::TRANSIENT );
		if ( is_array( $cached ) && isset( $cached['available'], $cached['features'] ) && is_bool( $cached['available'] ) && is_array( $cached['features'] ) ) {
			return $cached;
		}
		$catalog = self::unavailable();
		if ( Cloud::is_configured() ) {
			$response = Client::get( '/v1/catalog' );
			if ( 200 === $response['status'] ) {
				$catalog = self::normalize( $response['body'] );
			}
		}
		set_transient( self::TRANSIENT, $catalog, $catalog['available'] ? self::CACHE_SECONDS : self::RETRY_SECONDS );
		return $catalog;
	}

	/**
	 * @param array<string, mixed> $body
	 * @return array{available: bool, features: array<string, array{en: string, de: string}>}
	 */
	public static function normalize( array $body ) {
		$product = null;
		foreach ( isset( $body['products'] ) && is_array( $body['products'] ) ? $body['products'] : array() as $entry ) {
			if ( is_array( $entry ) && Cloud::PRODUCT === ( $entry['id'] ?? null ) ) {
				$product = $entry;
				break;
			}
		}
		$included = array();
		$plans    = is_array( $product ) && isset( $product['plans'] ) && is_array( $product['plans'] ) ? array_slice( $product['plans'], 0, self::MAX_PLANS ) : array();
		foreach ( $plans as $plan ) {
			if ( is_array( $plan ) && isset( $plan['features'] ) && is_array( $plan['features'] ) ) {
				$included = array_merge( $included, array_filter( $plan['features'], 'is_string' ) );
			}
		}
		if ( ! $included ) {
			return self::unavailable();
		}
		$names    = array();
		$catalog  = isset( $body['features'] ) && is_array( $body['features'] ) ? array_slice( $body['features'], 0, self::MAX_FEATURES ) : array();
		$localize = static function ( $value ) {
			$value = is_array( $value ) ? $value : array();
			return array(
				'en' => self::text( $value['en'] ?? null ),
				'de' => self::text( $value['de'] ?? null ),
			);
		};
		foreach ( $catalog as $feature ) {
			if ( is_array( $feature ) && isset( $feature['id'] ) && is_string( $feature['id'] ) ) {
				$names[ $feature['id'] ] = $localize( $feature['name'] ?? null );
			}
		}
		$features = array();
		foreach ( array_intersect( Cloud::FEATURES, $included ) as $id ) {
			$features[ $id ] = $names[ $id ] ?? array(
				'en' => '',
				'de' => '',
			);
		}
		return array(
			'available' => (bool) $features,
			'features'  => $features,
		);
	}

	/**
	 * @param array{available: bool, features: array<string, array{en: string, de: string}>} $catalog
	 * @param string                                                                         $locale
	 * @return array<string, string>
	 */
	public static function key_features( array $catalog, $locale ) {
		$local = Cloud::feature_names();
		$lang  = 0 === strpos( strtolower( (string) $locale ), 'de' ) ? 'de' : 'en';
		$ids   = $catalog['available'] ? array_keys( $catalog['features'] ) : array_values( array_diff( Cloud::FEATURES, Cloud::FREE ) );
		$list  = array();
		foreach ( $ids as $id ) {
			if ( ! isset( $local[ $id ] ) ) {
				continue;
			}
			$name        = $catalog['available'] ? (string) ( $catalog['features'][ $id ][ $lang ] ?? '' ) : '';
			$list[ $id ] = '' !== $name ? $name : $local[ $id ];
		}
		return $list;
	}

	/**
	 * @return array{available: bool, features: array<string, array{en: string, de: string}>}
	 */
	private static function unavailable() {
		return array(
			'available' => false,
			'features'  => array(),
		);
	}

	/**
	 * @param mixed $value
	 * @return string
	 */
	private static function text( $value ) {
		if ( ! is_string( $value ) ) {
			return '';
		}
		$clean = trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/u', ' ', $value ) );
		return function_exists( 'mb_substr' ) ? mb_substr( $clean, 0, self::MAX_TEXT ) : substr( $clean, 0, self::MAX_TEXT );
	}
}
