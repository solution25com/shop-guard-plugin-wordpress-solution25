<?php
/**
 * @package guard25
 */

// phpcs:disable

use guard25\Admin\License_Page;
use guard25\Cloud\Catalog;
use guard25\Cloud\Cloud;

final class Guard25_Test_Redirect extends Exception {
}

if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $capability ) {
		return true;
	}
}

if ( ! function_exists( 'check_admin_referer' ) ) {
	function check_admin_referer( $action ) {
		return 1;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( $name, $value, $expiration = 0 ) {
		$GLOBALS['guard25_test_transients'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	function admin_url( $path = '' ) {
		return 'https://shop.example/wp-admin/' . $path;
	}
}

if ( ! function_exists( 'add_query_arg' ) ) {
	function add_query_arg( array $args, $url ) {
		return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $args );
	}
}

if ( ! function_exists( 'wp_safe_redirect' ) ) {
	function wp_safe_redirect( $location ) {
		throw new Guard25_Test_Redirect( $location );
	}
}

$guard25_catalog_body = array(
	'products' => array(
		array(
			'id'    => 'guard25-shopware',
			'plans' => array(
				array(
					'id'       => 'plan_sw',
					'name'     => 'Enterprise',
					'features' => array( 'two_factor', 'firewall' ),
				),
			),
		),
		array(
			'id'    => Cloud::PRODUCT,
			'plans' => array(
				array(
					'id'       => 'plan_wp',
					'name'     => 'Enterprise',
					'features' => array( 'uptime_monitoring', 'leaked_passwords', 'unknown_feature', 42, 'security_scan' ),
				),
			),
		),
	),
	'features' => array(
		array(
			'id'   => 'leaked_passwords',
			'name' => array(
				'en' => "Leaked\npasswords",
				'de' => 'Geleakte Passwörter',
			),
		),
		array(
			'id'   => 'uptime_monitoring',
			'name' => array( 'en' => 'Uptime' ),
		),
		array(
			'id'   => 'unknown_feature',
			'name' => array( 'en' => 'Unknown' ),
		),
	),
);

$guard25_catalog = Catalog::normalize( $guard25_catalog_body );
guard25_same( true, $guard25_catalog['available'], 'catalog with plans for this product is available' );
guard25_same( array( 'leaked_passwords', 'security_scan', 'uptime_monitoring' ), array_keys( $guard25_catalog['features'] ), 'only known features of this product, in the plugin order' );
guard25_same( 'Leaked passwords', $guard25_catalog['features']['leaked_passwords']['en'], 'control characters in names are replaced' );
guard25_same( '', $guard25_catalog['features']['uptime_monitoring']['de'], 'a missing translation stays empty' );
guard25_check( ! isset( $guard25_catalog['features']['two_factor'] ), 'features of another product are ignored' );
guard25_check( ! array_key_exists( 'plans', $guard25_catalog ) && ! array_key_exists( 'prices', $guard25_catalog ), 'no plan or price data is kept' );

$guard25_names = Catalog::key_features( $guard25_catalog, 'de_DE' );
guard25_same( 'Geleakte Passwörter', $guard25_names['leaked_passwords'], 'German admin gets the German catalog name' );
guard25_same( 'Uptime monitoring', $guard25_names['uptime_monitoring'], 'missing catalog name falls back to the local name' );
guard25_same( 'Security scan', $guard25_names['security_scan'], 'feature without catalog entry uses the local name' );
guard25_same( 'Leaked passwords', Catalog::key_features( $guard25_catalog, 'en_US' )['leaked_passwords'], 'other locales get the English name' );

guard25_same( false, Catalog::normalize( array( 'products' => array( array( 'id' => Cloud::PRODUCT, 'plans' => array() ) ) ) )['available'], 'no plans means unavailable' );
guard25_same( false, Catalog::normalize( array() )['available'], 'empty answer means unavailable' );
guard25_same( false, Catalog::normalize( array( 'products' => array( array( 'id' => Cloud::PRODUCT, 'plans' => array( array( 'features' => array( 'nope' ) ) ) ) ) ) )['available'], 'only unknown features means unavailable' );

$guard25_fallback = Catalog::key_features( array( 'available' => false, 'features' => array() ), 'en_US' );
guard25_same( array_values( array_diff( Cloud::FEATURES, Cloud::FREE ) ), array_keys( $guard25_fallback ), 'without the catalog the local cloud features are listed' );
guard25_check( ! array_intersect( Cloud::FREE, array_keys( $guard25_fallback ) ), 'the fallback leaves out the features that run without a key' );

$guard25_texts = License_Page::feature_descriptions();
guard25_same( array(), array_values( array_diff( Cloud::FEATURES, array_keys( $guard25_texts ) ) ), 'every feature has a description' );

delete_option( Cloud::OPTION );
$GLOBALS['guard25_test_transients'] = array();
$_POST                              = array(
	'action'      => 'guard25_cloud_install',
	'license_key' => 'not-a-key',
);
$guard25_redirect                   = '';
try {
	( new License_Page() )->handle_install();
} catch ( Guard25_Test_Redirect $guard25_exception ) {
	$guard25_redirect = $guard25_exception->getMessage();
}
$guard25_notice = $GLOBALS['guard25_test_transients']['guard25_license_notice_0'] ?? null;
guard25_check( false !== strpos( $guard25_redirect, 'page=guard25-license' ), 'install redirects back to the license page' );
guard25_same( 'error', $guard25_notice[0] ?? null, 'an invalid key is refused' );
guard25_same( Cloud::error( 'invalid_license_key' )->get_error_message(), $guard25_notice[1] ?? null, 'activation without a consent box goes on to check the key' );
guard25_same( 'key', $guard25_notice[2] ?? null, 'the error belongs to the key form' );
$_POST = array();
