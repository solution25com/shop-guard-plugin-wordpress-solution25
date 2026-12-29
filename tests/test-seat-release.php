<?php
/**
 * Releasing the license seat when the plugin is deleted.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Cloud\Cloud;
use guard25\Cloud\Secret_Box;

$GLOBALS['guard25_test_requests'] = array();
$GLOBALS['guard25_test_answer']   = array( 'response' => array( 'code' => 204 ), 'body' => '' );

function wp_get_environment_type() {
	return 'production';
}

function wp_remote_request( $url, $args ) {
	$GLOBALS['guard25_test_requests'][] = array(
		'url'  => $url,
		'args' => $args,
	);
	return $GLOBALS['guard25_test_answer'];
}

function wp_remote_retrieve_response_code( $response ) {
	return $response['response']['code'];
}

function wp_remote_retrieve_body( $response ) {
	return $response['body'];
}

function home_url() {
	return 'https://shop.example';
}

guard25_same( false, Cloud::release_seat(), 'nothing to release without a license' );
guard25_same( 0, count( $GLOBALS['guard25_test_requests'] ), 'no request without a license' );

update_option(
	Cloud::OPTION,
	array(
		'license_key' => Secret_Box::seal( 'S25-WP-AAAAAA-BBBBBB-CCCCCC-DDDDDD' ),
		'instance_id' => 'abc-123',
		'status'      => 'active',
		'key_hint'    => 'DDDD',
	)
);
guard25_same( false, Cloud::release_seat(), 'a copy on another domain never releases the seat of the original site' );
guard25_same( 0, count( $GLOBALS['guard25_test_requests'] ), 'no request from a copy on another domain' );

$guard25_instance = Cloud::instance_id();
update_option(
	Cloud::OPTION,
	array(
		'license_key' => Secret_Box::seal( 'S25-WP-AAAAAA-BBBBBB-CCCCCC-DDDDDD' ),
		'instance_id' => $guard25_instance,
		'status'      => 'active',
		'key_hint'    => 'DDDD',
	)
);
guard25_same( true, Cloud::release_seat(), 'seat released' );
$guard25_request = $GLOBALS['guard25_test_requests'][0];
guard25_check( '/v1/licenses/deactivate' === substr( $guard25_request['url'], -strlen( '/v1/licenses/deactivate' ) ), 'uses the deactivate endpoint' );
guard25_same( 3, $guard25_request['args']['timeout'], 'short timeout' );
guard25_same(
	array(
		'licenseKey' => 'S25-WP-AAAAAA-BBBBBB-CCCCCC-DDDDDD',
		'instanceId' => $guard25_instance,
		'product'    => Cloud::PRODUCT,
	),
	json_decode( $guard25_request['args']['body'], true ),
	'releases this instance'
);

$GLOBALS['guard25_test_answer'] = new WP_Error( 'http_request_failed', 'timeout' );
guard25_same( false, Cloud::release_seat(), 'a failed release is reported, never thrown' );
delete_option( Cloud::OPTION );

$guard25_uninstall = (string) file_get_contents( GUARD25_PATH . 'uninstall.php' );
guard25_check( false !== strpos( $guard25_uninstall, 'release_seat(' ), 'deleting the plugin releases the seat' );
guard25_check( strpos( $guard25_uninstall, 'release_seat(' ) < strpos( $guard25_uninstall, "delete_option( 'guard25_license' )" ), 'seat released before the license is removed' );
$guard25_installer = (string) file_get_contents( GUARD25_PATH . 'includes/class-installer.php' );
guard25_check( false === strpos( $guard25_installer, 'release_seat' ) && false === strpos( $guard25_installer, 'disconnect' ), 'deactivating the plugin keeps the seat' );
