<?php
/**
 * Virtual patch matching (early firewall) and the bundle checks.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Cloud\Virtual_Patches;

require_once GUARD25_PATH . 'firewall/guard25-vpatch.php';

$parsed = Virtual_Patches::parse(
	array(
		array(
			'id'       => 'VP-1',
			'title'    => '<b>Example</b> upload',
			'cve'      => 'CVE-2026-1234',
			'severity' => 'critical',
			'methods'  => array( 'post' ),
			'path'     => '#^/wp-admin/admin-ajax\.php$#i',
			'query'    => null,
			'body'     => '#action=evil_upload#i',
			'headers'  => array( 'User-Agent' => '#curl#i' ),
		),
		array(
			'id'   => 'VP-2',
			'path' => '#^/shop/#',
			'query' => '#id=1 union select#i',
		),
		array(
			'id'   => 'VP-bad-delimiter',
			'path' => '/^x/',
		),
		array(
			'id'   => 'VP-no-path',
			'path' => null,
		),
		array(
			'id'   => 'VP-bad-flag',
			'path' => '#x#g',
		),
		array( 'id' => '../evil' ),
	)
);
guard25_same( array( 'VP-1', 'VP-2' ), array_column( $parsed['patches'], 'id' ), 'valid patches kept' );
guard25_same( array( 'VP-bad-delimiter', 'VP-no-path', 'VP-bad-flag' ), $parsed['rejected'], 'invalid patches rejected by id' );
guard25_same( array( 'POST' ), $parsed['patches'][0]['methods'], 'methods upper case' );
guard25_same( array( 'user-agent' => '#curl#i' ), $parsed['patches'][0]['headers'], 'header names lower case' );
guard25_same( 'Example upload', $parsed['patches'][0]['title'], 'title without tags' );

$patches = $parsed['patches'];
$request = static function ( $method, $path, $query, $body, $headers ) {
	return array(
		'method'  => $method,
		'path'    => $path,
		'query'   => $query,
		'body'    => $body,
		'headers' => $headers,
	);
};

$errors = array();
guard25_same( 'VP-1', guard25_vpatch_match( $patches, $request( 'POST', '/wp-admin/admin-ajax.php', '', 'action=evil_upload&x=1', array( 'user-agent' => 'curl/8' ) ), $errors )['id'] ?? null, 'all conditions match' );
guard25_same( null, guard25_vpatch_match( $patches, $request( 'GET', '/wp-admin/admin-ajax.php', '', 'action=evil_upload', array( 'user-agent' => 'curl/8' ) ), $errors ), 'method must match' );
guard25_same( null, guard25_vpatch_match( $patches, $request( 'POST', '/wp-admin/admin-ajax.php', '', 'action=evil_upload', array( 'user-agent' => 'Mozilla' ) ), $errors ), 'header must match' );
guard25_same( null, guard25_vpatch_match( $patches, $request( 'POST', '/wp-admin/admin-ajax.php', '', 'action=evil_upload', array() ), $errors ), 'missing header does not match' );
guard25_same( 'VP-1', guard25_vpatch_match( $patches, $request( 'POST', '/wp-admin/admin-ajax.php', '', 'action%3Devil_upload', array( 'user-agent' => 'curl' ) ), $errors )['id'] ?? null, 'body matched URL-decoded too' );
guard25_same( 'VP-2', guard25_vpatch_match( $patches, $request( 'GET', '/shop/item', 'id=1%20UNION%20SELECT%201', '', array() ), $errors )['id'] ?? null, 'query matched URL-decoded, any method' );
guard25_same( null, guard25_vpatch_match( $patches, $request( 'GET', '/shopping/item', 'id=1 union select', '', array() ), $errors ), 'path must match' );
guard25_same( 'VP-1', guard25_vpatch_match( $patches, $request( 'GET', '/wp-admin/admin-ajax.php', '_method=POST', 'action=evil_upload', array( 'user-agent' => 'curl/8' ) ), $errors )['id'] ?? null, '_method override counts as the method' );
guard25_same( 'VP-1', guard25_vpatch_match( $patches, $request( 'PUT', '/wp-admin/admin-ajax.php', '', 'action=evil_upload', array( 'user-agent' => 'curl/8', 'x-http-method-override' => 'post' ) ), $errors )['id'] ?? null, 'method override header counts as the method' );
guard25_same( array(), $errors, 'no regex errors' );

$errors  = array();
$broken  = array(
	array(
		'id'      => 'VP-broken',
		'methods' => array(),
		'path'    => '#(?:a+)+$#',
		'query'   => null,
		'body'    => null,
		'headers' => array(),
	),
);
$limit   = ini_get( 'pcre.backtrack_limit' );
ini_set( 'pcre.backtrack_limit', '10' );
guard25_same( null, guard25_vpatch_match( $broken, $request( 'GET', str_repeat( 'a', 40 ) . 'b', '', '', array() ), $errors ), 'regex error fails open' );
ini_set( 'pcre.backtrack_limit', $limit );
guard25_same( array( 'VP-broken' ), $errors, 'regex error reported' );

guard25_check( guard25_vpatch_wants_json( $request( 'POST', '/wp-json/wc/v3/x', '', '', array() ) ), 'REST wants JSON' );
guard25_check( guard25_vpatch_wants_json( $request( 'POST', '/wp-admin/admin-ajax.php', '', '', array() ) ), 'AJAX wants JSON' );
guard25_check( guard25_vpatch_wants_json( $request( 'GET', '/', 'rest_route=/wp/v2/users', '', array() ) ), 'rest_route wants JSON' );
guard25_check( guard25_vpatch_wants_json( $request( 'GET', '/x', '', '', array( 'accept' => 'application/json' ) ) ), 'Accept JSON wants JSON' );
guard25_check( ! guard25_vpatch_wants_json( $request( 'GET', '/shop/', '', '', array( 'accept' => 'text/html' ) ) ), 'page wants text' );

$keys = sodium_crypto_sign_keypair();
$sign = static function ( array $document ) use ( $keys ) {
	$bundle = rtrim( strtr( base64_encode( json_encode( $document ) ), '+/', '-_' ), '=' );
	return array(
		'bundle'    => $bundle,
		'signature' => rtrim( strtr( base64_encode( sodium_crypto_sign_detached( 'rules.v1.' . $bundle, sodium_crypto_sign_secretkey( $keys ) ) ), '+/', '-_' ), '=' ),
	);
};
$public = base64_encode( sodium_crypto_sign_publickey( $keys ) );
$doc    = array(
	'v'        => 1,
	'version'  => 'r1',
	'sid'      => 'site-1',
	'iat'      => time(),
	'exp'      => time() + 3600,
	'probes'   => array(),
	'vpatches' => array(),
);
guard25_same( 'r1', Virtual_Patches::verify_bundle( $sign( $doc ), 'site-1', $public )['version'] ?? null, 'signed bundle accepted' );
guard25_same( null, Virtual_Patches::verify_bundle( $sign( $doc ), 'site-2', $public ), 'bundle of another site refused' );
guard25_same( null, Virtual_Patches::verify_bundle( $sign( array( 'exp' => time() - 1 ) + $doc ), 'site-1', $public ), 'expired bundle refused' );
$tampered           = $sign( $doc );
$tampered['bundle'] = rtrim( strtr( base64_encode( json_encode( array( 'vpatches' => array( 'x' ) ) + $doc ) ), '+/', '-_' ), '=' );
guard25_same( null, Virtual_Patches::verify_bundle( $tampered, 'site-1', $public ), 'tampered bundle refused' );

$guard25_status = guard25\Cloud\Services::read_patches( array( 'virtualPatches' => array( 'active' => 3, 'version' => 'v7' ) ) );
guard25_same( 3, $guard25_status['available'], 'status: old field "active" read as available' );
guard25_same( 'v7', $guard25_status['version'], 'status: rules version read' );
guard25_same( 2, guard25\Cloud\Services::read_patches( array( 'virtualPatches' => array( 'available' => 2, 'active' => 9 ) ) )['available'], 'status: new field "available" wins' );
guard25_same( null, guard25\Cloud\Services::read_patches( array( 'virtualPatches' => array() ) )['available'], 'status: missing count stays unknown' );
guard25_same( 'unknown', guard25\Cloud\Services::read_patches( array() )['state'], 'status: missing section is unknown' );
