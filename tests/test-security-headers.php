<?php
/**
 * Security header facts for the security scan.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Scan\Site_Facts;

guard25_same(
	array(
		'strict-transport-security' => 'max-age=31536000',
		'content-security-policy'   => null,
		'x-frame-options'           => 'SAMEORIGIN',
		'x-content-type-options'    => 'nosniff',
		'referrer-policy'           => null,
	),
	Site_Facts::security_headers(
		array(
			'Strict-Transport-Security' => '  max-age=31536000 ',
			'X-Frame-Options'           => array( 'SAMEORIGIN' ),
			'x-content-type-options'    => 'nosniff',
			'Referrer-Policy'           => '   ',
			'Server'                    => 'nginx',
		)
	),
	'five headers, trimmed, missing or empty as null, others left out'
);
guard25_same( 2000, strlen( Site_Facts::security_headers( array( 'content-security-policy' => str_repeat( 'a', 3000 ) ) )['content-security-policy'] ), 'values cut at 2000 characters' );
