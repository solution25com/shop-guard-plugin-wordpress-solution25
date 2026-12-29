<?php
/**
 * Alert channel checks and the check-in payload.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Cloud\Alert_Channels;
use guard25\Cloud\Secret_Box;

guard25_same( 'https://hooks.slack.com/services/T0/B0/xyz', Alert_Channels::valid_url( 'slack', ' https://hooks.slack.com/services/T0/B0/xyz ' ), 'Slack webhook accepted' );
guard25_same( null, Alert_Channels::valid_url( 'slack', 'https://example.com/services/x' ), 'Slack must be hooks.slack.com' );
guard25_same( null, Alert_Channels::valid_url( 'slack', 'https://hooks.slack.com.evil.example/x' ), 'Slack look-alike refused' );
guard25_same( 'https://acme.webhook.office.com/webhookb2/x', Alert_Channels::valid_url( 'teams', 'https://acme.webhook.office.com/webhookb2/x' ), 'Teams accepted' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', 'http://example.com/hook' ), 'http refused' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', 'https://user:pass@example.com/hook' ), 'credentials refused' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', 'https://example.com:8443/hook' ), 'other port refused' );
guard25_same( 'https://example.com:443/hook', Alert_Channels::valid_url( 'webhook', 'https://example.com:443/hook' ), 'port 443 accepted' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', 'https://localhost/hook' ), 'host without a dot refused' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', "https://example.com/a\nb" ), 'control characters refused' );
guard25_same( null, Alert_Channels::valid_url( 'webhook', 'https://example.com/' . str_repeat( 'a', 2048 ) ), 'too long refused' );
guard25_same( null, Alert_Channels::valid_url( 'email', 'https://example.com/hook' ), 'unknown type refused' );

guard25_check( Alert_Channels::valid_secret( str_repeat( 'k', 16 ) ), '16 characters accepted' );
guard25_check( ! Alert_Channels::valid_secret( str_repeat( 'k', 15 ) ), '15 characters refused' );
guard25_check( ! Alert_Channels::valid_secret( str_repeat( 'k', 129 ) ), '129 characters refused' );
guard25_check( ! Alert_Channels::valid_secret( "secret-secret-\n-secret" ), 'line break refused' );

$sealed = array(
	'slack'          => Secret_Box::seal( 'https://hooks.slack.com/services/T0/B0/xyz' ),
	'teams'          => '',
	'webhook'        => Secret_Box::seal( 'https://example.com/hook' ),
	'webhook_secret' => Secret_Box::seal( 'a-long-enough-secret' ),
);
guard25_check( false === strpos( implode( '', $sealed ), 'example.com' ), 'stored values are encrypted' );
guard25_same(
	array(
		array(
			'type' => 'slack',
			'url'  => 'https://hooks.slack.com/services/T0/B0/xyz',
		),
		array(
			'type'   => 'webhook',
			'url'    => 'https://example.com/hook',
			'secret' => 'a-long-enough-secret',
		),
	),
	Alert_Channels::entries( $sealed ),
	'check-in payload (alertChannels)'
);
guard25_same(
	array(
		'slack'   => array(
			'host'   => 'hooks.slack.com',
			'secret' => false,
		),
		'webhook' => array(
			'host'   => 'example.com',
			'secret' => true,
		),
	),
	Alert_Channels::describe( $sealed ),
	'screens see only type, host and whether a secret is set'
);
$tampered          = $sealed;
$tampered['slack'] = 'g1:' . base64_encode( str_repeat( 'x', 60 ) );
guard25_same( array( 'webhook' ), array_column( Alert_Channels::entries( $tampered ), 'type' ), 'undecryptable value skipped' );
