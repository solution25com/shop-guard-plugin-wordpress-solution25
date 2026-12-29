<?php
/**
 * Detection of executable code and masking of secrets.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Critical_Changes;

guard25_same( array(), Critical_Changes::executable_code( '<p>Hello <strong>world</strong>, one <a href="https://x.example">link</a>.</p>' ), 'plain content has no code' );
guard25_same( array( '<script src="https://evil.example/s.js"></script>' ), Critical_Changes::executable_code( '<p>x</p><script src="https://evil.example/s.js"></script>' ), 'script tag' );
guard25_same( array( '<img src=x onerror="alert(1)">' ), Critical_Changes::executable_code( '<img src=x onerror="alert(1)">' ), 'event handler attribute' );
guard25_same( array( 'href="javascript:alert(1)' ), Critical_Changes::executable_code( '<a href="javascript:alert(1)">x</a>' ), 'javascript: link' );
guard25_same( array(), Critical_Changes::executable_code( '<p>Turn the oven on = 200 degrees</p>' ), 'text that looks like a handler outside a tag' );

guard25_same( array(), Critical_Changes::added_code( '<script>a()</script>', '<p>new</p><script>a()</script>' ), 'existing code is not reported again' );
guard25_same( array( '<script>b()</script>' ), Critical_Changes::added_code( '<script>a()</script>', '<script>a()</script><script>b()</script>' ), 'only the added code' );

guard25_same( "a\nb\nc", Critical_Changes::text_of( array( 'x' => 'a', 'y' => array( 'b', 3, 'c' ) ) ), 'values flattened' );

guard25_same( array( '@import url(https://evil.example/x.css)' ), Critical_Changes::added_css( 'body{color:red}', 'body{color:red}@import url(https://evil.example/x.css);' ), 'CSS import' );
guard25_same( array(), Critical_Changes::added_css( '', 'body{background:url(/img/a.png)}' ), 'local CSS image is fine' );

$changes = Critical_Changes::changed_fields(
	array(
		'enabled'         => 'no',
		'title'           => 'Card',
		'secret_key'      => 'sk_live_old',
		'publishable_key' => 'pk_old',
		'api_password'    => 'old',
	),
	array(
		'enabled'         => 'yes',
		'title'           => 'Card',
		'secret_key'      => 'sk_live_new',
		'publishable_key' => 'pk_new',
		'api_password'    => 'new',
	)
);
guard25_same( array( 'enabled', 'secret_key', 'publishable_key', 'api_password' ), array_keys( $changes ), 'only changed fields' );
guard25_same( array( 'old' => 'no', 'new' => 'yes' ), $changes['enabled'], 'plain field shows values' );
guard25_check( false === strpos( json_encode( $changes ), 'sk_live' ) && false === strpos( json_encode( $changes ), 'pk_' ) && false === strpos( json_encode( $changes ), '"new":"new"' ), 'secret-like fields masked' );
guard25_same( 'script src=x', Critical_Changes::plain( '<script src=x>' ), 'snippets without angle brackets' );

$long = '<script>' . str_repeat( 'a();', 60 ) . '</script>';
guard25_same( 1, count( Critical_Changes::added_code( $long, str_replace( '</script>', 'skim();</script>', $long ) ) ), 'a change after the first 160 characters of a script is reported' );
