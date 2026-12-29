<?php
/**
 * Inline script shape hash and script extraction.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Cloud\Scripts;

guard25_same( hash( 'sha256', 'vara="";varb=0;' ), Scripts::shape_hash( 'var a = "x"; var b = 12;' ), 'shared vector' );
guard25_same( hash( 'sha256', 'vara="";varb=0;' ), Scripts::shape_hash( "var a = \"other\";\n\tvar b = 3.25;" ), 'texts and numbers do not change the shape' );
guard25_same( hash( 'sha256', "s='';t=``;" ), Scripts::shape_hash( "s = 'it\\'s'; t = `x \${y}`;" ), 'single quotes, escapes and template literals' );
guard25_same( hash( 'sha256', 'x="";' ), Scripts::shape_hash( 'x = "a \\" b";' ), 'escaped double quote' );
guard25_same( hash( 'sha256', 'a1=0;' ), Scripts::shape_hash( 'a1 = 1;' ), 'digits inside identifiers are kept (word boundary)' );
guard25_same( null, Scripts::shape_hash( "  \n\t " ), 'empty script has no hash' );
guard25_check( Scripts::shape_hash( 'var a = 1;' ) !== Scripts::shape_hash( 'var a = b;' ), 'different structure, different hash' );

$found = Scripts::extract(
	'<html><head><base href="https://shop.example/sub/">'
	. '<script src="js/app.js?v=3#x" integrity="sha384-abc"></script>'
	. '<script src="//cdn.example/lib.js"></script>'
	. '<script type="application/ld+json">{"a":1}</script>'
	. '<!-- <script src="https://hidden.example/x.js"></script> -->'
	. '<script>var a = "x"; var b = 12;</script>'
	. '<script type="module" src="/m.js"></script>'
	. '<script src="javascript:alert(1)"></script>'
	. '<scripts>no</scripts>'
	. '</head></html>',
	'https://shop.example/checkout/'
);
guard25_same(
	array(
		array(
			'src'       => 'https://shop.example/sub/js/app.js?v=3',
			'integrity' => true,
		),
		array(
			'src'       => 'https://cdn.example/lib.js',
			'integrity' => false,
		),
		array(
			'src'       => 'https://shop.example/m.js',
			'integrity' => false,
		),
	),
	$found['scripts'],
	'external scripts resolved, data blocks, comments and javascript: skipped'
);
guard25_same( array( hash( 'sha256', 'vara="";varb=0;' ) ), $found['inline'], 'inline hashes' );

guard25_same( 'https://a.example/p/x/z.js', Scripts::resolve( '../x/./y/../z.js', 'https://a.example/p/q/' ), 'dot segments' );
guard25_same( null, Scripts::resolve( 'data:text/javascript,1', 'https://a.example/' ), 'data: is not an address' );

$legacy = Scripts::extract( '<script type="text/jscript" src="https://skim.example/a.js"></script><script type="application/x-javascript">x()</script>', 'https://shop.example/checkout/' );
guard25_same( array( 'https://skim.example/a.js' ), array_column( $legacy['scripts'], 'src' ), 'legacy JavaScript MIME types count as executable' );
guard25_same( 1, count( $legacy['inline'] ), 'legacy inline JavaScript type is hashed' );
