<?php
/**
 * Runs every test-*.php file in this folder: php tests/run.php
 *
 * @package guard25
 */

// phpcs:disable

require __DIR__ . '/bootstrap.php';

foreach ( glob( __DIR__ . '/test-*.php' ) as $file ) {
	$before = $GLOBALS['guard25_test_failures'];
	require $file;
	echo basename( $file ) . ': ' . ( $GLOBALS['guard25_test_failures'] === $before ? 'ok' : 'FAILED' ) . "\n";
}

echo $GLOBALS['guard25_test_passed'] . ' checks passed, ' . $GLOBALS['guard25_test_failures'] . " failed\n";
exit( $GLOBALS['guard25_test_failures'] > 0 ? 1 : 0 );
