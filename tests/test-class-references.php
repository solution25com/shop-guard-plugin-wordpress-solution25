<?php
/**
 * Qualified class names resolve to existing classes.
 *
 * @package guard25
 */

// phpcs:disable

$guard25_files = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( GUARD25_PATH . 'includes', FilesystemIterator::SKIP_DOTS ) );

foreach ( $guard25_files as $guard25_file ) {
	if ( 'php' !== $guard25_file->getExtension() ) {
		continue;
	}
	$guard25_tokens    = token_get_all( (string) file_get_contents( $guard25_file->getPathname() ) );
	$guard25_namespace = '';
	$guard25_imports   = array();
	$guard25_depth     = 0;
	foreach ( $guard25_tokens as $guard25_index => $guard25_token ) {
		if ( ! is_array( $guard25_token ) ) {
			if ( '{' === $guard25_token ) {
				$guard25_depth++;
			} elseif ( '}' === $guard25_token ) {
				$guard25_depth--;
			}
			continue;
		}
		if ( T_CURLY_OPEN === $guard25_token[0] || T_DOLLAR_OPEN_CURLY_BRACES === $guard25_token[0] ) {
			$guard25_depth++;
			continue;
		}
		if ( T_NAMESPACE === $guard25_token[0] ) {
			$guard25_namespace = trim( (string) ( $guard25_tokens[ $guard25_index + 2 ][1] ?? '' ) );
			continue;
		}
		if ( T_USE === $guard25_token[0] && 0 === $guard25_depth ) {
			$guard25_name = trim( (string) ( $guard25_tokens[ $guard25_index + 2 ][1] ?? '' ), '\\' );
			if ( '' !== $guard25_name && false !== strpos( $guard25_name, '\\' ) ) {
				$guard25_imports[ substr( $guard25_name, strrpos( $guard25_name, '\\' ) + 1 ) ] = $guard25_name;
			}
			continue;
		}
		if ( T_NAME_QUALIFIED !== $guard25_token[0] ) {
			continue;
		}
		$guard25_next = $guard25_tokens[ $guard25_index + 1 ] ?? '';
		if ( ! is_array( $guard25_next ) || T_DOUBLE_COLON !== $guard25_next[0] ) {
			continue;
		}
		$guard25_first = strstr( $guard25_token[1], '\\', true );
		$guard25_rest  = substr( $guard25_token[1], strlen( $guard25_first ) );
		$guard25_class = isset( $guard25_imports[ $guard25_first ] ) ? $guard25_imports[ $guard25_first ] . $guard25_rest : $guard25_namespace . '\\' . $guard25_token[1];
		guard25_check( class_exists( $guard25_class ), basename( $guard25_file->getPathname() ) . ' line ' . $guard25_token[2] . ': ' . $guard25_token[1] . ' resolves to ' . $guard25_class );
	}
}
