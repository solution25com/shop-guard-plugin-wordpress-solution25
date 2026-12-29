<?php
/**
 * Minimal stand-ins for the WordPress functions the tested classes use, so
 * the tests run with plain PHP: php tests/run.php
 *
 * @package guard25
 */

// phpcs:disable

$GLOBALS['guard25_test_root'] = sys_get_temp_dir() . '/guard25-tests-' . getmypid() . '-' . bin2hex( random_bytes( 4 ) );
mkdir( $GLOBALS['guard25_test_root'] . '/site/wp-content', 0777, true );
register_shutdown_function(
	static function () {
		$root = $GLOBALS['guard25_test_root'];
		if ( ! is_dir( $root ) ) {
			return;
		}
		$items = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $items as $item ) {
			@chmod( $item->getPathname(), 0777 );
			$item->isDir() && ! $item->isLink() ? @rmdir( $item->getPathname() ) : @unlink( $item->getPathname() );
		}
		@rmdir( $root );
	}
);
define( 'ABSPATH', $GLOBALS['guard25_test_root'] . '/site/' );
define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
define( 'GUARD25_PATH', dirname( __DIR__ ) . '/' );
define( 'GUARD25_VERSION', 'test' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'GUARD25_FILE', GUARD25_PATH . 'guard25.php' );

$GLOBALS['guard25_test_options'] = array();

function __( $text, $domain = 'default' ) {
	return $text;
}

function _n( $single, $plural, $number, $domain = 'default' ) {
	return 1 === (int) $number ? $single : $plural;
}

function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}

function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}

function sanitize_text_field( $text ) {
	return trim( preg_replace( '/[\r\n\t ]+/', ' ', strip_tags( (string) $text ) ) );
}

function esc_url_raw( $url ) {
	return (string) $url;
}

function wp_json_encode( $value ) {
	return json_encode( $value );
}

function wp_salt( $scheme = 'auth' ) {
	return 'test-salt-' . $scheme;
}

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['guard25_test_options'] ) ? $GLOBALS['guard25_test_options'][ $name ] : $default;
}

function apply_filters( $hook, $value ) {
	return $value;
}

function add_action() {
}

function add_filter() {
}

spl_autoload_register(
	static function ( $class ) {
		if ( 0 !== strpos( $class, 'guard25\\' ) ) {
			return;
		}
		$parts = explode( '\\', substr( $class, 8 ) );
		$name  = 'class-' . str_replace( '_', '-', strtolower( array_pop( $parts ) ) ) . '.php';
		$dir   = $parts ? strtolower( implode( '/', $parts ) ) . '/' : '';
		$file  = GUARD25_PATH . 'includes/' . $dir . $name;
		if ( is_file( $file ) ) {
			require $file;
		}
	}
);

$GLOBALS['guard25_test_failures'] = 0;
$GLOBALS['guard25_test_passed']   = 0;

function guard25_check( $condition, $label ) {
	if ( $condition ) {
		$GLOBALS['guard25_test_passed']++;
		return;
	}
	$GLOBALS['guard25_test_failures']++;
	fwrite( STDERR, "FAIL: {$label}\n" );
}

function guard25_same( $expected, $actual, $label ) {
	guard25_check( $expected === $actual, $label . ' (expected ' . var_export( $expected, true ) . ', got ' . var_export( $actual, true ) . ')' );
}

function wp_strip_all_tags( $text ) {
	return trim( strip_tags( (string) $text ) );
}

function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}

function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['guard25_test_options'][ $name ] = $value;
	return true;
}

function add_option( $name, $value = '', $deprecated = '', $autoload = null ) {
	if ( array_key_exists( $name, $GLOBALS['guard25_test_options'] ) ) {
		return false;
	}
	$GLOBALS['guard25_test_options'][ $name ] = $value;
	return true;
}

function delete_option( $name ) {
	unset( $GLOBALS['guard25_test_options'][ $name ] );
	return true;
}

function wp_normalize_path( $path ) {
	return str_replace( '\\', '/', (string) $path );
}

function trailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' ) . '/';
}

function untrailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' );
}

function wp_delete_file( $file ) {
	@unlink( $file );
}

function wp_mkdir_p( $dir ) {
	return is_dir( $dir ) || @mkdir( $dir, 0777, true );
}

function wp_generate_password( $length = 12, $special = true, $extra = false ) {
	return substr( bin2hex( random_bytes( $length ) ), 0, $length );
}

function wp_parse_args( $args, $defaults = array() ) {
	return array_merge( $defaults, (array) $args );
}

function wp_unslash( $value ) {
	return $value;
}

function wp_check_invalid_utf8( $text, $strip = false ) {
	return (string) $text;
}

function get_current_user_id() {
	return 0;
}

function get_userdata( $user_id ) {
	return false;
}

function user_can( $user, $capability ) {
	return false;
}

function get_role( $role ) {
	return null;
}

function do_action() {
}

function wp_next_scheduled( $hook ) {
	return false;
}

function wp_schedule_single_event( $timestamp, $hook ) {
	return true;
}

function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

class WP_Error {
	private $code;
	private $message;

	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}

	public function get_error_code() {
		return $this->code;
	}

	public function get_error_message() {
		return $this->message;
	}
}

class Guard25_Test_Wpdb {
	public $prefix    = 'wp_';
	public $insert_id = 0;
	public $pdo;

	public function __construct() {
		$this->pdo = new PDO( 'sqlite::memory:' );
		$this->pdo->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT );
	}

	public function prepare( $query, ...$args ) {
		if ( 1 === count( $args ) && is_array( $args[0] ) ) {
			$args = $args[0];
		}
		$pdo = $this->pdo;
		return preg_replace_callback(
			'/%[dsf]/',
			static function ( $match ) use ( &$args, $pdo ) {
				$value = array_shift( $args );
				if ( '%d' === $match[0] ) {
					return (string) (int) $value;
				}
				if ( '%f' === $match[0] ) {
					return (string) (float) $value;
				}
				return $pdo->quote( (string) $value );
			},
			$query
		);
	}

	public function query( $sql ) {
		$result = $this->pdo->exec( $sql );
		return false === $result ? false : (int) $result;
	}

	public function get_results( $sql ) {
		$statement = $this->pdo->query( $sql );
		return false === $statement ? null : $statement->fetchAll( PDO::FETCH_OBJ );
	}

	public function get_col( $sql ) {
		$statement = $this->pdo->query( $sql );
		return false === $statement ? array() : $statement->fetchAll( PDO::FETCH_COLUMN, 0 );
	}

	public function get_var( $sql ) {
		$statement = $this->pdo->query( $sql );
		$value     = false === $statement ? false : $statement->fetchColumn();
		return false === $value ? null : $value;
	}

	public function insert( $table, $data, $formats = array() ) {
		$columns   = array_keys( $data );
		$statement = $this->pdo->prepare( 'INSERT INTO ' . $table . ' (' . implode( ',', $columns ) . ') VALUES (' . implode( ',', array_fill( 0, count( $columns ), '?' ) ) . ')' );
		if ( false === $statement || ! $statement->execute( array_values( $data ) ) ) {
			return false;
		}
		$this->insert_id = (int) $this->pdo->lastInsertId();
		return 1;
	}
}

$GLOBALS['wpdb'] = new Guard25_Test_Wpdb();
