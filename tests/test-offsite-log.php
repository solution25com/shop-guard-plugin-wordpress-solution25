<?php
/**
 * Off-site activity log upload (activity upload contract v2).
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Cloud\Offsite_Log;
use guard25\Cloud\Services;
use guard25\Event_Log;

global $wpdb;

update_option( 'guard25_db_version', guard25\Installer::DB_VERSION );
$wpdb->query( 'DROP TABLE IF EXISTS ' . Event_Log::table() );
$wpdb->query( 'CREATE TABLE ' . Event_Log::table() . " (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info', user_id INTEGER NOT NULL DEFAULT 0, username TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', context TEXT NULL, created_at_gmt TEXT NOT NULL, offsite INTEGER NOT NULL DEFAULT 0, offsite_error TEXT NOT NULL DEFAULT '')" );

$guard25_add = static function ( $id, $offsite = Offsite_Log::PENDING, $type = 'login_failed' ) use ( $wpdb ) {
	$wpdb->insert(
		Event_Log::table(),
		array(
			'id'             => $id,
			'event_type'     => $type,
			'severity'       => 'low',
			'username'       => 'admin',
			'ip'             => '192.0.2.1',
			'message'        => 'm',
			'context'        => '{}',
			'created_at_gmt' => '2026-12-24 10:00:00',
			'offsite'        => $offsite,
		)
	);
};

$guard25_flag = static function ( $id ) use ( $wpdb ) {
	return (int) $wpdb->get_var( 'SELECT offsite FROM ' . Event_Log::table() . ' WHERE id = ' . (int) $id );
};

$guard25_calls = array();
$guard25_reply = static function ( callable $answer ) use ( &$guard25_calls ) {
	return static function ( array $body ) use ( $answer, &$guard25_calls ) {
		$guard25_calls[] = $body;
		return $answer( array_column( $body['events'], 'id' ) );
	};
};
$guard25_ok = static function ( array $received, array $rejected = array() ) {
	return array(
		'status' => 200,
		'body'   => array(
			'accepted' => count( $received ),
			'lastId'   => $received ? max( $received ) : 0,
			'received' => $received,
			'rejected' => $rejected,
		),
	);
};
$guard25_fresh = static function () use ( &$guard25_calls ) {
	$guard25_calls = array();
	delete_option( 'guard25_services' );
};

$guard25_fresh();
$guard25_add( 1 );
$guard25_add( 2 );
$guard25_add( 3 );
$guard25_add( 4, Offsite_Log::NONE );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return $guard25_ok(
				array( 1, 3 ),
				array(
					array(
						'id'     => 2,
						'reason' => 'invalid_context',
					),
				)
			);
		}
	)
);
guard25_same( 1, count( $guard25_calls ), 'one upload' );
guard25_same( array( 1, 2, 3 ), array_column( $guard25_calls[0]['events'], 'id' ), 'only pending events are sent, oldest first' );
guard25_check( 1 === preg_match( '/^[0-9a-f]{32}$/', $guard25_calls[0]['log'] ), 'upload names the log generation' );
guard25_same( array( Offsite_Log::SENT, Offsite_Log::FAILED, Offsite_Log::SENT ), array( $guard25_flag( 1 ), $guard25_flag( 2 ), $guard25_flag( 3 ) ), 'bad row between two good rows: good rows sent, bad row failed' );
guard25_same( 'invalid_context', $wpdb->get_var( 'SELECT offsite_error FROM ' . Event_Log::table() . ' WHERE id = 2' ), 'reason stored with the failed row' );
guard25_same( 1, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Event_Log::table() . ' WHERE id = 2' ), 'failed row kept locally' );
$guard25_refusal = $wpdb->get_results( 'SELECT * FROM ' . Event_Log::table() . " WHERE event_type = 'offsite_event_refused'" );
guard25_same( 1, count( (array) $guard25_refusal ), 'refusal recorded in the activity log' );
guard25_same( 2, (int) json_decode( $guard25_refusal[0]->context, true )['event_id'], 'refusal names the event' );
guard25_same( array( 'pending' => 0, 'failed' => 1 ), Offsite_Log::counts(), 'failed rows counted apart from sent rows' );
Offsite_Log::run( $guard25_reply( $guard25_ok ) );
guard25_same( 1, count( $guard25_calls ), 'failed rows are never retried' );

$guard25_fresh();
$guard25_add( 20 );
$guard25_add( 21 );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return $guard25_ok( $ids );
		}
	)
);
$guard25_add( 15 );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return $guard25_ok( $ids );
		}
	)
);
guard25_same( array( 15 ), array_column( $guard25_calls[1]['events'], 'id' ), 'late commit with a lower ID is still sent' );
guard25_same( Offsite_Log::SENT, $guard25_flag( 15 ), 'late commit marked sent' );

$guard25_fresh();
$guard25_add( 30 );
$guard25_add( 31 );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return $guard25_ok( array( 30, 30, 999 ) );
		}
	)
);
guard25_same( array( Offsite_Log::SENT, Offsite_Log::PENDING ), array( $guard25_flag( 30 ), $guard25_flag( 31 ) ), 'IDs in neither list stay pending; unknown IDs ignored' );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return $guard25_ok(
				array( 31, 30 ),
				array(
					array(
						'id'     => 30,
						'reason' => 'duplicate',
					),
				)
			);
		}
	)
);
guard25_same( array( 31 ), array_column( $guard25_calls[1]['events'], 'id' ), 'the pending row is retried alone' );
guard25_same( array( Offsite_Log::SENT, Offsite_Log::SENT ), array( $guard25_flag( 30 ), $guard25_flag( 31 ) ), 'duplicate replies change nothing' );
Offsite_Log::run( $guard25_reply( $guard25_ok ) );
guard25_same( 2, count( $guard25_calls ), 'nothing left to send' );

$guard25_fresh();
foreach ( array( 40, 41, 42, 43 ) as $guard25_id ) {
	$guard25_add( $guard25_id );
}
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) use ( $guard25_ok ) {
			return count( $ids ) > 2 ? array( 'status' => 413, 'body' => array() ) : $guard25_ok( $ids );
		}
	)
);
guard25_same( array( 4, 2, 2 ), array_map( 'count', array_column( $guard25_calls, 'events' ) ), '413 splits the batch' );
guard25_same( 0, Offsite_Log::counts()['pending'], 'all rows sent after the split' );

$guard25_fresh();
$guard25_add( 45 );
Offsite_Log::run(
	$guard25_reply(
		static function () {
			return array( 'status' => 413, 'body' => array() );
		}
	)
);
guard25_same( Offsite_Log::FAILED, $guard25_flag( 45 ), 'a single event that is too large is marked failed' );

$guard25_fresh();
$guard25_add( 50 );
$guard25_add( 51 );
Offsite_Log::run(
	$guard25_reply(
		static function ( $ids ) {
			return array(
				'status' => 200,
				'body'   => array(
					'accepted' => 2,
					'lastId'   => max( $ids ),
				),
			);
		}
	)
);
guard25_same( array( Offsite_Log::SENT, Offsite_Log::SENT ), array( $guard25_flag( 50 ), $guard25_flag( 51 ) ), 'old backend: lastId confirms the batch' );

$guard25_fresh();
$guard25_add( 52 );
Offsite_Log::run(
	$guard25_reply(
		static function () {
			return array(
				'status' => 200,
				'body'   => array( 'lastId' => 10 ),
			);
		}
	)
);
guard25_same( Offsite_Log::PENDING, $guard25_flag( 52 ), 'old backend: a lower lastId keeps the row pending' );
guard25_check( null !== Services::failure( 'activity_log' ), 'old backend: a lower lastId backs off' );

$guard25_fresh();
$wpdb->query( 'DELETE FROM ' . Event_Log::table() . " WHERE event_type = 'cloud_service_failed'" );
$guard25_add( 60 );
$guard25_add( 61 );
Offsite_Log::run(
	$guard25_reply(
		static function () {
			return array(
				'status' => 400,
				'body'   => array( 'error' => array( 'code' => 'invalid_request' ) ),
			);
		}
	)
);
guard25_same( array( Offsite_Log::PENDING, Offsite_Log::PENDING ), array( $guard25_flag( 60 ), $guard25_flag( 61 ) ), 'whole-request 400 keeps the rows pending' );
guard25_check( null !== Services::failure( 'activity_log' ), 'whole-request 400 backs off' );
guard25_same( 1, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Event_Log::table() . " WHERE event_type = 'cloud_service_failed'" ), 'whole-request 400 logs a warning' );

$guard25_fresh();
Offsite_Log::run(
	$guard25_reply(
		static function () {
			return array( 'status' => 503, 'body' => array() );
		}
	)
);
guard25_same( array( Offsite_Log::PENDING, Offsite_Log::PENDING ), array( $guard25_flag( 60 ), $guard25_flag( 61 ) ), '5xx keeps the rows pending' );
$guard25_fresh();
Offsite_Log::run(
	$guard25_reply(
		static function () {
			return array( 'status' => 0, 'body' => array() );
		}
	)
);
guard25_same( 3, Offsite_Log::counts()['pending'], 'network errors keep the rows pending' );

Offsite_Log::forget();
guard25_same( 0, Offsite_Log::counts()['pending'], 'removing the license drops the pending backlog' );

guard25_same( Offsite_Log::NONE, Offsite_Log::flag_for( 'login_failed', array() ), 'events are not pending without the plan' );

$guard25_generation = Offsite_Log::generation();
guard25_same( $guard25_generation, Offsite_Log::generation(), 'log generation is stable' );
$guard25_uninstall = (string) file_get_contents( GUARD25_PATH . 'uninstall.php' );
guard25_check( false !== strpos( $guard25_uninstall, "'" . Offsite_Log::OPTION_GENERATION . "'" ) && false !== strpos( $guard25_uninstall, 'guard25_events' ), 'uninstall deletes the log generation with the log table' );
delete_option( Offsite_Log::OPTION_GENERATION );
$guard25_new = Offsite_Log::generation();
guard25_check( 1 === preg_match( '/^[0-9a-f]{32}$/', $guard25_new ) && $guard25_new !== $guard25_generation, 'a reinstall gets a new log generation' );
update_option( Offsite_Log::OPTION_GENERATION, 'broken' );
guard25_check( 1 === preg_match( '/^[0-9a-f]{32}$/', Offsite_Log::generation() ), 'a damaged generation is replaced' );

$guard25_schema = (string) file_get_contents( GUARD25_PATH . 'includes/class-installer.php' );
guard25_check( false !== strpos( $guard25_schema, 'offsite tinyint(1) unsigned NOT NULL DEFAULT 0' ), 'existing rows are not pending after the upgrade' );

$guard25_fresh();
$guard25_add( 70 );
$guard25_add( 71 );
Offsite_Log::run(
	$guard25_reply(
		static function () use ( &$guard25_calls ) {
			$last = end( $guard25_calls );
			if ( isset( $last['log'] ) ) {
				return array( 'status' => 400, 'body' => array( 'error' => array( 'code' => 'invalid_request' ) ) );
			}
			return array( 'status' => 200, 'body' => array( 'lastId' => 71 ) );
		}
	)
);
guard25_same( array( Offsite_Log::SENT, Offsite_Log::SENT ), array( $guard25_flag( 70 ), $guard25_flag( 71 ) ), 'a backend without the log field still takes the upload' );
guard25_same( array( true, false ), array( isset( $guard25_calls[0]['log'] ), isset( $guard25_calls[1]['log'] ) ), 'the upload is repeated once without the log field' );
guard25_check( null === Services::failure( 'activity_log' ), 'a backend without the log field does not back off' );

foreach ( array( 79, 80, 81, 82, 83 ) as $guard25_id ) {
	$guard25_add( $guard25_id, Offsite_Log::NONE );
}
update_option( Offsite_Log::OPTION, array( 'cursor' => 81, 'final' => 0, 'resume' => 0, 'uploaded' => 5, 'gaps' => array( 79 => time() ) ) );
Offsite_Log::adopt_legacy_cursor();
guard25_same( array( Offsite_Log::PENDING, Offsite_Log::NONE, Offsite_Log::NONE, Offsite_Log::PENDING, Offsite_Log::PENDING ), array_map( $guard25_flag, array( 79, 80, 81, 82, 83 ) ), 'upgrade: events after the old cursor and open gaps stay waiting' );
guard25_same( array( 'uploaded' => 5 ), get_option( Offsite_Log::OPTION ), 'upgrade: the old cursor is dropped once adopted' );

foreach ( array( 91, 92, 93, 94 ) as $guard25_id ) {
	$guard25_add( $guard25_id, Offsite_Log::NONE );
}
update_option( 'guard25_settings', array( 'offsite_log' => false ) );
update_option( Offsite_Log::OPTION, array( 'cursor' => 90, 'final' => 92, 'resume' => 0 ) );
Offsite_Log::adopt_legacy_cursor();
guard25_same( array( Offsite_Log::PENDING, Offsite_Log::PENDING, Offsite_Log::NONE, Offsite_Log::NONE ), array_map( $guard25_flag, array( 91, 92, 93, 94 ) ), 'upgrade: switched off, only events up to the switch-off stay waiting' );
delete_option( 'guard25_settings' );
delete_option( Offsite_Log::OPTION );
