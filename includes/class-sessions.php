<?php
/**
 * Login sessions of a user (WP_Session_Tokens): list them, end one or all
 * others, and end the other sessions after a two-factor change. Every
 * ended session is logged.
 *
 * Single sessions can be listed and ended with WordPress's own session
 * storage (user meta). With another storage (a session manager plugin) the
 * list stays empty and only "all other sessions" can be ended.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Session management.
 */
final class Sessions {

	/**
	 * User meta of WordPress's own session storage.
	 */
	const META = 'session_tokens';

	/**
	 * Two-factor events after which the other sessions of the user end.
	 */
	const TWO_FACTOR_EVENTS = array( 'twofa_enabled', 'twofa_disabled', 'twofa_codes_regenerated' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'guard25_event_logged', array( $this, 'on_event' ), 20, 5 );
	}

	/**
	 * Whether single sessions can be listed and ended.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function supported( $user_id ) {
		return \WP_Session_Tokens::get_instance( (int) $user_id ) instanceof \WP_User_Meta_Session_Tokens;
	}

	/**
	 * Verifier of the current session.
	 *
	 * @return string
	 */
	public static function current_verifier() {
		$token = wp_get_session_token();
		return '' !== (string) $token ? hash( 'sha256', $token ) : '';
	}

	/**
	 * Sessions of a user that have not expired, newest login first.
	 *
	 * @param int $user_id User ID.
	 * @return list<array{id: string, login: int, expiration: int, ip: string, ua: string, current: bool}>
	 */
	public static function all( $user_id ) {
		if ( ! self::supported( $user_id ) ) {
			return array();
		}
		$raw     = get_user_meta( (int) $user_id, self::META, true );
		$current = get_current_user_id() === (int) $user_id ? self::current_verifier() : '';
		$list    = array();
		foreach ( is_array( $raw ) ? $raw : array() as $verifier => $session ) {
			if ( ! is_array( $session ) || ! isset( $session['expiration'] ) || (int) $session['expiration'] < time() ) {
				continue;
			}
			$list[] = array(
				'id'         => (string) $verifier,
				'login'      => (int) ( $session['login'] ?? 0 ),
				'expiration' => (int) $session['expiration'],
				'ip'         => isset( $session['ip'] ) ? (string) $session['ip'] : '',
				'ua'         => isset( $session['ua'] ) ? substr( (string) $session['ua'], 0, 255 ) : '',
				'current'    => '' !== $current && hash_equals( $current, (string) $verifier ),
			);
		}
		usort(
			$list,
			static function ( $a, $b ) {
				return $b['login'] <=> $a['login'];
			}
		);
		return $list;
	}

	/**
	 * Ends one session (never the current one: that is a logout).
	 *
	 * @param int    $user_id  User ID.
	 * @param string $verifier Session ID (verifier).
	 * @return bool Whether a session ended.
	 */
	public static function end( $user_id, $verifier ) {
		$user_id  = (int) $user_id;
		$verifier = (string) $verifier;
		if ( ! preg_match( '/^[0-9a-f]{64}$/', $verifier ) || ! self::supported( $user_id ) ) {
			return false;
		}
		if ( get_current_user_id() === $user_id && hash_equals( self::current_verifier(), $verifier ) ) {
			return false;
		}
		$raw = get_user_meta( $user_id, self::META, true );
		if ( ! is_array( $raw ) || ! isset( $raw[ $verifier ] ) ) {
			return false;
		}
		$session = $raw[ $verifier ];
		unset( $raw[ $verifier ] );
		if ( $raw ) {
			update_user_meta( $user_id, self::META, $raw );
		} else {
			delete_user_meta( $user_id, self::META );
		}
		self::log( $user_id, 1, 'single', is_array( $session ) ? (string) ( $session['ip'] ?? '' ) : '' );
		return true;
	}

	/**
	 * Ends every session of a user but the current one (all of them when
	 * the user is not the one logged in).
	 *
	 * @param int    $user_id User ID.
	 * @param string $why     others, admin or two_factor.
	 * @return int Sessions ended.
	 */
	public static function end_others( $user_id, $why = 'others' ) {
		$user_id = (int) $user_id;
		$manager = \WP_Session_Tokens::get_instance( $user_id );
		$before  = count( $manager->get_all() );
		$own     = get_current_user_id() === $user_id && '' !== (string) wp_get_session_token();
		if ( $own ) {
			$manager->destroy_others( wp_get_session_token() );
		} else {
			$manager->destroy_all();
		}
		$ended = max( 0, $before - count( $manager->get_all() ) );
		if ( $ended > 0 ) {
			self::log( $user_id, $ended, $why, '' );
		}
		return $ended;
	}

	/**
	 * Ends the other sessions after the user changed their two-factor login.
	 *
	 * @param int    $event_id Event ID.
	 * @param string $type     Event type.
	 * @param string $severity Severity.
	 * @param string $message  Message.
	 * @param array  $args     User, IP and context.
	 * @return void
	 */
	public function on_event( $event_id, $type, $severity, $message, $args ) {
		if ( ! in_array( $type, self::TWO_FACTOR_EVENTS, true ) ) {
			return;
		}
		$user_id = isset( $args['user_id'] ) ? (int) $args['user_id'] : 0;
		if ( $user_id <= 0 || get_current_user_id() !== $user_id || '' === (string) wp_get_session_token() ) {
			return;
		}
		self::end_others( $user_id, 'two_factor' );
	}

	/**
	 * Logs ended sessions.
	 *
	 * @param int    $user_id User whose sessions ended.
	 * @param int    $count   Sessions ended.
	 * @param string $why     single, others, admin or two_factor.
	 * @param string $ip      Address of the ended session (single).
	 * @return void
	 */
	private static function log( $user_id, $count, $why, $ip ) {
		$user  = get_userdata( $user_id );
		$login = $user ? $user->user_login : '#' . $user_id;
		$actor = wp_get_current_user();
		$self  = $actor->exists() && (int) $actor->ID === (int) $user_id;
		if ( 'two_factor' === $why ) {
			/* translators: 1: number of sessions, 2: user login. */
			$text = sprintf( _n( '%1$d other session of %2$s ended after a two-factor change.', '%1$d other sessions of %2$s ended after a two-factor change.', $count, 'guard25' ), $count, $login );
		} elseif ( 'single' === $why ) {
			$text = $self
				/* translators: 1: user login, 2: IP address of the session. */
				? sprintf( __( '%1$s ended one of their sessions (%2$s).', 'guard25' ), $login, '' !== $ip ? $ip : '?' )
				/* translators: 1: user login, 2: IP address of the session, 3: administrator. */
				: sprintf( __( 'A session of %1$s (%2$s) was ended by %3$s.', 'guard25' ), $login, '' !== $ip ? $ip : '?', $actor->exists() ? $actor->user_login : 'WP-CLI' );
		} else {
			$text = $self
				/* translators: 1: user login, 2: number of sessions. */
				? sprintf( _n( '%1$s ended %2$d other session.', '%1$s ended %2$d other sessions.', $count, 'guard25' ), $login, $count )
				/* translators: 1: number of sessions, 2: user login, 3: administrator. */
				: sprintf( _n( '%1$d session of %2$s was ended by %3$s.', '%1$d sessions of %2$s were ended by %3$s.', $count, 'guard25' ), $count, $login, $actor->exists() ? $actor->user_login : 'WP-CLI' );
		}
		Event_Log::log(
			'session_ended',
			$self ? Event_Log::LOW : Event_Log::MEDIUM,
			$text,
			array(
				'context' => array(
					'target_user_id' => (int) $user_id,
					'sessions'       => (int) $count,
					'why'            => $why,
				),
			)
		);
	}
}
