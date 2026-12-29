<?php
/**
 * Email notifications.
 *
 * - Security alerts to the site owner (Settings → Email notifications, or
 *   the site's admin email): every security event at or above the chosen
 *   severity. guard25 cloud sends them (POST /v1/alerts) and holds back
 *   repeats of the same kind within the cooldown; it needs a plan with email
 *   alerts. Alerts the service did not take are sent again later.
 * - To users, about their own account (free, sent by the site): login from a
 *   new IP address, password changed, recovery code used.
 *
 * Alerts go out at the end of the request, so a login never waits for them.
 *
 * @package guard25
 */

namespace guard25;

use guard25\Cloud\Cloud;
use guard25\Cloud\Services;

defined( 'ABSPATH' ) || exit;

/**
 * Notifications.
 */
final class Notifications {

	/**
	 * Option with alerts guard25 cloud has not taken yet.
	 */
	const OPTION_PENDING = 'guard25_alerts_pending';

	/**
	 * Most alerts kept for a later try.
	 */
	const MAX_PENDING = 50;

	/**
	 * Events never emailed one by one.
	 */
	const QUIET = array( 'login_success', 'login_failed', 'twofa_failed', 'ip_unblocked' );

	/**
	 * Events that concern the user's own account.
	 */
	const USER_EVENTS = array( 'new_ip_login', 'password_changed', 'twofa_recovery_used' );

	/**
	 * Emails to users waiting for the end of the request.
	 *
	 * @var array<int, array{to: string[], subject: string, body: string}>
	 */
	private $queue = array();

	/**
	 * Alerts for guard25 cloud waiting for the end of the request.
	 *
	 * @var array<int, array<string, mixed>>
	 */
	private $alerts = array();

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'guard25_event_logged', array( $this, 'on_event' ), 10, 5 );
		add_action( 'shutdown', array( $this, 'flush' ) );
		add_action( Cloud::CRON, array( $this, 'send_pending' ), 20 );
	}

	/**
	 * Who gets the security alerts.
	 *
	 * @return string[]
	 */
	public static function recipients() {
		return Settings::alert_recipients();
	}

	/**
	 * Severity rank, low = 1 ... critical = 4.
	 *
	 * @param string $severity Severity.
	 * @return int
	 */
	private static function rank( $severity ) {
		$ranks = array(
			'info'     => 0,
			'low'      => 1,
			'medium'   => 2,
			'high'     => 3,
			'critical' => 4,
		);
		return isset( $ranks[ $severity ] ) ? $ranks[ $severity ] : 0;
	}

	/**
	 * Handles a logged event.
	 *
	 * @param int    $event_id Event ID.
	 * @param string $type     Event type.
	 * @param string $severity Severity.
	 * @param string $message  Message.
	 * @param array  $args     User, IP and context.
	 * @return void
	 */
	public function on_event( $event_id, $type, $severity, $message, $args ) {
		if ( Settings::get( 'notify_users' ) && in_array( $type, self::USER_EVENTS, true ) ) {
			$this->notify_user( $type, $args );
		}
		if ( ! Cloud::has( 'email_alerts' ) || in_array( $type, self::QUIET, true ) || (int) $event_id <= 0 ) {
			return;
		}
		if ( self::rank( $severity ) < max( 1, self::rank( (string) Settings::get( 'notify_min_severity' ) ) ) ) {
			return;
		}

		$types = Event_Log::event_types();
		$label = isset( $types[ $type ] ) ? $types[ $type ] : $type;
		$host  = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$lines = array(
			strtoupper( $severity ) . ' – ' . $label,
			'',
			wp_strip_all_tags( $message ),
			'',
			__( 'Site:', 'guard25' ) . ' ' . home_url(),
			__( 'Time:', 'guard25' ) . ' ' . wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
		);
		if ( ! empty( $args['username'] ) ) {
			$lines[] = __( 'User:', 'guard25' ) . ' ' . $args['username'];
		}
		if ( ! empty( $args['ip'] ) ) {
			$lines[] = __( 'IP address:', 'guard25' ) . ' ' . $args['ip'];
		}
		if ( 'scan_finished' === $type && ! empty( $args['context']['new'] ) ) {
			$lines[] = '';
			$lines[] = __( 'New problems:', 'guard25' );
			foreach ( array_slice( (array) $args['context']['new'], 0, 20 ) as $f ) {
				$lines[] = '- [' . strtoupper( (string) $f['severity'] ) . '] ' . $f['title'] . ( '' !== (string) $f['item'] ? ' – ' . $f['item'] : '' );
			}
			$lines[] = '';
			$lines[] = __( 'Details and what to do:', 'guard25' ) . ' ' . admin_url( 'admin.php?page=guard25-scan' );
		} elseif ( ! empty( $args['context']['changes'] ) && is_array( $args['context']['changes'] ) ) {
			$lines[] = '';
			foreach ( $args['context']['changes'] as $key => $change ) {
				$lines[] = sprintf( '%s: %s → %s', $key, self::show( $change['old'] ?? '' ), self::show( $change['new'] ?? '' ) );
			}
		}
		$lines[] = '';
		$lines[] = __( 'If you or your team did not cause this, act now: check the activity log, change administrator passwords and contact your developer.', 'guard25' );
		$lines[] = __( 'Activity log:', 'guard25' ) . ' ' . admin_url( 'admin.php?page=guard25-activity' );
		$lines[] = '';
		/* translators: %d: minutes. */
		$lines[] = sprintf( __( 'guard25 sends at most one email per kind of event every %d minutes. Change this under guard25 → Settings.', 'guard25' ), (int) Settings::get( 'notify_cooldown' ) );

		$this->alerts[] = array(
			'id'         => (int) $event_id,
			'event'      => substr( preg_replace( '/[^a-z0-9_.]/', '_', strtolower( $type ) ), 0, 100 ),
			'severity'   => in_array( $severity, array( 'low', 'medium', 'high', 'critical' ), true ) ? $severity : 'high',
			/* translators: 1: severity, 2: event, 3: site host. */
			'subject'    => mb_substr( sprintf( __( '[guard25] %1$s: %2$s on %3$s', 'guard25' ), strtoupper( $severity ), $label, $host ), 0, 200 ),
			'lines'      => array_map(
				static function ( $line ) {
					return mb_substr( (string) $line, 0, 1000 );
				},
				array_slice( $lines, 0, 80 )
			),
			'occurredAt' => gmdate( 'Y-m-d\TH:i:s\Z' ),
		);
	}

	/**
	 * Readable setting value.
	 *
	 * @param mixed $value Value.
	 * @return string
	 */
	private static function show( $value ) {
		if ( is_bool( $value ) ) {
			return $value ? 'on' : 'off';
		}
		if ( is_array( $value ) ) {
			return '[' . implode( ', ', array_map( 'strval', $value ) ) . ']';
		}
		return (string) $value;
	}

	/**
	 * Emails a user about their own account.
	 *
	 * @param string $type Event type.
	 * @param array  $args Event data.
	 * @return void
	 */
	private function notify_user( $type, $args ) {
		$user = get_userdata( isset( $args['user_id'] ) ? (int) $args['user_id'] : 0 );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return;
		}
		$bucket = 'guard25_ntfu_' . md5( $type . '|' . $user->ID );
		if ( get_transient( $bucket ) ) {
			return;
		}
		set_transient( $bucket, 1, 15 * MINUTE_IN_SECONDS );

		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$ip   = isset( $args['ip'] ) ? (string) $args['ip'] : '';
		$when = wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) );
		switch ( $type ) {
			case 'new_ip_login':
				/* translators: %s: site name. */
				$subject = sprintf( __( '[%s] New login to your account', 'guard25' ), $site );
				/* translators: 1: site name, 2: IP address, 3: date. */
				$text = sprintf( __( 'Someone logged in to your account on %1$s from an IP address you have not used before: %2$s, %3$s.', 'guard25' ), $site, $ip, $when );
				break;
			case 'password_changed':
				/* translators: %s: site name. */
				$subject = sprintf( __( '[%s] Your password was changed', 'guard25' ), $site );
				/* translators: 1: site name, 2: date. */
				$text = sprintf( __( 'The password of your account on %1$s was changed on %2$s.', 'guard25' ), $site, $when );
				break;
			default:
				/* translators: %s: site name. */
				$subject = sprintf( __( '[%s] A recovery code was used', 'guard25' ), $site );
				/* translators: 1: site name, 2: date. */
				$text = sprintf( __( 'Someone logged in to your account on %1$s with one of your two-factor recovery codes on %2$s. Each code works once.', 'guard25' ), $site, $when );
		}
		$this->queue[] = array(
			'to'      => array( $user->user_email ),
			'subject' => $subject,
			'body'    => implode(
				"\n",
				array(
					/* translators: %s: user's display name. */
					sprintf( __( 'Hello %s,', 'guard25' ), $user->display_name ),
					'',
					$text,
					'',
					__( 'If this was you, you can ignore this email.', 'guard25' ),
					__( 'If it was NOT you, your account is in danger: reset your password now and tell the site administrator.', 'guard25' ),
					wp_lostpassword_url(),
				)
			),
		);
	}

	/**
	 * Sends what this request queued: emails to users from the site, security
	 * alerts through guard25 cloud.
	 *
	 * @return void
	 */
	public function flush() {
		$queue       = $this->queue;
		$this->queue = array();
		foreach ( $queue as $mail ) {
			if ( $mail['to'] ) {
				self::mail( $mail['to'], $mail['subject'], $mail['body'] );
			}
		}
		$alerts       = $this->alerts;
		$this->alerts = array();
		if ( $alerts ) {
			self::deliver( $alerts );
		}
	}

	/**
	 * Hourly: alerts guard25 cloud did not take earlier.
	 *
	 * @return void
	 */
	public function send_pending() {
		self::deliver( array() );
	}

	/**
	 * Hands alerts (and the ones still pending) to guard25 cloud; keeps them
	 * for a later try when it does not answer.
	 *
	 * @param array<int, array<string, mixed>> $alerts New alerts.
	 * @return void
	 */
	private static function deliver( array $alerts ) {
		$pending = get_option( self::OPTION_PENDING, array() );
		$pending = is_array( $pending ) ? $pending : array();
		$all     = array_slice( array_merge( $pending, $alerts ), -self::MAX_PENDING );
		if ( ! $all ) {
			return;
		}
		if ( ! Cloud::has( 'email_alerts' ) ) {
			delete_option( self::OPTION_PENDING );
			return;
		}
		$response = Services::call(
			'email_alerts',
			'/v1/alerts',
			array(
				'cooldownMinutes' => max( 1, min( 1440, (int) Settings::get( 'notify_cooldown' ) ) ),
				'alerts'          => array_values( $all ),
			)
		);
		if ( 200 === $response['status'] ) {
			Services::succeeded( 'email_alerts' );
			delete_option( self::OPTION_PENDING );
			return;
		}
		Services::failed( 'email_alerts', $response );
		if ( 400 === $response['status'] ) {
			delete_option( self::OPTION_PENDING );
			return;
		}
		update_option( self::OPTION_PENDING, $all, false );
	}

	/**
	 * Sends one email. When WordPress's default sender is not a valid address
	 * (wordpress@localhost on local and intranet sites), the site's admin
	 * email is used, so security alerts are not lost.
	 *
	 * @param string[] $to      Recipients.
	 * @param string   $subject Subject.
	 * @param string   $body    Plain text.
	 * @return bool
	 */
	public static function mail( array $to, $subject, $body ) {
		$fix = static function ( $from ) {
			return false !== filter_var( $from, FILTER_VALIDATE_EMAIL ) ? $from : (string) get_option( 'admin_email' );
		};
		add_filter( 'wp_mail_from', $fix, 99 );
		$sent = wp_mail( $to, $subject, $body );
		remove_filter( 'wp_mail_from', $fix, 99 );
		return $sent;
	}
}
