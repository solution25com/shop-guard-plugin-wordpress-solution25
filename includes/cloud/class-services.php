<?php
/**
 * Server features of the license service (guard25-backend, docs/API.md,
 * "Server features"): what they share.
 *
 * - Each call carries the access token, is made only when the plan has the
 *   feature, and is retried once with a renewed token when the service
 *   refuses the token (401/403).
 * - Failures are quiet: the first one of a feature is logged once, then the
 *   feature waits before it tries again (WP-Cron). Nothing here runs on a
 *   page view; all network work is cron or an explicit admin action, with
 *   the 10 second timeout of Client (30 seconds for the daily vulnerability
 *   check, which runs in WP-Cron only).
 * - The status panel of the License page: POST /v1/services/status during
 *   the check-in and "Check now", stored here; the page only reads it.
 * - monitorUrl, alertRecipients and alertChannels for the check-in.
 *
 * The features themselves: Offsite_Log, Ip_Reputation, Security_Reports,
 * Vulnerabilities, Alert_Channels, Scripts and Virtual_Patches. Uptime,
 * domain and blocklist monitoring and off-site alerts are done by the
 * service.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Shared request, failures, status and scheduling of the server features.
 */
final class Services {

	/**
	 * Option with the status copy and the failures (not autoloaded).
	 */
	const OPTION = 'guard25_services';

	/**
	 * Features the service sends emails for, to alertRecipients.
	 */
	const MAIL_FEATURES = array( 'email_alerts', 'offsite_alerts', 'uptime_monitoring', 'vulnerability_alerts', 'security_reports', 'domain_monitoring', 'blocklist_monitoring', 'script_monitoring', 'alert_channels' );

	/**
	 * Features the service needs the site's address for (monitorUrl).
	 */
	const MONITOR_FEATURES = array( 'uptime_monitoring', 'domain_monitoring', 'blocklist_monitoring', 'script_monitoring' );

	/**
	 * Most alert recipients the service accepts.
	 */
	const MAX_RECIPIENTS = 10;

	/**
	 * Whether the service could not be reached in this request: no further
	 * call waits for the timeout again.
	 *
	 * @var bool
	 */
	private static $down = false;

	/**
	 * Registers the features.
	 *
	 * @return void
	 */
	public static function register() {
		Offsite_Log::register();
		Ip_Reputation::register();
		Security_Reports::register();
		Vulnerabilities::register();
		Alert_Channels::register();
		Scripts::register();
		Virtual_Patches::register();
		add_action( 'init', array( self::class, 'schedule' ) );
	}

	/**
	 * Cron hooks of the features: hook => feature, recurrence, first run.
	 * The off-site log has none: it runs after new events and with the
	 * hourly check-in.
	 *
	 * @return array<string, array{0: string, 1: string, 2: int}>
	 */
	public static function cron_hooks() {
		return array(
			Ip_Reputation::CRON    => array( 'ip_reputation', 'hourly', 5 * MINUTE_IN_SECONDS ),
			Security_Reports::CRON => array( 'security_reports', 'daily', HOUR_IN_SECONDS ),
			Vulnerabilities::CRON  => array( 'vulnerability_alerts', 'daily', 15 * MINUTE_IN_SECONDS ),
			Virtual_Patches::CRON  => array( 'virtual_patching', Virtual_Patches::SCHEDULE, 2 * MINUTE_IN_SECONDS ),
		);
	}

	/**
	 * Every cron hook of the server features, for deactivation and uninstall.
	 *
	 * @return string[]
	 */
	public static function all_hooks() {
		return array_merge( array_keys( self::cron_hooks() ), array( Offsite_Log::CRON ) );
	}

	/**
	 * Keeps the cron hooks of the plan's features scheduled, and removes the others.
	 *
	 * @return void
	 */
	public static function schedule() {
		$configured = Cloud::is_configured();
		foreach ( self::cron_hooks() as $hook => $cron ) {
			$on   = $configured && Cloud::has( $cron[0] );
			$next = wp_next_scheduled( $hook );
			if ( $on && ! $next ) {
				wp_schedule_event( time() + $cron[2], $cron[1], $hook );
			} elseif ( ! $on && $next ) {
				wp_clear_scheduled_hook( $hook );
			}
		}
		if ( ! Offsite_Log::allowed() && wp_next_scheduled( Offsite_Log::CRON ) ) {
			wp_clear_scheduled_hook( Offsite_Log::CRON );
		}
	}

	/**
	 * Runs a daily job again in an hour after it failed.
	 *
	 * @param string $hook Cron hook.
	 * @return void
	 */
	public static function retry_later( $hook ) {
		$next = wp_next_scheduled( $hook );
		if ( ! $next || $next > time() + 2 * HOUR_IN_SECONDS ) {
			wp_schedule_single_event( time() + HOUR_IN_SECONDS, $hook );
		}
	}

	/*
	 * ---------------------------------------------------------------------
	 * Requests
	 * ---------------------------------------------------------------------
	 */

	/**
	 * POST to a server feature with the access token. When the service
	 * refuses the token (401, or 403 after a plan change), the token is
	 * renewed with a check-in and the call is made once more.
	 *
	 * Status -1 means it was not sent: the plan lacks the feature, there is
	 * no valid token, the feature waits after a failure, or the service was
	 * unreachable earlier in this request.
	 *
	 * @param string|null          $feature Feature the endpoint needs, or null for any active license.
	 * @param string               $path    Path, e.g. "/v1/activity".
	 * @param array<string, mixed> $body    Body.
	 * @param int                  $timeout Seconds to wait (Client's 10 unless the call runs in WP-Cron and needs longer).
	 * @return array{status: int, body: array<string, mixed>}
	 */
	public static function call( $feature, $path, array $body, $timeout = 10 ) {
		$skipped = array(
			'status' => -1,
			'body'   => array(),
		);
		if ( self::$down || ! Cloud::is_configured() || ! Cloud::is_licensed() ) {
			return $skipped;
		}
		if ( null !== $feature && ( ! Cloud::has( $feature ) || self::waiting( $feature ) ) ) {
			return $skipped;
		}
		$token = Cloud::access_token();
		if ( null === $token ) {
			return $skipped;
		}
		$response = Client::post( $path, $body, $token, $timeout );
		if ( in_array( $response['status'], array( 401, 403 ), true ) ) {
			$token = Cloud::access_token( true );
			if ( null === $token || ( null !== $feature && ! Cloud::has( $feature ) ) ) {
				return $response;
			}
			$response = Client::post( $path, $body, $token, $timeout );
		}
		if ( 0 === $response['status'] ) {
			self::$down = true;
		}
		return $response;
	}

	/**
	 * Error code of a failed answer, as the service names it.
	 *
	 * @param array{status: int, body: array<string, mixed>} $response Answer.
	 * @return string
	 */
	public static function error_code( array $response ) {
		$code = $response['body']['error']['code'] ?? null;
		if ( is_string( $code ) && preg_match( '/^[a-z][a-z0-9_]{0,63}$/', $code ) ) {
			return $code;
		}
		$by_status = array(
			0   => 'unavailable',
			400 => 'invalid_request',
			401 => 'invalid_token',
			403 => 'license_inactive',
			429 => 'rate_limited',
		);
		return $by_status[ $response['status'] ] ?? 'unavailable';
	}

	/**
	 * Remembers a failed call of a feature: logged the first time, then the
	 * feature waits before it tries again (unreachable or 503: 15 minutes,
	 * 429: 30 minutes, anything else: an hour). A call that was not sent
	 * (status -1) changes nothing.
	 *
	 * @param string                                         $feature  Feature.
	 * @param array{status: int, body: array<string, mixed>} $response Answer.
	 * @return void
	 */
	public static function failed( $feature, array $response ) {
		if ( $response['status'] < 0 ) {
			return;
		}
		$code  = self::error_code( $response );
		$wait  = in_array( $response['status'], array( 0, 502, 503, 504 ), true ) ? 15 * MINUTE_IN_SECONDS : ( 429 === $response['status'] ? 30 * MINUTE_IN_SECONDS : HOUR_IN_SECONDS );
		$state = self::state();
		$known = isset( $state['errors'][ $feature ] ) && is_array( $state['errors'][ $feature ] );

		$state['errors'][ $feature ] = array(
			'code'  => $code,
			'since' => $known ? (int) $state['errors'][ $feature ]['since'] : time(),
			'at'    => time(),
			'retry' => time() + $wait,
		);
		self::save( $state );

		if ( ! $known ) {
			$names = Cloud::feature_names();
			Event_Log::log(
				'cloud_service_failed',
				Event_Log::LOW,
				sprintf(
					/* translators: 1: feature name, 2: error message. */
					__( '%1$s: the guard25 service did not accept the request (%2$s). guard25 tries again later.', 'guard25' ),
					$names[ $feature ] ?? $feature,
					Cloud::error( $code )->get_error_message()
				),
				array(
					'user_id'  => 0,
					'username' => 'guard25',
					'ip'       => '',
					'context'  => array(
						'feature' => $feature,
						'status'  => (int) $response['status'],
						'code'    => $code,
					),
				)
			);
		}
	}

	/**
	 * Forgets the failure of a feature after a call worked.
	 *
	 * @param string $feature Feature.
	 * @return void
	 */
	public static function succeeded( $feature ) {
		$state = self::state();
		if ( isset( $state['errors'][ $feature ] ) ) {
			unset( $state['errors'][ $feature ] );
			self::save( $state );
		}
	}

	/**
	 * Whether a feature waits after a failure.
	 *
	 * @param string $feature Feature.
	 * @return bool
	 */
	public static function waiting( $feature ) {
		$error = self::failure( $feature );
		return null !== $error && $error['retry'] > time();
	}

	/**
	 * The current failure of a feature, or null.
	 *
	 * @param string $feature Feature.
	 * @return array{code: string, since: int, at: int, retry: int}|null
	 */
	public static function failure( $feature ) {
		$state = self::state();
		$error = $state['errors'][ $feature ] ?? null;
		if ( ! is_array( $error ) ) {
			return null;
		}
		return array(
			'code'  => (string) ( $error['code'] ?? 'unavailable' ),
			'since' => (int) ( $error['since'] ?? 0 ),
			'at'    => (int) ( $error['at'] ?? 0 ),
			'retry' => (int) ( $error['retry'] ?? 0 ),
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Check-in fields
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Fields the check-in adds: the address for uptime, domain, blocklist and
	 * script monitoring, where the service sends its emails about this site,
	 * and the Slack, Teams and webhook channels. The recipients are those of
	 * guard25's own email alerts (Settings → Email notifications, or the
	 * site's admin email), sent only with a plan the service emails for. The
	 * channels are sent only with alert channels in the plan, and always
	 * then, so removing the last one clears them on the service.
	 *
	 * @return array<string, mixed>
	 */
	public static function check_in_fields() {
		$fields   = array();
		$features = Cloud::entitlement()['features'];
		$url      = home_url( '/' );
		if ( array_intersect( self::MONITOR_FEATURES, $features ) && preg_match( '#^https?://#i', $url ) && strlen( $url ) <= 255 ) {
			$fields['monitorUrl'] = $url;
		}
		if ( array_intersect( self::MAIL_FEATURES, $features ) ) {
			$fields['alertRecipients'] = self::alert_recipients();
		}
		if ( in_array( 'alert_channels', $features, true ) ) {
			$fields['alertChannels'] = Alert_Channels::entries();
		}
		return $fields;
	}

	/**
	 * Email addresses of guard25's own alerts, lowercase, at most 10.
	 *
	 * @return list<string>
	 */
	public static function alert_recipients() {
		$emails = array();
		foreach ( \guard25\Settings::alert_recipients() as $email ) {
			$email = strtolower( trim( (string) $email ) );
			if ( '' !== $email && strlen( $email ) <= 254 && is_email( $email ) ) {
				$emails[ $email ] = true;
			}
		}
		return array_slice( array_keys( $emails ), 0, self::MAX_RECIPIENTS );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Status panel
	 * ---------------------------------------------------------------------
	 */

	/**
	 * After a license was installed: check in at once, so the service gets
	 * the monitor address and the alert recipients now, then read the status.
	 *
	 * @return void
	 */
	public static function after_connect() {
		Cloud::check_in();
		self::refresh_status();
	}

	/**
	 * Fetches the status of the server features and stores it for the
	 * License page. Runs with the hourly check-in and "Check now".
	 *
	 * @return void
	 */
	public static function refresh_status() {
		$response = self::call( null, '/v1/services/status', array() );
		if ( 200 !== $response['status'] ) {
			return;
		}
		$state           = self::state();
		$state['status'] = self::read_status( $response['body'] ) + array( 'at' => time() );
		self::save( $state );
	}

	/**
	 * The stored status, or null before the first one.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function status() {
		$state = self::state();
		return isset( $state['status'] ) && is_array( $state['status'] ) ? $state['status'] : null;
	}

	/**
	 * The status answer, checked and reduced to what the page shows. A
	 * section is null when the plan lacks its feature.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array<string, mixed>
	 */
	private static function read_status( array $body ) {
		$section = static function ( $key ) use ( $body ) {
			return isset( $body[ $key ] ) && is_array( $body[ $key ] ) ? $body[ $key ] : null;
		};

		$uptime = $section( 'uptime' );
		if ( null !== $uptime ) {
			$state  = isset( $uptime['state'] ) && in_array( $uptime['state'], array( 'up', 'down', 'unknown', 'unmonitorable' ), true ) ? $uptime['state'] : 'unknown';
			$uptime = array(
				'state'   => $state,
				'url'     => isset( $uptime['url'] ) && is_string( $uptime['url'] ) ? esc_url_raw( substr( $uptime['url'], 0, 255 ) ) : '',
				'since'   => self::time_of( $uptime['since'] ?? null ),
				'checked' => self::time_of( $uptime['lastCheckedAt'] ?? null ),
				'day'     => self::percent( $uptime['uptime24h'] ?? null ),
				'week'    => self::percent( $uptime['uptime7d'] ?? null ),
			);
		}

		$offsite = $section( 'offsiteLog' );
		if ( null !== $offsite ) {
			$offsite = array(
				'events' => self::count_of( $offsite['events'] ?? null ),
				'last'   => self::time_of( $offsite['lastEventAt'] ?? null ),
			);
		}

		$reports = $section( 'reports' );
		if ( null !== $reports ) {
			$reports = array(
				'sent' => self::time_of( $reports['lastSentAt'] ?? null ),
				'next' => self::time_of( $reports['nextAt'] ?? null ),
			);
		}

		$vulns = $section( 'vulnerabilities' );
		if ( null !== $vulns ) {
			$vulns = array(
				'checked'  => self::time_of( $vulns['checkedAt'] ?? null ),
				'affected' => self::count_of( $vulns['affected'] ?? null ),
			);
		}

		$reputation = $section( 'ipReputation' );
		if ( null !== $reputation ) {
			$reputation = array( 'entries' => self::count_of( $reputation['entries'] ?? null ) );
		}

		$alerts = $section( 'alerts' );
		if ( null !== $alerts ) {
			$masked = array();
			foreach ( isset( $alerts['recipients'] ) && is_array( $alerts['recipients'] ) ? array_slice( $alerts['recipients'], 0, self::MAX_RECIPIENTS ) : array() as $recipient ) {
				if ( is_string( $recipient ) && '' !== trim( $recipient ) ) {
					$masked[] = sanitize_text_field( substr( $recipient, 0, 254 ) );
				}
			}
			$alerts = array(
				'recipients' => $masked,
				'fallback'   => ! empty( $alerts['fallback'] ),
			);
		}

		return array(
			'uptime_monitoring'    => $uptime,
			'offsite_log'          => $offsite,
			'security_reports'     => $reports,
			'vulnerability_alerts' => $vulns,
			'ip_reputation'        => $reputation,
			'offsite_alerts'       => $alerts,
			'domain_monitoring'    => self::read_domain( $body ),
			'blocklist_monitoring' => self::read_blocklists( $body ),
			'script_monitoring'    => self::read_scripts( $body ),
			'alert_channels'       => self::read_channels( $body ),
			'virtual_patching'     => self::read_patches( $body ),
		);
	}

	/**
	 * A section of the status answer: null when the plan lacks it, false
	 * when the service did not send it (shown as unknown).
	 *
	 * @param array<string, mixed> $body Answer.
	 * @param string               $key  Section.
	 * @return array<string, mixed>|null|false
	 */
	private static function section_of( array $body, $key ) {
		if ( ! array_key_exists( $key, $body ) ) {
			return false;
		}
		return is_array( $body[ $key ] ) ? $body[ $key ] : null;
	}

	/**
	 * A state from a list of known states, else unknown.
	 *
	 * @param mixed    $value  Value.
	 * @param string[] $states Known states.
	 * @return string
	 */
	private static function state_of( $value, array $states ) {
		return is_string( $value ) && in_array( $value, $states, true ) ? $value : 'unknown';
	}

	/**
	 * Domain monitoring: certificate, DNS and registration.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array<string, mixed>|null
	 */
	private static function read_domain( array $body ) {
		$domain = self::section_of( $body, 'domain' );
		if ( false === $domain ) {
			return array( 'state' => 'unknown' );
		}
		if ( null === $domain ) {
			return null;
		}
		$cert = isset( $domain['certificate'] ) && is_array( $domain['certificate'] ) ? $domain['certificate'] : array();
		$dns  = isset( $domain['dns'] ) && is_array( $domain['dns'] ) ? $domain['dns'] : array();
		$reg  = isset( $domain['registration'] ) && is_array( $domain['registration'] ) ? $domain['registration'] : array();
		return array(
			'state'        => 'reported',
			'host'         => isset( $domain['host'] ) && is_string( $domain['host'] ) ? sanitize_text_field( substr( $domain['host'], 0, 253 ) ) : '',
			'certificate'  => array(
				'state'     => self::state_of( $cert['state'] ?? null, array( 'ok', 'expiring', 'expired', 'invalid' ) ),
				'valid_to'  => self::time_of( $cert['validTo'] ?? null ),
				'issuer'    => isset( $cert['issuer'] ) && is_string( $cert['issuer'] ) ? sanitize_text_field( mb_substr( $cert['issuer'], 0, 200 ) ) : '',
				'days_left' => isset( $cert['daysLeft'] ) && is_int( $cert['daysLeft'] ) ? $cert['daysLeft'] : null,
			),
			'dns'          => array(
				'state'      => self::state_of( $dns['state'] ?? null, array( 'ok', 'changed' ) ),
				'changed_at' => self::time_of( $dns['changedAt'] ?? null ),
			),
			'registration' => array(
				'state'      => self::state_of( $reg['state'] ?? null, array( 'ok', 'expiring' ) ),
				'expires_at' => self::time_of( $reg['expiresAt'] ?? null ),
				'days_left'  => isset( $reg['daysLeft'] ) && is_int( $reg['daysLeft'] ) ? $reg['daysLeft'] : null,
			),
		);
	}

	/**
	 * Blocklist monitoring: browser safety list and spam blocklists.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array<string, mixed>|null
	 */
	private static function read_blocklists( array $body ) {
		$lists = self::section_of( $body, 'blocklists' );
		if ( false === $lists ) {
			return array( 'state' => 'unknown' );
		}
		if ( null === $lists ) {
			return null;
		}
		$each = array();
		foreach ( isset( $lists['lists'] ) && is_array( $lists['lists'] ) ? array_slice( $lists['lists'], 0, 10 ) : array() as $list ) {
			if ( is_array( $list ) && isset( $list['id'] ) && in_array( $list['id'], array( 'browser', 'spam' ), true ) ) {
				$each[ $list['id'] ] = array(
					'state' => self::state_of( $list['state'] ?? null, array( 'clean', 'listed' ) ),
					'since' => self::time_of( $list['since'] ?? null ),
				);
			}
		}
		return array(
			'state'   => self::state_of( $lists['state'] ?? null, array( 'clean', 'listed' ) ),
			'checked' => self::time_of( $lists['checkedAt'] ?? null ),
			'lists'   => $each,
		);
	}

	/**
	 * Script monitoring.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array<string, mixed>|null
	 */
	private static function read_scripts( array $body ) {
		$scripts = self::section_of( $body, 'scripts' );
		if ( false === $scripts ) {
			return array( 'state' => 'unknown' );
		}
		if ( null === $scripts ) {
			return null;
		}
		return array(
			'state'          => self::state_of( $scripts['state'] ?? null, array( 'ok', 'alert', 'learning' ) ),
			'last_report'    => self::time_of( $scripts['lastReportAt'] ?? null ),
			'new_items'      => self::count_of( $scripts['newItems'] ?? null ),
			'learning_until' => self::time_of( $scripts['learningUntil'] ?? null ),
		);
	}

	/**
	 * Alert channels: type, host and delivery state of each.
	 *
	 * @param array<string, mixed> $body Answer.
	 * @return array<string, mixed>|null
	 */
	private static function read_channels( array $body ) {
		$channels = self::section_of( $body, 'alertChannels' );
		if ( false === $channels ) {
			return array( 'state' => 'unknown' );
		}
		if ( null === $channels ) {
			return null;
		}
		$each = array();
		foreach ( isset( $channels['channels'] ) && is_array( $channels['channels'] ) ? array_slice( $channels['channels'], 0, 5 ) : array() as $channel ) {
			if ( ! is_array( $channel ) || ! isset( $channel['type'] ) || ! in_array( $channel['type'], Alert_Channels::TYPES, true ) ) {
				continue;
			}
			$each[] = array(
				'type'       => $channel['type'],
				'host'       => isset( $channel['host'] ) && is_string( $channel['host'] ) ? sanitize_text_field( substr( $channel['host'], 0, 253 ) ) : '',
				'state'      => self::state_of( $channel['state'] ?? null, array( 'ok', 'failing' ) ),
				'delivered'  => self::time_of( $channel['lastDeliveredAt'] ?? null ),
				'last_error' => isset( $channel['lastError'] ) && is_string( $channel['lastError'] ) && preg_match( '/^[a-z0-9_]{1,64}$/', $channel['lastError'] ) ? $channel['lastError'] : '',
			);
		}
		return array(
			'state'    => 'reported',
			'channels' => $each,
		);
	}

	/**
	 * @param array<string, mixed> $body
	 * @return array<string, mixed>|null
	 */
	public static function read_patches( array $body ) {
		$patches = self::section_of( $body, 'virtualPatches' );
		if ( false === $patches ) {
			return array( 'state' => 'unknown' );
		}
		if ( null === $patches ) {
			return null;
		}
		return array(
			'state'     => 'reported',
			'available' => self::count_of( array_key_exists( 'available', $patches ) ? $patches['available'] : ( $patches['active'] ?? null ) ),
			'version'   => isset( $patches['version'] ) && is_string( $patches['version'] ) ? sanitize_text_field( substr( $patches['version'], 0, 64 ) ) : '',
		);
	}

	/**
	 * Unix time of an ISO 8601 value, or 0.
	 *
	 * @param mixed $value Value.
	 * @return int
	 */
	private static function time_of( $value ) {
		if ( ! is_string( $value ) || '' === $value ) {
			return 0;
		}
		$time = strtotime( $value );
		return false === $time ? 0 : $time;
	}

	/**
	 * A non-negative count, or null when unknown.
	 *
	 * @param mixed $value Value.
	 * @return int|null
	 */
	private static function count_of( $value ) {
		return is_int( $value ) && $value >= 0 ? $value : null;
	}

	/**
	 * A percentage 0 to 100, or null when unknown.
	 *
	 * @param mixed $value Value.
	 * @return float|null
	 */
	private static function percent( $value ) {
		return ( is_int( $value ) || is_float( $value ) ) && $value >= 0 && $value <= 100 ? (float) $value : null;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Storage
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Stored status and failures.
	 *
	 * @return array<string, mixed>
	 */
	private static function state() {
		$state = get_option( self::OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		if ( ! isset( $state['errors'] ) || ! is_array( $state['errors'] ) ) {
			$state['errors'] = array();
		}
		return $state;
	}

	/**
	 * Saves the status and failures.
	 *
	 * @param array<string, mixed> $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, false );
	}

	/**
	 * Removes everything the features stored, when the license is removed
	 * from this site. A license installed later starts afresh.
	 *
	 * @return void
	 */
	public static function forget() {
		foreach ( array( self::OPTION, Offsite_Log::OPTION, Ip_Reputation::OPTION, Ip_Reputation::OPTION_ADMIN_IPS, Security_Reports::OPTION, Vulnerabilities::OPTION, Scripts::OPTION, Virtual_Patches::OPTION ) as $option ) {
			delete_option( $option );
		}
		foreach ( self::all_hooks() as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
		Offsite_Log::forget();
		Ip_Reputation::flush();
	}
}
