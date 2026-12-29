<?php
/**
 * Virtual patches: request rules from guard25 cloud that stop attacks on
 * known vulnerabilities before the plugin or theme is updated.
 *
 * Every 6 hours the site fetches the signed rules bundle (POST /v1/rules)
 * and keeps its "vpatches" when the signature, the site ID and the expiry
 * are valid. The firewall before WordPress enforces them; without it,
 * guard25 enforces them while it loads. A
 * match is answered with 403, logged at most once per address and patch
 * every 10 minutes, and never blocks the address. A pattern that fails at
 * runtime counts as no match.
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;
use guard25\Firewall;
use guard25\Request;

defined( 'ABSPATH' ) || exit;

/**
 * Virtual patches from the signed rules bundle.
 */
final class Virtual_Patches {

	/**
	 * Cron hook (every 6 hours).
	 */
	const CRON = 'guard25_virtual_patches';

	/**
	 * Cron recurrence of 6 hours.
	 */
	const SCHEDULE = 'guard25_six_hours';

	/**
	 * Option with the verified patches.
	 */
	const OPTION = 'guard25_virtual_patches';

	/**
	 * Prefix of the signed bundle.
	 */
	const SIGNING_PREFIX = 'rules.v1.';

	/**
	 * Most patches kept.
	 */
	const MAX_PATCHES = 500;

	/**
	 * Seconds between two log entries for one address and patch.
	 */
	const LOG_EVERY = 600;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_filter( 'cron_schedules', array( self::class, 'schedules' ) ); // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- Six hours.
		add_action( self::CRON, array( self::class, 'refresh' ) );
		add_action( 'guard25_license_changed', array( self::class, 'drop_if_not_allowed' ) );
		self::enforce();
	}

	/**
	 * Adds the 6 hour recurrence.
	 *
	 * @param array<string, array{interval: int, display: string}> $schedules Schedules.
	 * @return array<string, array{interval: int, display: string}>
	 */
	public static function schedules( $schedules ) {
		$schedules                   = (array) $schedules;
		$schedules[ self::SCHEDULE ] = array(
			'interval' => 6 * HOUR_IN_SECONDS,
			'display'  => 'Every 6 hours',
		);
		return $schedules;
	}

	/**
	 * Fetches the rules bundle and stores its virtual patches (cron). A
	 * failure keeps the stored patches until their bundle expires.
	 *
	 * @return void
	 */
	public static function refresh() {
		if ( ! Cloud::is_licensed() || ! Cloud::has( 'virtual_patching' ) ) {
			self::drop_if_not_allowed();
			return;
		}
		$response = Services::call( 'virtual_patching', '/v1/rules', array() );
		if ( 200 !== $response['status'] ) {
			Services::failed( 'virtual_patching', $response );
			self::drop_expired();
			return;
		}
		$document = self::verify_bundle( $response['body'], (string) Cloud::instance_id(), Cloud::public_key() );
		if ( null === $document ) {
			Services::failed(
				'virtual_patching',
				array(
					'status' => 502,
					'body'   => array( 'error' => array( 'code' => 'invalid_token' ) ),
				)
			);
			self::drop_expired();
			return;
		}
		Services::succeeded( 'virtual_patching' );
		$parsed = self::parse( isset( $document['vpatches'] ) && is_array( $document['vpatches'] ) ? $document['vpatches'] : array() );
		foreach ( $parsed['rejected'] as $id ) {
			self::log_error( $id );
		}
		self::save(
			array(
				'version'    => isset( $document['version'] ) && is_string( $document['version'] ) ? substr( sanitize_text_field( $document['version'] ), 0, 64 ) : '',
				'expires'    => (int) $document['exp'],
				'fetched_at' => time(),
				'patches'    => $parsed['patches'],
			)
		);
	}

	/**
	 * Verifies a rules answer {bundle, signature}: Ed25519 over
	 * "rules.v1.<bundle>" with the service's public key, the site ID and the
	 * expiry. Returns the decoded bundle.
	 *
	 * @param array<string, mixed> $body        Answer.
	 * @param string               $instance_id Site ID the bundle must be for.
	 * @param string               $public_key  Public key (base64).
	 * @return array<string, mixed>|null
	 */
	public static function verify_bundle( array $body, $instance_id, $public_key ) {
		$bundle    = isset( $body['bundle'] ) && is_string( $body['bundle'] ) ? $body['bundle'] : '';
		$signature = isset( $body['signature'] ) && is_string( $body['signature'] ) ? self::b64url_decode( $body['signature'] ) : null;
		$json      = self::b64url_decode( $bundle );
		$key       = base64_decode( (string) $public_key, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key, not code.
		if ( '' === (string) $instance_id || null === $signature || null === $json || false === $key
			|| SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $key ) || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) ) {
			return null;
		}
		try {
			$ok = sodium_crypto_sign_verify_detached( $signature, self::SIGNING_PREFIX . $bundle, $key );
		} catch ( \Throwable $e ) {
			$ok = false;
		}
		if ( ! $ok ) {
			return null;
		}
		$document = json_decode( $json, true );
		if ( ! is_array( $document ) || 1 !== ( $document['v'] ?? null ) || ! is_string( $document['sid'] ?? null )
			|| ! hash_equals( (string) $instance_id, $document['sid'] ) || ! is_int( $document['exp'] ?? null ) || $document['exp'] <= time() ) {
			return null;
		}
		return $document;
	}

	/**
	 * Checks the patches of a bundle and keeps the valid ones.
	 *
	 * @param array<int, mixed> $vpatches Patches as sent.
	 * @return array{patches: list<array<string, mixed>>, rejected: list<string>}
	 */
	public static function parse( array $vpatches ) {
		self::load_matcher();
		$patches  = array();
		$rejected = array();
		foreach ( array_slice( $vpatches, 0, self::MAX_PATCHES ) as $patch ) {
			if ( ! is_array( $patch ) || ! isset( $patch['id'] ) || ! is_string( $patch['id'] ) || ! preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $patch['id'] ) ) {
				continue;
			}
			$clean = self::parse_one( $patch );
			if ( null === $clean ) {
				$rejected[] = $patch['id'];
				continue;
			}
			$patches[] = $clean;
		}
		return array(
			'patches'  => $patches,
			'rejected' => $rejected,
		);
	}

	/**
	 * One checked patch, or null when a pattern or field is invalid.
	 *
	 * @param array<string, mixed> $patch Patch as sent.
	 * @return array<string, mixed>|null
	 */
	private static function parse_one( array $patch ) {
		if ( ! guard25_vpatch_valid_pattern( $patch['path'] ?? null ) ) {
			return null;
		}
		foreach ( array( 'query', 'body' ) as $field ) {
			if ( isset( $patch[ $field ] ) && ! guard25_vpatch_valid_pattern( $patch[ $field ] ) ) {
				return null;
			}
		}
		$methods = array();
		if ( isset( $patch['methods'] ) ) {
			if ( ! is_array( $patch['methods'] ) ) {
				return null;
			}
			foreach ( $patch['methods'] as $method ) {
				if ( ! is_string( $method ) || ! preg_match( '/^[A-Za-z]{1,16}$/', $method ) ) {
					return null;
				}
				$methods[] = strtoupper( $method );
			}
		}
		$headers = array();
		if ( isset( $patch['headers'] ) ) {
			if ( ! is_array( $patch['headers'] ) ) {
				return null;
			}
			foreach ( $patch['headers'] as $name => $pattern ) {
				if ( null === $pattern ) {
					continue;
				}
				if ( ! is_string( $name ) || ! preg_match( '/^[A-Za-z0-9-]{1,64}$/', $name ) || ! guard25_vpatch_valid_pattern( $pattern ) ) {
					return null;
				}
				$headers[ strtolower( $name ) ] = $pattern;
			}
		}
		$severity = isset( $patch['severity'] ) && in_array( $patch['severity'], array( 'critical', 'high', 'medium', 'low' ), true ) ? $patch['severity'] : 'high';
		return array(
			'id'       => $patch['id'],
			'title'    => isset( $patch['title'] ) && is_string( $patch['title'] ) ? mb_substr( wp_strip_all_tags( $patch['title'] ), 0, 200 ) : '',
			'cve'      => isset( $patch['cve'] ) && is_string( $patch['cve'] ) && preg_match( '/^CVE-\d{4}-\d{4,}$/', $patch['cve'] ) ? $patch['cve'] : '',
			'severity' => $severity,
			'methods'  => array_values( array_unique( $methods ) ),
			'path'     => $patch['path'],
			'query'    => isset( $patch['query'] ) ? $patch['query'] : null,
			'body'     => isset( $patch['body'] ) ? $patch['body'] : null,
			'headers'  => $headers,
		);
	}

	/**
	 * Stored state.
	 *
	 * @return array{version: string, expires: int, fetched_at: int, patches: list<array<string, mixed>>}
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'version'    => (string) ( $state['version'] ?? '' ),
			'expires'    => (int) ( $state['expires'] ?? 0 ),
			'fetched_at' => (int) ( $state['fetched_at'] ?? 0 ),
			'patches'    => isset( $state['patches'] ) && is_array( $state['patches'] ) ? array_values( $state['patches'] ) : array(),
		);
	}

	/**
	 * The patches to enforce now: empty without the plan or after the bundle expired.
	 *
	 * @return list<array<string, mixed>>
	 */
	public static function active() {
		if ( ! Cloud::has( 'virtual_patching' ) ) {
			return array();
		}
		$state = self::state();
		return $state['expires'] > time() ? $state['patches'] : array();
	}

	/**
	 * Patches for the firewall config: what it needs to match, nothing else.
	 *
	 * @return list<array<string, mixed>>
	 */
	public static function for_firewall() {
		$list = array();
		foreach ( self::active() as $patch ) {
			$list[] = array(
				'id'      => (string) $patch['id'],
				'methods' => (array) $patch['methods'],
				'path'    => (string) $patch['path'],
				'query'   => $patch['query'],
				'body'    => $patch['body'],
				'headers' => (array) $patch['headers'],
			);
		}
		return $list;
	}

	/**
	 * Saves the patches; the firewall config is rewritten when they changed.
	 *
	 * @param array<string, mixed> $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		$before = self::state();
		update_option( self::OPTION, $state, ! empty( $state['patches'] ) );
		if ( $before['patches'] !== $state['patches'] || $before['version'] !== $state['version'] ) {
			Firewall::refresh();
		}
	}

	/**
	 * Removes the patches when the plan no longer includes them.
	 *
	 * @return void
	 */
	public static function drop_if_not_allowed() {
		if ( Cloud::has( 'virtual_patching' ) || false === get_option( self::OPTION ) ) {
			return;
		}
		delete_option( self::OPTION );
		Firewall::refresh();
	}

	/**
	 * Removes patches whose bundle expired.
	 *
	 * @return void
	 */
	private static function drop_expired() {
		$state = self::state();
		if ( $state['patches'] && $state['expires'] <= time() ) {
			delete_option( self::OPTION );
			Firewall::refresh();
		}
	}

	/**
	 * Enforces the patches inside WordPress, while guard25 loads, when the
	 * firewall before WordPress did not run in this request. Blocks and
	 * pattern errors go to the firewall log, which is copied into the
	 * activity log like the firewall's own blocks.
	 *
	 * @return void
	 */
	public static function enforce() {
		if ( self::enforced_early() || Request::is_cli() || wp_doing_cron() || wp_installing() ) {
			return;
		}
		try {
			$patches = self::active();
			if ( ! $patches ) {
				return;
			}
			self::load_matcher();
			$errors  = array();
			$request = guard25_vpatch_request( guard25_vpatch_needs_body( $patches ) );
			$patch   = guard25_vpatch_match( $patches, $request, $errors );
			foreach ( array_unique( $errors ) as $id ) {
				Firewall::record(
					array(
						'r' => 'vpatch_error',
						'p' => substr( (string) $id, 0, 64 ),
					)
				);
			}
			if ( null === $patch ) {
				return;
			}
			Firewall::record(
				array(
					'r'  => 'vpatch',
					'p'  => substr( (string) $patch['id'], 0, 64 ),
					'm'  => substr( $request['method'], 0, 10 ),
					'pa' => substr( $request['path'], 0, 200 ),
				)
			);
		} catch ( \Throwable $e ) {
			return;
		}
		guard25_vpatch_deny( guard25_vpatch_wants_json( $request ) );
	}

	/**
	 * Whether the firewall before WordPress loaded its config in this
	 * request and so already applied the virtual patches. Not the case with
	 * the emergency switch or a missing or broken config, even though the
	 * firewall file ran.
	 *
	 * @return bool
	 */
	public static function enforced_early() {
		return defined( 'GUARD25_FIREWALL_VPATCHES' ) && GUARD25_FIREWALL_VPATCHES;
	}

	/**
	 * Logs a blocked request, at most once per address and patch every 10 minutes.
	 *
	 * @param string $ip       IP address.
	 * @param string $id       Patch ID.
	 * @param string $method   Request method.
	 * @param string $path     Request path.
	 * @param int    $requests Requests stopped.
	 * @return void
	 */
	public static function log_block( $ip, $id, $method, $path, $requests ) {
		$bucket = 'guard25_vpb_' . md5( $ip . '|' . $id );
		if ( get_transient( $bucket ) ) {
			return;
		}
		set_transient( $bucket, 1, self::LOG_EVERY );
		$title = '';
		foreach ( self::state()['patches'] as $patch ) {
			if ( $patch['id'] === $id ) {
				$title = (string) $patch['title'];
				break;
			}
		}
		Event_Log::log(
			'virtual_patch_blocked',
			Event_Log::HIGH,
			sprintf(
				/* translators: 1: patch ID, 2: patch title, 3: request method, 4: path, 5: IP address. */
				__( 'Virtual patch %1$s%2$s stopped %3$s %4$s from %5$s.', 'guard25' ),
				$id,
				'' !== $title ? ' (' . $title . ')' : '',
				$method,
				$path,
				'' !== $ip ? $ip : __( 'an unknown address', 'guard25' )
			),
			array(
				'user_id'  => 0,
				'username' => '',
				'ip'       => $ip,
				'context'  => array(
					'patch'    => $id,
					'method'   => substr( (string) $method, 0, 10 ),
					'path'     => substr( (string) $path, 0, 200 ),
					'requests' => max( 1, (int) $requests ),
				),
			)
		);
	}

	/**
	 * Logs once per patch and bundle version that a pattern does not work.
	 *
	 * @param string $id Patch ID.
	 * @return void
	 */
	public static function log_error( $id ) {
		$bucket = 'guard25_vpe_' . md5( $id . '|' . self::state()['version'] );
		if ( get_transient( $bucket ) ) {
			return;
		}
		set_transient( $bucket, 1, WEEK_IN_SECONDS );
		Event_Log::log(
			'virtual_patch_error',
			Event_Log::LOW,
			/* translators: %s: patch ID. */
			sprintf( __( 'Virtual patch %s has a pattern that does not work on this server. It is skipped.', 'guard25' ), $id ),
			array(
				'user_id'  => 0,
				'username' => 'guard25',
				'ip'       => '',
				'context'  => array( 'patch' => $id ),
			)
		);
	}

	/**
	 * Loads the shared matcher.
	 *
	 * @return void
	 */
	private static function load_matcher() {
		require_once GUARD25_PATH . 'firewall/guard25-vpatch.php';
	}

	/**
	 * Decodes base64url; null when malformed.
	 *
	 * @param string $text Text.
	 * @return string|null
	 */
	private static function b64url_decode( $text ) {
		if ( '' === $text || ! preg_match( '/^[A-Za-z0-9_-]+$/', $text ) ) {
			return null;
		}
		$raw = base64_decode( strtr( $text, '-_', '+/' ) . str_repeat( '=', ( 4 - strlen( $text ) % 4 ) % 4 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Signed bundle, not code.
		return false === $raw ? null : $raw;
	}
}
