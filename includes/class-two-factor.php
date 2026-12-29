<?php
/**
 * Two-factor login: who needs it, stored secrets, recovery codes and
 * verified sessions.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor state and rules. Hooks live in Two_Factor_Login and Two_Factor_Lock.
 */
final class Two_Factor {

	/**
	 * User meta keys.
	 */
	const META_SECRET    = 'guard25_2fa_secret';
	const META_ENABLED   = 'guard25_2fa_enabled';
	const META_LAST_STEP = 'guard25_2fa_last_step';
	const META_RECOVERY  = 'guard25_2fa_recovery';
	const META_PENDING   = 'guard25_2fa_pending';
	const META_REQUIRED  = 'guard25_2fa_required_since';
	const META_LOGIN     = 'guard25_2fa_login';

	/**
	 * Key in the WordPress session that marks it as verified with a second factor.
	 */
	const SESSION_KEY = 'guard25_2fa';

	/**
	 * Number of recovery codes per set.
	 */
	const RECOVERY_COUNT = 10;

	/**
	 * Characters used in recovery codes (no 0/o, 1/l/i).
	 */
	const RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

	/**
	 * Recovery codes left at which the user is warned.
	 */
	const RECOVERY_LOW = 3;

	/**
	 * Value of META_REQUIRED that means "no grace period left".
	 */
	const REQUIRED_NOW = 1;

	/**
	 * A setup secret is replaced after this many seconds.
	 */
	const PENDING_TTL = HOUR_IN_SECONDS;

	/**
	 * Whether two-factor login is on: in settings, and not forced off with the
	 * emergency constant GUARD25_DISABLE_2FA in wp-config.php.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		if ( defined( 'GUARD25_DISABLE_2FA' ) && GUARD25_DISABLE_2FA ) {
			return false;
		}
		if ( ! Cloud\Cloud::has( 'two_factor' ) ) {
			return false;
		}
		return (bool) Settings::get( 'twofa_enabled' );
	}

	/**
	 * Who must use two-factor login: optional, admins or staff.
	 *
	 * @return string
	 */
	public static function mode() {
		$mode = (string) Settings::get( 'twofa_mode' );
		return array_key_exists( $mode, Settings::twofa_mode_choices() ) ? $mode : 'admins';
	}

	/*
	 * ---------------------------------------------------------------------
	 * Rules
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Whether the user has turned two-factor login on.
	 *
	 * @param \WP_User|int $user User or ID.
	 * @return bool
	 */
	public static function is_active_for( $user ) {
		$user_id = $user instanceof \WP_User ? $user->ID : (int) $user;
		return $user_id > 0
			&& (int) get_user_meta( $user_id, self::META_ENABLED, true ) > 0
			&& '' !== (string) get_user_meta( $user_id, self::META_SECRET, true );
	}

	/**
	 * Whether the settings require two-factor login for this user.
	 *
	 * Admins: everyone who can manage the site. Staff: also everyone who can
	 * write posts, manage the shop or list users.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function is_required( $user ) {
		if ( ! $user instanceof \WP_User || ! $user->exists() || ! self::is_enabled() ) {
			return false;
		}

		$mode = self::mode();
		if ( 'optional' === $mode ) {
			return false;
		}
		if ( is_super_admin( $user->ID ) || user_can( $user, 'manage_options' ) ) {
			return true;
		}
		if ( 'staff' === $mode ) {
			foreach ( self::staff_capabilities() as $cap ) {
				if ( user_can( $user, $cap ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Capabilities that make a user "staff".
	 *
	 * @return string[]
	 */
	public static function staff_capabilities() {
		return array( 'edit_posts', 'manage_woocommerce', 'list_users' );
	}

	/**
	 * Capabilities whose holders must use two-factor login, for user queries.
	 *
	 * @return string[]
	 */
	public static function required_capabilities() {
		$mode = self::mode();
		if ( 'optional' === $mode ) {
			return array();
		}
		return 'staff' === $mode ? array_merge( array( 'manage_options' ), self::staff_capabilities() ) : array( 'manage_options' );
	}

	/**
	 * Starts the grace period the first time a required user without
	 * two-factor login is seen.
	 *
	 * @param \WP_User $user User.
	 * @return void
	 */
	public static function start_grace_period( $user ) {
		if ( self::is_required( $user ) && ! self::is_active_for( $user ) && ! get_user_meta( $user->ID, self::META_REQUIRED, true ) ) {
			update_user_meta( $user->ID, self::META_REQUIRED, time() );
		}
	}

	/**
	 * When a required user without two-factor login gets locked out.
	 *
	 * @param \WP_User $user User.
	 * @return int|null Timestamp, or null if no deadline applies (yet).
	 */
	public static function deadline( $user ) {
		if ( ! self::is_required( $user ) || self::is_active_for( $user ) ) {
			return null;
		}
		$since = (int) get_user_meta( $user->ID, self::META_REQUIRED, true );
		if ( ! $since ) {
			return null;
		}
		return $since + max( 0, (int) Settings::get( 'twofa_grace_days' ) ) * DAY_IN_SECONDS;
	}

	/**
	 * Whether the grace period is over: the account is locked until two-factor
	 * login is set up.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function is_overdue( $user ) {
		$deadline = self::deadline( $user );
		return null !== $deadline && time() >= $deadline;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Secrets
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Encryption key derived from the site's secret keys in wp-config.php.
	 *
	 * @return string
	 */
	private static function key() {
		return sodium_crypto_generichash( 'guard25-2fa|' . wp_salt( 'secure_auth' ), '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES );
	}

	/**
	 * Encrypts a secret for storage, so a database leak does not leak it.
	 *
	 * @param string $plain Secret.
	 * @return string
	 */
	public static function encrypt( $plain ) {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary ciphertext to text.
		return 'sg1:' . base64_encode( $nonce . sodium_crypto_secretbox( $plain, $nonce, self::key() ) );
	}

	/**
	 * Decrypts a stored secret.
	 *
	 * @param string $stored Stored value.
	 * @return string|false False when it cannot be decrypted (for example after the secret keys changed).
	 */
	public static function decrypt( $stored ) {
		$stored = (string) $stored;
		if ( 0 !== strpos( $stored, 'sg1:' ) ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Stored ciphertext.
		$raw = base64_decode( substr( $stored, 4 ), true );
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return false;
		}
		try {
			$plain = sodium_crypto_secretbox_open(
				substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
				substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
				self::key()
			);
		} catch ( \Exception $e ) {
			return false;
		}
		return false === $plain ? false : $plain;
	}

	/**
	 * The user's active secret.
	 *
	 * @param int $user_id User ID.
	 * @return string|false
	 */
	public static function secret( $user_id ) {
		return self::decrypt( get_user_meta( $user_id, self::META_SECRET, true ) );
	}

	/**
	 * The secret shown during setup. Kept for an hour so reloading the page
	 * shows the same QR code.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	public static function pending_secret( $user_id ) {
		$pending = get_user_meta( $user_id, self::META_PENDING, true );
		if ( is_array( $pending ) && isset( $pending['secret'], $pending['created'] ) && time() - (int) $pending['created'] < self::PENDING_TTL ) {
			$secret = self::decrypt( $pending['secret'] );
			if ( false !== $secret ) {
				return $secret;
			}
		}

		$secret = Totp::generate_secret();
		update_user_meta(
			$user_id,
			self::META_PENDING,
			array(
				'secret'  => self::encrypt( $secret ),
				'created' => time(),
			)
		);
		return $secret;
	}

	/**
	 * Name shown in the authenticator app.
	 *
	 * @return string
	 */
	public static function issuer() {
		$name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		return '' !== trim( $name ) ? $name : wp_parse_url( home_url(), PHP_URL_HOST );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Turning it on and off
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Turns two-factor login on with the pending secret, if the code is right.
	 *
	 * @param \WP_User $user User.
	 * @param string   $code Code from the app.
	 * @return string[]|\WP_Error New recovery codes, or an error.
	 */
	public static function activate( $user, $code ) {
		if ( self::is_active_for( $user ) ) {
			return new \WP_Error( 'guard25_2fa_active', __( 'Two-factor login is already on for this account.', 'guard25' ) );
		}

		$secret = self::pending_secret( $user->ID );
		$step   = Totp::verify( $secret, $code );
		if ( false === $step ) {
			return new \WP_Error( 'guard25_2fa_invalid', self::wrong_code_message() );
		}

		update_user_meta( $user->ID, self::META_SECRET, self::encrypt( $secret ) );
		update_user_meta( $user->ID, self::META_LAST_STEP, $step );
		update_user_meta( $user->ID, self::META_ENABLED, time() );
		delete_user_meta( $user->ID, self::META_PENDING );
		delete_user_meta( $user->ID, self::META_REQUIRED );
		$codes = self::new_recovery_codes( $user->ID );

		Event_Log::log(
			'twofa_enabled',
			Event_Log::INFO,
			sprintf(
				/* translators: %s: username. */
				__( '%s turned on two-factor login.', 'guard25' ),
				$user->user_login
			),
			array( 'user_id' => $user->ID )
		);

		return $codes;
	}

	/**
	 * Removes two-factor login from an account.
	 *
	 * @param \WP_User $user  User.
	 * @param string   $by    'self', 'admin' or 'cli'.
	 * @return void
	 */
	public static function deactivate( $user, $by = 'self' ) {
		foreach ( array( self::META_SECRET, self::META_ENABLED, self::META_LAST_STEP, self::META_RECOVERY, self::META_PENDING, self::META_LOGIN ) as $key ) {
			delete_user_meta( $user->ID, $key );
		}

		// Removed by someone else (lost phone): no new grace period. If the
		// account must use two-factor login, it is locked right after the next
		// login until it is set up again.
		if ( 'self' !== $by ) {
			update_user_meta( $user->ID, self::META_REQUIRED, self::REQUIRED_NOW );
		}

		if ( 'self' === $by ) {
			Event_Log::log(
				'twofa_disabled',
				Event_Log::HIGH,
				sprintf(
					/* translators: %s: username. */
					__( '%s turned off two-factor login. The account is protected by its password alone.', 'guard25' ),
					$user->user_login
				),
				array( 'user_id' => $user->ID )
			);
			return;
		}

		$actor = wp_get_current_user();
		Event_Log::log(
			'twofa_reset',
			Event_Log::HIGH,
			sprintf(
				/* translators: 1: username, 2: who reset it. */
				__( 'Two-factor login of %1$s was removed by %2$s. All sessions of the account were logged out.', 'guard25' ),
				$user->user_login,
				'cli' === $by ? 'WP-CLI' : ( $actor->exists() ? $actor->user_login : __( 'an unknown user', 'guard25' ) )
			),
			array(
				'context' => array(
					'target_user_id' => $user->ID,
					'by'             => $by,
				),
			)
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * Checking codes
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Checks a code from the app, or a recovery code.
	 *
	 * @param \WP_User $user User.
	 * @param string   $code Code typed by the user.
	 * @return string|false 'totp' or 'recovery' when accepted, false otherwise.
	 */
	public static function check_code( $user, $code ) {
		$code = trim( (string) $code );
		if ( '' === $code ) {
			return false;
		}

		$digits = preg_replace( '/\s+/', '', $code );
		if ( preg_match( '/^\d{' . Totp::DIGITS . '}$/', $digits ) ) {
			$secret = self::secret( $user->ID );
			if ( false === $secret ) {
				return false;
			}
			$step = Totp::verify( $secret, $digits, (int) get_user_meta( $user->ID, self::META_LAST_STEP, true ) );
			if ( false === $step ) {
				return false;
			}
			update_user_meta( $user->ID, self::META_LAST_STEP, $step );
			return 'totp';
		}

		return self::use_recovery_code( $user, $code ) ? 'recovery' : false;
	}

	/**
	 * Message for a wrong code.
	 *
	 * @return string
	 */
	public static function wrong_code_message() {
		return __( 'Wrong code. Enter the 6-digit code your authenticator app shows right now.', 'guard25' );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Recovery codes
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Creates a new set of recovery codes and replaces the old set.
	 * The plain codes are returned once and only their hashes are stored.
	 *
	 * @param int $user_id User ID.
	 * @return string[]
	 */
	public static function new_recovery_codes( $user_id ) {
		$alphabet = self::RECOVERY_ALPHABET;
		$max      = strlen( $alphabet ) - 1;
		$codes    = array();
		$hashes   = array();

		for ( $i = 0; $i < self::RECOVERY_COUNT; $i++ ) {
			$code = '';
			for ( $j = 0; $j < 10; $j++ ) {
				$code .= $alphabet[ random_int( 0, $max ) ];
			}
			$codes[]  = substr( $code, 0, 5 ) . '-' . substr( $code, 5 );
			$hashes[] = wp_hash_password( $code );
		}

		update_user_meta( $user_id, self::META_RECOVERY, $hashes );
		return $codes;
	}

	/**
	 * Number of unused recovery codes.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public static function recovery_count( $user_id ) {
		return count( (array) get_user_meta( $user_id, self::META_RECOVERY, true ) );
	}

	/**
	 * Checks a recovery code and removes it when it matches.
	 *
	 * @param \WP_User $user User.
	 * @param string   $code Code typed by the user.
	 * @return bool
	 */
	private static function use_recovery_code( $user, $code ) {
		$code = preg_replace( '/[^a-z0-9]/', '', strtolower( (string) $code ) );
		if ( 10 !== strlen( $code ) ) {
			return false;
		}

		$hashes = array_values( (array) get_user_meta( $user->ID, self::META_RECOVERY, true ) );
		foreach ( $hashes as $index => $hash ) {
			if ( wp_check_password( $code, (string) $hash ) ) {
				unset( $hashes[ $index ] );
				update_user_meta( $user->ID, self::META_RECOVERY, array_values( $hashes ) );

				$left = count( $hashes );
				Event_Log::log(
					'twofa_recovery_used',
					Event_Log::HIGH,
					sprintf(
						/* translators: 1: username, 2: number of codes left. */
						_n( '%1$s logged in with a recovery code. %2$d code left.', '%1$s logged in with a recovery code. %2$d codes left.', $left, 'guard25' ),
						$user->user_login,
						$left
					),
					array( 'user_id' => $user->ID )
				);
				return true;
			}
		}
		return false;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Verified sessions
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Whether a session was opened with a second factor.
	 *
	 * @param int    $user_id User ID.
	 * @param string $token   Session token.
	 * @return bool
	 */
	public static function is_session_verified( $user_id, $token ) {
		if ( '' === (string) $token ) {
			return false;
		}
		$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );
		return is_array( $session ) && ! empty( $session[ self::SESSION_KEY ] );
	}

	/**
	 * Marks the current session as verified (after setting up two-factor login in it).
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function verify_current_session( $user_id ) {
		self::trust_request( $user_id );

		$token   = wp_get_session_token();
		$manager = \WP_Session_Tokens::get_instance( $user_id );
		$session = $token ? $manager->get( $token ) : null;
		if ( is_array( $session ) ) {
			$session[ self::SESSION_KEY ] = time();
			$manager->update( $token, $session );
		}
	}

	/**
	 * User whose second factor was verified during this request.
	 *
	 * @var int
	 */
	private static $trusted_user = 0;

	/**
	 * Sessions created for this user during this request count as verified:
	 * after the code was entered, or when WordPress replaces the cookie of a
	 * verified session (password change, unlock).
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function trust_request( $user_id ) {
		self::$trusted_user = (int) $user_id;
	}

	/**
	 * Adds the verified marker to new sessions of the trusted user.
	 * Hooked to attach_session_information.
	 *
	 * @param array $session Session data.
	 * @param int   $user_id User ID.
	 * @return array
	 */
	public static function filter_session_information( $session, $user_id ) {
		if ( self::$trusted_user && self::$trusted_user === (int) $user_id ) {
			$session[ self::SESSION_KEY ] = time();
		}
		return $session;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Lists
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Users who must use two-factor login but have not set it up.
	 *
	 * @param int $limit Max users to return.
	 * @return array{total:int, users:\WP_User[]}
	 */
	public static function missing_users( $limit = 5 ) {
		$caps = self::required_capabilities();
		if ( ! self::is_enabled() || ! $caps ) {
			return array(
				'total' => 0,
				'users' => array(),
			);
		}

		$query = new \WP_User_Query(
			array(
				'capability__in' => $caps,
				'number'         => $limit,
				'count_total'    => true,
				'orderby'        => 'login',
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- Small admin-only list.
				'meta_query'     => array(
					array(
						'key'     => self::META_ENABLED,
						'compare' => 'NOT EXISTS',
					),
				),
			)
		);

		return array(
			'total' => (int) $query->get_total(),
			'users' => $query->get_results(),
		);
	}
}
