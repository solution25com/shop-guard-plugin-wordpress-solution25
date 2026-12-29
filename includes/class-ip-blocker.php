<?php
/**
 * Brute-force protection: counts failed logins per IP and blocks offenders.
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * IP blocker.
 */
final class IP_Blocker {

	/**
	 * WP_Error code used when a blocked IP tries to authenticate.
	 */
	const ERROR_CODE = 'guard25_ip_blocked';

	/**
	 * Stored as blocked_until_gmt for permanent blocks.
	 */
	const PERMANENT_UNTIL = '9999-12-31 23:59:59';

	/**
	 * Object cache group.
	 */
	const CACHE_GROUP = 'guard25';

	/**
	 * Table name for the current site.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'guard25_ips';
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		// Whole-site blocks run as early as translations are available.
		add_action( 'init', array( $this, 'enforce_site_block' ), -9999 );

		// Login-only blocks (also a second line of defence for site blocks).
		add_action( 'login_init', array( $this, 'enforce_login_block' ), 1 );
		add_filter( 'authenticate', array( $this, 'filter_authenticate' ), 9999 );
		add_action( 'wp_authenticate_application_password_errors', array( $this, 'filter_application_password' ), 10, 1 );

		// Counting.
		add_action( 'wp_login_failed', array( $this, 'record_failed_login' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( $this, 'record_failed_application_password' ) );
		add_action( 'wp_login', array( $this, 'record_successful_login' ), 10, 2 );
	}

	/**
	 * Whether blocking is switched off, in settings or with the emergency
	 * constant GUARD25_DISABLE_IP_BLOCKING in wp-config.php.
	 *
	 * @return bool
	 */
	public static function is_disabled() {
		if ( defined( 'GUARD25_DISABLE_IP_BLOCKING' ) && GUARD25_DISABLE_IP_BLOCKING ) {
			return true;
		}
		if ( ! Cloud\Cloud::has( 'ip_blocking' ) ) {
			return true;
		}
		return ! Settings::get( 'ip_blocking_enabled' );
	}

	/**
	 * Whether an IP is on the allowlist.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_allowlisted( $ip ) {
		return Request::ip_in_ranges( $ip, (array) Settings::get( 'allowlist' ) );
	}

	/**
	 * Blocks the request on init when the whole site is protected.
	 *
	 * @return void
	 */
	public function enforce_site_block() {
		if ( 'site' !== Settings::get( 'block_scope' ) || $this->should_skip_request() ) {
			return;
		}
		$this->deny_if_blocked( false );
	}

	/**
	 * Blocks wp-login.php.
	 *
	 * @return void
	 */
	public function enforce_login_block() {
		if ( $this->should_skip_request() ) {
			return;
		}
		$this->deny_if_blocked( true );
	}

	/**
	 * Rejects any authentication attempt from a blocked IP. Runs last, so no
	 * other authenticate callback can override it. Covers the WooCommerce
	 * login form, XML-RPC and anything else that calls wp_authenticate().
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public function filter_authenticate( $user ) {
		$block = $this->current_block( true );
		if ( ! $block ) {
			return $user;
		}
		self::add_hit( $block->ip );
		return new \WP_Error( self::ERROR_CODE, self::blocked_message( $block ) );
	}

	/**
	 * Rejects application-password (REST API) logins from a blocked IP.
	 *
	 * @param \WP_Error $error Errors collected so far.
	 * @return void
	 */
	public function filter_application_password( $error ) {
		$block = $this->current_block( true );
		if ( $block && $error instanceof \WP_Error ) {
			self::add_hit( $block->ip );
			$error->add( self::ERROR_CODE, self::blocked_message( $block ) );
		}
	}

	/**
	 * Logs a failed login and blocks the IP when the limit is reached.
	 *
	 * @param string         $username Username or email that was tried.
	 * @param \WP_Error|null $error    Why the login failed.
	 * @return void
	 */
	public function record_failed_login( $username, $error = null ) {
		$codes = $error instanceof \WP_Error ? $error->get_error_codes() : array();
		if ( in_array( self::ERROR_CODE, $codes, true ) ) {
			return; // Already blocked; the hit was counted.
		}
		/**
		 * Filters the error codes of logins that had the right password but
		 * were refused anyway. They do not count as guessing attempts.
		 *
		 * @param string[] $refused Error codes.
		 */
		$refused = (array) apply_filters( 'guard25_refused_login_codes', array( Two_Factor_Login::ERROR_REFUSED ) );
		if ( array_intersect( $refused, $codes ) ) {
			return; // Right password, but this login is not allowed: not a guessing attempt.
		}
		// Wrong two-factor codes count towards the block; Two_Factor_Login logs them itself.
		$log = ! in_array( Two_Factor_Login::ERROR_INVALID, $codes, true );
		$this->record_failure( (string) $username, $codes ? $codes[0] : '', $log );
	}

	/**
	 * Logs a failed application-password login.
	 *
	 * @param \WP_Error $error Why the login failed.
	 * @return void
	 */
	public function record_failed_application_password( $error ) {
		$codes = $error instanceof \WP_Error ? $error->get_error_codes() : array();
		if ( in_array( self::ERROR_CODE, $codes, true ) ) {
			return;
		}
		$username = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
		$this->record_failure( $username, $codes ? $codes[0] : 'application_password' );
	}

	/**
	 * Logs a successful login and clears the IP's failure counter.
	 *
	 * @param string   $user_login Username.
	 * @param \WP_User $user       User.
	 * @return void
	 */
	public function record_successful_login( $user_login, $user ) {
		global $wpdb;

		$ip = Request::client_ip();

		Event_Log::log(
			'login_success',
			Event_Log::INFO,
			sprintf(
				/* translators: %s: username. */
				__( '%s logged in.', 'guard25' ),
				$user_login
			),
			array(
				'user_id'  => $user instanceof \WP_User ? $user->ID : 0,
				'username' => $user_login,
				'ip'       => $ip,
			)
		);

		if ( '' === $ip ) {
			return;
		}

		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET attempts = 0, first_attempt_gmt = NULL WHERE ip = %s AND ( blocked_until_gmt IS NULL OR blocked_until_gmt <= %s )", $ip, gmdate( 'Y-m-d H:i:s' ) ) );
	}

	/**
	 * Counts one failure for the visitor IP and blocks it at the limit.
	 *
	 * @param string $username Username that was tried.
	 * @param string $reason   Error code.
	 * @param bool   $log      Whether to log a "Failed login" event.
	 * @return void
	 */
	private function record_failure( $username, $reason, $log = true ) {
		$ip = Request::client_ip();
		if ( '' === $ip ) {
			return;
		}

		$username = substr( sanitize_user( $username ), 0, 60 );
		$user     = get_user_by( 'login', $username );
		if ( ! $user && is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}
		$channel = self::login_channel();

		if ( $log ) {
			Event_Log::log(
				'login_failed',
				Event_Log::LOW,
				sprintf(
					/* translators: %s: username that was tried. */
					__( 'Failed login for "%s".', 'guard25' ),
					$username
				),
				array(
					'user_id'  => $user ? $user->ID : 0,
					'username' => $username,
					'ip'       => $ip,
					'context'  => array(
						'reason'      => $reason,
						'user_exists' => (bool) $user,
						'channel'     => $channel,
						'request_uri' => isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '',
					),
				)
			);
		}

		if ( self::is_disabled() || self::is_allowlisted( $ip ) ) {
			return;
		}

		$attempts = self::count_attempt( $ip, $username );
		$max      = (int) Settings::get( 'max_login_attempts' );

		if ( $attempts >= $max ) {
			self::block(
				$ip,
				(int) Settings::get( 'lockout_duration' ),
				sprintf(
					/* translators: %d: number of failed logins. */
					_n( '%d failed login', '%d failed logins', $attempts, 'guard25' ),
					$attempts
				),
				'auto',
				array(
					'channel'  => $channel,
					'attempts' => $attempts,
				)
			);
		}
	}

	/**
	 * Where a failed login came from: "storefront" for the WooCommerce
	 * customer login form, "admin" for wp-login.php, XML-RPC and application
	 * passwords.
	 *
	 * @return string
	 */
	private static function login_channel() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only tells the forms apart; WooCommerce checked this nonce before the login.
		return isset( $_POST['woocommerce-login-nonce'] ) ? 'storefront' : 'admin';
	}

	/**
	 * Adds one failed attempt atomically and returns the count inside the
	 * current window. The window restarts when the first attempt is older
	 * than the "count failures over" setting.
	 *
	 * @param string $ip       IP address.
	 * @param string $username Username that was tried.
	 * @return int
	 */
	private static function count_attempt( $ip, $username ) {
		global $wpdb;

		$table  = self::table();
		$now    = gmdate( 'Y-m-d H:i:s' );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - (int) Settings::get( 'attempt_window' ) * MINUTE_IN_SECONDS );

		// MySQL evaluates the assignments left to right, so both IF()s still see the old first_attempt_gmt.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (ip, attempts, first_attempt_gmt, last_attempt_gmt, last_username, created_at_gmt)
				VALUES (%s, 1, %s, %s, %s, %s)
				ON DUPLICATE KEY UPDATE
					attempts = IF( first_attempt_gmt IS NULL OR first_attempt_gmt < %s, 1, attempts + 1 ),
					first_attempt_gmt = IF( first_attempt_gmt IS NULL OR first_attempt_gmt < %s, %s, first_attempt_gmt ),
					last_attempt_gmt = %s,
					last_username = %s",
				$ip,
				$now,
				$now,
				$username,
				$now,
				$cutoff,
				$cutoff,
				$now,
				$now,
				$username
			)
		);

		$attempts = (int) $wpdb->get_var( $wpdb->prepare( "SELECT attempts FROM {$table} WHERE ip = %s", $ip ) );
		// phpcs:enable

		return $attempts;
	}

	/**
	 * Blocks an IP.
	 *
	 * @param string $ip      IP address.
	 * @param int    $minutes Duration; 0 or less blocks permanently.
	 * @param string $reason  Reason shown in the admin.
	 * @param string $type    'auto' or 'manual'.
	 * @param array  $context What led to an automatic block, for the log:
	 *                        channel (admin, storefront) and attempts.
	 * @return bool
	 */
	public static function block( $ip, $minutes, $reason, $type = 'manual', array $context = array() ) {
		global $wpdb;

		$ip = Request::normalize( $ip );
		if ( '' === $ip ) {
			return false;
		}

		$now       = gmdate( 'Y-m-d H:i:s' );
		$permanent = (int) $minutes <= 0;
		$until     = $permanent ? self::PERMANENT_UNTIL : gmdate( 'Y-m-d H:i:s', time() + (int) $minutes * MINUTE_IN_SECONDS );
		$type      = 'auto' === $type ? 'auto' : 'manual';
		$reason    = substr( sanitize_text_field( $reason ), 0, 255 );
		$table     = self::table();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$result = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (ip, attempts, blocked_at_gmt, blocked_until_gmt, is_permanent, block_type, reason, hits, created_at_gmt)
				VALUES (%s, 0, %s, %s, %d, %s, %s, 0, %s)
				ON DUPLICATE KEY UPDATE
					attempts = 0,
					first_attempt_gmt = NULL,
					blocked_at_gmt = %s,
					blocked_until_gmt = %s,
					is_permanent = %d,
					block_type = %s,
					reason = %s,
					hits = 0",
				$ip,
				$now,
				$until,
				(int) $permanent,
				$type,
				$reason,
				$now,
				$now,
				$until,
				(int) $permanent,
				$type,
				$reason
			)
		);
		// phpcs:enable

		if ( false === $result ) {
			return false;
		}

		wp_cache_delete( 'block_' . $ip, self::CACHE_GROUP );

		$until_text = $permanent
			? __( 'permanently', 'guard25' )
			: sprintf(
				/* translators: %s: date and time. */
				__( 'until %s', 'guard25' ),
				self::format_gmt( $until )
			);

		if ( 'auto' === $type ) {
			Event_Log::log(
				'ip_blocked',
				Event_Log::HIGH,
				sprintf(
					/* translators: 1: IP address, 2: "until <date>" or "permanently", 3: reason. */
					__( 'Blocked %1$s %2$s after %3$s.', 'guard25' ),
					$ip,
					$until_text,
					$reason
				),
				array(
					'user_id' => 0,
					'ip'      => $ip,
					'context' => array(
						'blocked_until_gmt' => $until,
						'permanent'         => $permanent,
					) + $context,
				)
			);
		} else {
			Event_Log::log(
				'ip_blocked_manual',
				Event_Log::MEDIUM,
				sprintf(
					/* translators: 1: IP address, 2: "until <date>" or "permanently", 3: reason. */
					__( 'Blocked %1$s %2$s. Reason: %3$s', 'guard25' ),
					$ip,
					$until_text,
					'' !== $reason ? $reason : __( 'none given', 'guard25' )
				),
				array(
					'context' => array(
						'blocked_ip'        => $ip,
						'blocked_until_gmt' => $until,
						'permanent'         => $permanent,
					),
				)
			);
		}

		/**
		 * Fires after an IP was blocked.
		 *
		 * @param string $ip        IP address.
		 * @param string $until     Block end (GMT), or PERMANENT_UNTIL.
		 * @param string $reason    Reason.
		 * @param string $type      'auto' or 'manual'.
		 */
		do_action( 'guard25_ip_blocked', $ip, $until, $reason, $type );
		do_action( 'guard25_ip_blocks_changed' );

		return true;
	}

	/**
	 * Removes a block and the failure counter of an IP.
	 *
	 * @param string $ip IP address.
	 * @return bool True if a record was removed.
	 */
	public static function unblock( $ip ) {
		global $wpdb;

		$ip = Request::normalize( $ip );
		if ( '' === $ip ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
		$deleted = $wpdb->delete( self::table(), array( 'ip' => $ip ), array( '%s' ) );
		wp_cache_delete( 'block_' . $ip, self::CACHE_GROUP );

		if ( $deleted ) {
			Event_Log::log(
				'ip_unblocked',
				Event_Log::MEDIUM,
				sprintf(
					/* translators: %s: IP address. */
					__( 'Unblocked %s.', 'guard25' ),
					$ip
				),
				array( 'context' => array( 'unblocked_ip' => $ip ) )
			);
			do_action( 'guard25_ip_blocks_changed' );
		}

		return (bool) $deleted;
	}

	/**
	 * Active block for an IP, or null.
	 *
	 * @param string $ip IP address.
	 * @return object|null
	 */
	public static function get_active_block( $ip ) {
		global $wpdb;

		$ip = Request::normalize( $ip );
		if ( '' === $ip ) {
			return null;
		}

		$cache_key = 'block_' . $ip;
		$cached    = wp_cache_get( $cache_key, self::CACHE_GROUP );
		if ( false === $cached ) {
			$table = self::table();
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name; cached below.
			$row    = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE ip = %s AND blocked_until_gmt IS NOT NULL", $ip ) );
			$cached = $row ? $row : 'none';
			wp_cache_set( $cache_key, $cached, self::CACHE_GROUP, MINUTE_IN_SECONDS );
		}

		if ( 'none' === $cached || ! is_object( $cached ) ) {
			return null;
		}

		return strtotime( $cached->blocked_until_gmt . ' UTC' ) > time() ? $cached : null;
	}

	/**
	 * Lists records for the Blocked IPs screen.
	 *
	 * @param array $args view ('blocked' or 'attempts'), search, orderby, order, per_page, page.
	 * @return array{items: object[], total: int}
	 */
	public static function query( $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'view'     => 'blocked',
				'search'   => '',
				'orderby'  => '',
				'order'    => 'DESC',
				'per_page' => 50,
				'page'     => 1,
			)
		);

		$now = gmdate( 'Y-m-d H:i:s' );
		if ( 'attempts' === $args['view'] ) {
			$where   = array( '( blocked_until_gmt IS NULL OR blocked_until_gmt <= %s )', 'attempts > 0' );
			$default = 'last_attempt_gmt';
		} else {
			$where   = array( 'blocked_until_gmt > %s' );
			$default = 'blocked_at_gmt';
		}
		$params = array( $now );

		if ( '' !== $args['search'] ) {
			$where[]  = 'ip LIKE %s';
			$params[] = '%' . $wpdb->esc_like( $args['search'] ) . '%';
		}

		$allowed  = array( 'ip', 'attempts', 'last_attempt_gmt', 'blocked_at_gmt', 'blocked_until_gmt', 'hits' );
		$orderby  = in_array( $args['orderby'], $allowed, true ) ? $args['orderby'] : $default;
		$order    = 'ASC' === strtoupper( $args['order'] ) ? 'ASC' : 'DESC';
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = ( max( 1, (int) $args['page'] ) - 1 ) * $per_page;
		$table    = self::table();
		$where    = implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- WHERE is built from placeholders only; table name and ORDER BY are whitelisted; values are prepared.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE {$where}", $params ) );
		$items = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE {$where} ORDER BY {$orderby} {$order}, id {$order} LIMIT %d OFFSET %d",
				array_merge( $params, array( $per_page, $offset ) )
			)
		);
		// phpcs:enable

		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Number of IPs blocked right now.
	 *
	 * @return int
	 */
	public static function count_active() {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE blocked_until_gmt > %s", gmdate( 'Y-m-d H:i:s' ) ) );
	}

	/**
	 * Deletes records with no active block and no failure in the last N days.
	 *
	 * @param int $days Days.
	 * @return int Rows deleted.
	 */
	public static function purge_stale( $days ) {
		global $wpdb;
		$table = self::table();
		$now   = gmdate( 'Y-m-d H:i:s' );
		$limit = gmdate( 'Y-m-d H:i:s', time() - max( 1, (int) $days ) * DAY_IN_SECONDS );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE ( blocked_until_gmt IS NULL OR blocked_until_gmt <= %s ) AND ( last_attempt_gmt IS NULL OR last_attempt_gmt < %s ) AND ( blocked_at_gmt IS NULL OR blocked_at_gmt < %s )", $now, $limit, $limit ) );
	}

	/**
	 * Formats a GMT datetime in the site's timezone and format.
	 *
	 * @param string $gmt Datetime in GMT.
	 * @return string
	 */
	public static function format_gmt( $gmt ) {
		$timestamp = strtotime( $gmt . ' UTC' );
		if ( ! $timestamp ) {
			return '';
		}
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp );
	}

	/**
	 * Message shown to a blocked visitor.
	 *
	 * @param object $block Block record.
	 * @return string
	 */
	public static function blocked_message( $block ) {
		if ( ! empty( $block->feed ) ) {
			return sprintf(
				/* translators: %s: IP address. */
				__( 'ACCESS DENIED. Your IP address %s is on guard25\'s list of addresses that attack websites, so it cannot log in here. This incident has been logged. If you are a customer, contact the shop.', 'guard25' ),
				$block->ip
			);
		}
		$message = sprintf(
			/* translators: %s: IP address. */
			__( 'ACCESS DENIED. Your IP address %s has been blocked after repeated failed login attempts. This incident has been logged.', 'guard25' ),
			$block->ip
		);
		if ( (int) $block->is_permanent ) {
			return $message . ' ' . __( 'This block is permanent.', 'guard25' );
		}
		return $message . ' ' . sprintf(
			/* translators: %s: date and time. */
			__( 'The block ends on %s.', 'guard25' ),
			self::format_gmt( $block->blocked_until_gmt )
		);
	}

	/**
	 * Active block for the visitor, unless blocking is off or the IP is allowlisted.
	 * For logins, addresses of the IP reputation feed count as blocked too.
	 *
	 * @param bool $login Whether this is a login.
	 * @return object|null
	 */
	private function current_block( $login = false ) {
		if ( self::is_disabled() ) {
			return null;
		}
		$ip = Request::client_ip();
		if ( '' === $ip || self::is_allowlisted( $ip ) ) {
			return null;
		}
		$block = self::get_active_block( $ip );
		if ( ! $block && $login ) {
			if ( Cloud\Ip_Reputation::lists( $ip ) ) {
				return (object) array(
					'ip'                => $ip,
					'is_permanent'      => 0,
					'blocked_until_gmt' => gmdate( 'Y-m-d H:i:s', time() + DAY_IN_SECONDS ),
					'feed'              => true,
				);
			}
		}
		return $block;
	}

	/**
	 * Stops the request with a 403 if the visitor is blocked.
	 *
	 * @param bool $login Whether this is a login page.
	 * @return void
	 */
	private function deny_if_blocked( $login ) {
		$block = $this->current_block( $login );
		if ( ! $block ) {
			return;
		}

		self::add_hit( $block->ip );
		nocache_headers();
		wp_die(
			'<h1>' . esc_html__( '403 – Access denied', 'guard25' ) . '</h1><p>' . esc_html( self::blocked_message( $block ) ) . '</p>',
			esc_html__( '403 – Access denied', 'guard25' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Requests that are never blocked: WP-CLI, cron (it comes from the server
	 * itself) and installs.
	 *
	 * @return bool
	 */
	private function should_skip_request() {
		return ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || wp_installing();
	}

	/**
	 * Counts one blocked request.
	 *
	 * @param string $ip IP address.
	 * @return void
	 */
	private static function add_hit( $ip ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Custom table name.
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET hits = hits + 1 WHERE ip = %s", $ip ) );
	}
}
