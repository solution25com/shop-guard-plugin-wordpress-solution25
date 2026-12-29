<?php
/**
 * Alert channels: guard25 cloud also posts its alerts about this site to
 * Slack, Microsoft Teams or a webhook.
 *
 * The addresses (and the webhook secret) are set under guard25 → Settings,
 * stored encrypted (Secret_Box) and sent with the hourly check-in
 * (alertChannels) only when the plan includes alert channels. They are
 * never shown again in a form, logged or put in an email: the log names
 * only the type and the host ("Slack (hooks.slack.com) added").
 *
 * @package guard25
 */

namespace guard25\Cloud;

use guard25\Event_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Slack, Teams and webhook addresses for guard25 cloud's alerts.
 */
final class Alert_Channels {

	/**
	 * Option with the sealed addresses.
	 */
	const OPTION = 'guard25_alert_channels';

	/**
	 * Channel types, as the service names them.
	 */
	const TYPES = array( 'slack', 'teams', 'webhook' );

	/**
	 * Longest address the service accepts.
	 */
	const MAX_URL = 2048;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( 'update_option_' . self::OPTION, array( self::class, 'changed' ), 10, 2 );
		add_action( 'add_option_' . self::OPTION, array( self::class, 'added' ), 10, 2 );
	}

	/**
	 * Readable channel names.
	 *
	 * @return array<string, string>
	 */
	public static function labels() {
		return array(
			'slack'   => __( 'Slack', 'guard25' ),
			'teams'   => __( 'Microsoft Teams', 'guard25' ),
			'webhook' => __( 'Webhook', 'guard25' ),
		);
	}

	/**
	 * Checks a channel address: https only, at most 2048 characters, no user
	 * name or password, port empty or 443, and for Slack the host
	 * hooks.slack.com.
	 *
	 * @param string $type slack, teams or webhook.
	 * @param string $url  Address.
	 * @return string|null The address, or null when it is not accepted.
	 */
	public static function valid_url( $type, $url ) {
		$url = trim( (string) $url );
		if ( ! in_array( $type, self::TYPES, true ) || '' === $url || strlen( $url ) > self::MAX_URL || preg_match( '/[\s\x00-\x1F\x7F]/', $url ) ) {
			return null;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== strtolower( (string) ( $parts['scheme'] ?? '' ) ) || empty( $parts['host'] ) ) {
			return null;
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) || ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] ) ) {
			return null;
		}
		$host = strtolower( (string) $parts['host'] );
		if ( ! preg_match( '/^[a-z0-9.-]+$/', $host ) || false === strpos( $host, '.' ) ) {
			return null;
		}
		if ( 'slack' === $type && 'hooks.slack.com' !== $host ) {
			return null;
		}
		return $url;
	}

	/**
	 * Checks a webhook secret: 16 to 128 printable ASCII characters.
	 *
	 * @param string $secret Secret.
	 * @return bool
	 */
	public static function valid_secret( $secret ) {
		return is_string( $secret ) && 1 === preg_match( '/^[\x20-\x7E]{16,128}$/', $secret );
	}

	/**
	 * Host of an address, lowercase.
	 *
	 * @param string $url Address.
	 * @return string
	 */
	public static function host( $url ) {
		$host = wp_parse_url( (string) $url, PHP_URL_HOST );
		return is_string( $host ) ? strtolower( $host ) : '';
	}

	/**
	 * Stored, sealed values.
	 *
	 * @return array{slack: string, teams: string, webhook: string, webhook_secret: string}
	 */
	public static function stored() {
		$value = get_option( self::OPTION, array() );
		$value = is_array( $value ) ? $value : array();
		return array(
			'slack'          => (string) ( $value['slack'] ?? '' ),
			'teams'          => (string) ( $value['teams'] ?? '' ),
			'webhook'        => (string) ( $value['webhook'] ?? '' ),
			'webhook_secret' => (string) ( $value['webhook_secret'] ?? '' ),
		);
	}

	/**
	 * The channels in the shape the check-in sends (alertChannels): type,
	 * url, and for a webhook the secret when one is set.
	 *
	 * @param array<string, string>|null $sealed Sealed values; null for the stored ones.
	 * @return list<array{type: string, url: string, secret?: string}>
	 */
	public static function entries( $sealed = null ) {
		$sealed = null === $sealed ? self::stored() : $sealed;
		$list   = array();
		foreach ( self::TYPES as $type ) {
			$url = '' !== (string) ( $sealed[ $type ] ?? '' ) ? Secret_Box::open( (string) $sealed[ $type ] ) : null;
			$url = null === $url ? null : self::valid_url( $type, $url );
			if ( null === $url ) {
				continue;
			}
			$entry = array(
				'type' => $type,
				'url'  => $url,
			);
			if ( 'webhook' === $type && '' !== (string) ( $sealed['webhook_secret'] ?? '' ) ) {
				$secret = Secret_Box::open( (string) $sealed['webhook_secret'] );
				if ( null !== $secret && self::valid_secret( $secret ) ) {
					$entry['secret'] = $secret;
				}
			}
			$list[] = $entry;
		}
		return $list;
	}

	/**
	 * Type and host of each channel, for the screens and the log.
	 *
	 * @param array<string, string>|null $sealed Sealed values; null for the stored ones.
	 * @return array<string, array{host: string, secret: bool}>
	 */
	public static function describe( $sealed = null ) {
		$list = array();
		foreach ( self::entries( $sealed ) as $entry ) {
			$list[ $entry['type'] ] = array(
				'host'   => self::host( $entry['url'] ),
				'secret' => isset( $entry['secret'] ),
			);
		}
		return $list;
	}

	/**
	 * Sanitizes the settings form (register_setting). An empty field keeps
	 * the stored address; "remove" deletes it. Invalid input is refused with
	 * a notice and the stored value stays. Without the plan the form has no
	 * fields and nothing changes.
	 *
	 * @param mixed $input Raw input.
	 * @return array<string, string>
	 */
	public static function sanitize( $input ) {
		$stored = self::stored();
		if ( ! is_array( $input ) || ! Cloud::has( 'alert_channels' ) ) {
			return $stored;
		}
		if ( self::is_sealed( $input ) ) {
			return self::normalize( $input );
		}
		$remove = isset( $input['remove'] ) && is_array( $input['remove'] ) ? array_map( 'strval', $input['remove'] ) : array();
		$labels = self::labels();
		$clean  = $stored;
		foreach ( self::TYPES as $type ) {
			if ( in_array( $type, $remove, true ) ) {
				$clean[ $type ] = '';
				continue;
			}
			$raw = isset( $input[ $type ] ) && is_string( $input[ $type ] ) ? trim( $input[ $type ] ) : '';
			if ( '' === $raw ) {
				continue;
			}
			$url = self::valid_url( $type, $raw );
			if ( null === $url ) {
				self::notice(
					'guard25_channel_' . $type,
					'slack' === $type
						? __( 'The Slack address was not saved: it must be an https://hooks.slack.com/… webhook address.', 'guard25' )
						/* translators: %s: channel name. */
						: sprintf( __( 'The %s address was not saved: it must be an https:// address on port 443, without a user name or password, of at most 2048 characters.', 'guard25' ), $labels[ $type ] )
				);
				continue;
			}
			$clean[ $type ] = Secret_Box::seal( $url );
		}
		if ( in_array( 'webhook_secret', $remove, true ) || '' === $clean['webhook'] ) {
			$clean['webhook_secret'] = '';
		} else {
			$secret = isset( $input['webhook_secret'] ) && is_string( $input['webhook_secret'] ) ? $input['webhook_secret'] : '';
			if ( '' !== $secret ) {
				if ( self::valid_secret( $secret ) ) {
					$clean['webhook_secret'] = Secret_Box::seal( $secret );
				} else {
					self::notice( 'guard25_channel_secret', __( 'The webhook secret was not saved: it must be 16 to 128 printable ASCII characters.', 'guard25' ) );
				}
			}
		}
		foreach ( self::TYPES as $type ) {
			if ( $clean[ $type ] !== $stored[ $type ] && '' !== $clean[ $type ] && '' !== $stored[ $type ] && Secret_Box::open( $clean[ $type ] ) === Secret_Box::open( $stored[ $type ] ) ) {
				$clean[ $type ] = $stored[ $type ];
			}
		}
		if ( $clean['webhook_secret'] !== $stored['webhook_secret'] && '' !== $clean['webhook_secret'] && '' !== $stored['webhook_secret'] && Secret_Box::open( $clean['webhook_secret'] ) === Secret_Box::open( $stored['webhook_secret'] ) ) {
			$clean['webhook_secret'] = $stored['webhook_secret'];
		}
		return $clean;
	}

	/**
	 * Whether a value is already sanitized (WordPress runs the sanitizer a
	 * second time when the option is created).
	 *
	 * @param array<string, mixed> $input Value.
	 * @return bool
	 */
	private static function is_sealed( array $input ) {
		if ( isset( $input['remove'] ) || array_diff( array_keys( $input ), array( 'slack', 'teams', 'webhook', 'webhook_secret' ) ) ) {
			return false;
		}
		foreach ( array( 'slack', 'teams', 'webhook', 'webhook_secret' ) as $key ) {
			$value = $input[ $key ] ?? '';
			if ( ! is_string( $value ) || ( '' !== $value && null === Secret_Box::open( $value ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * A notice on the settings screen.
	 *
	 * @param string $code    Code.
	 * @param string $message Message.
	 * @return void
	 */
	private static function notice( $code, $message ) {
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( \guard25\Settings::OPTION, $code, $message );
		}
	}

	/**
	 * The option was created.
	 *
	 * @param string $option Option.
	 * @param mixed  $value  Value.
	 * @return void
	 */
	public static function added( $option, $value ) {
		self::changed( array(), $value );
	}

	/**
	 * Logs which channels were added, changed or removed (type and host
	 * only), and checks in soon so guard25 cloud gets the new set.
	 *
	 * @param mixed $old_value Old value.
	 * @param mixed $value     New value.
	 * @return void
	 */
	public static function changed( $old_value, $value ) {
		$before = self::describe( self::normalize( $old_value ) );
		$after  = self::describe( self::normalize( $value ) );
		$labels = self::labels();
		$lines  = array();
		foreach ( self::TYPES as $type ) {
			$name = $labels[ $type ];
			if ( isset( $after[ $type ] ) && ! isset( $before[ $type ] ) ) {
				/* translators: 1: channel name, 2: host. */
				$lines[] = sprintf( __( '%1$s (%2$s) added', 'guard25' ), $name, $after[ $type ]['host'] );
			} elseif ( ! isset( $after[ $type ] ) && isset( $before[ $type ] ) ) {
				/* translators: 1: channel name, 2: host. */
				$lines[] = sprintf( __( '%1$s (%2$s) removed', 'guard25' ), $name, $before[ $type ]['host'] );
			} elseif ( isset( $after[ $type ] ) && self::normalize( $old_value )[ $type ] !== self::normalize( $value )[ $type ] ) {
				/* translators: 1: channel name, 2: host. */
				$lines[] = sprintf( __( '%1$s (%2$s) changed', 'guard25' ), $name, $after[ $type ]['host'] );
			}
		}
		if ( self::normalize( $old_value )['webhook_secret'] !== self::normalize( $value )['webhook_secret'] && isset( $after['webhook'] ) ) {
			$lines[] = $after['webhook']['secret'] ? __( 'Webhook secret set', 'guard25' ) : __( 'Webhook secret removed', 'guard25' );
		}
		if ( ! $lines ) {
			return;
		}
		Event_Log::log(
			'alert_channels_changed',
			Event_Log::HIGH,
			/* translators: %s: list of changes. */
			sprintf( __( 'Alert channels changed: %s.', 'guard25' ), implode( ', ', $lines ) ),
			array( 'context' => array( 'channels' => array_keys( $after ) ) )
		);
		if ( Cloud::is_licensed() && ! wp_next_scheduled( Cloud::CRON, array( 'channels' ) ) ) {
			wp_schedule_single_event( time() + 30, Cloud::CRON, array( 'channels' ) );
		}
	}

	/**
	 * A stored value in its full shape.
	 *
	 * @param mixed $value Value.
	 * @return array{slack: string, teams: string, webhook: string, webhook_secret: string}
	 */
	private static function normalize( $value ) {
		$value = is_array( $value ) ? $value : array();
		return array(
			'slack'          => (string) ( $value['slack'] ?? '' ),
			'teams'          => (string) ( $value['teams'] ?? '' ),
			'webhook'        => (string) ( $value['webhook'] ?? '' ),
			'webhook_secret' => (string) ( $value['webhook_secret'] ?? '' ),
		);
	}

	/**
	 * Sends a test message to every channel: checks in first, so guard25
	 * cloud has the current addresses, then asks it to post the test.
	 *
	 * @return int|\WP_Error Channels the test was queued for.
	 */
	public static function test() {
		if ( ! Cloud::has( 'alert_channels' ) ) {
			return Cloud::error( 'feature_not_in_plan' );
		}
		Cloud::check_in();
		$response = Services::call( 'alert_channels', '/v1/alert-channels/test', array() );
		if ( 200 !== $response['status'] ) {
			Services::failed( 'alert_channels', $response );
			return Cloud::error( Services::error_code( $response ) );
		}
		Services::succeeded( 'alert_channels' );
		return isset( $response['body']['queued'] ) && is_int( $response['body']['queued'] ) ? max( 0, $response['body']['queued'] ) : 0;
	}
}
