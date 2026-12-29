<?php
/**
 * Real-time alerts for site-critical changes, logged at once (and emailed
 * with guard25's alerts):
 *
 * - WooCommerce payment methods: settings changed, enabled or disabled
 * - WooCommerce store emails: sender, reply-to and email recipients
 * - saves in the theme and plugin file editors
 * - executable code (script tags, event handler attributes, javascript:
 *   links) added to posts and pages, widgets, Customizer custom CSS and
 *   theme settings, or any setting such as header and footer script options
 *
 * The site address, admin email, registration and default role are logged
 * by Site_Audit. Values of fields that look like secrets (keys, tokens,
 * passwords) are never logged; they show as "changed".
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Site-critical changes.
 */
final class Critical_Changes {

	/**
	 * Options never compared for code: they change often and hold no content.
	 */
	const SKIP_OPTIONS = array( 'cron', 'rewrite_rules', 'active_plugins', 'recently_activated', 'uninstall_plugins', 'auto_updater.lock', 'core_updater.lock', 'can_compress_scripts', 'recently_edited' );

	/**
	 * Option name prefixes never compared for code.
	 */
	const SKIP_PREFIXES = array( '_transient_', '_site_transient_', 'guard25_' );

	/**
	 * WooCommerce store email options.
	 */
	const STORE_EMAIL_OPTIONS = array( 'woocommerce_email_from_address', 'woocommerce_email_from_name', 'woocommerce_email_reply_to_address', 'woocommerce_email_reply_to_name', 'woocommerce_email_reply_to_enabled' );

	/**
	 * Post types whose content is checked for added code.
	 */
	const SKIP_POST_TYPES = array( 'revision', 'shop_order', 'shop_order_placehold', 'shop_order_refund', 'shop_subscription', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_navigation' );

	/**
	 * Largest value that is checked for code (bytes).
	 */
	const MAX_SCAN = 1048576;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'updated_option', array( $this, 'option_updated' ), 10, 3 );
		add_action( 'added_option', array( $this, 'option_added' ), 10, 2 );
		add_action( 'wp_after_insert_post', array( $this, 'post_saved' ), 10, 4 );
		add_action( 'wp_ajax_edit-theme-plugin-file', array( $this, 'file_editor_ajax' ), 0 );
		add_action( 'load-plugin-editor.php', array( $this, 'file_editor_form' ), 0 );
		add_action( 'load-theme-editor.php', array( $this, 'file_editor_form' ), 0 );
	}

	/**
	 * Executable code in HTML: script tags, event handler attributes and
	 * javascript: links, each shortened to 160 characters.
	 *
	 * @param string $html HTML or text.
	 * @return string[] Unique snippets.
	 */
	public static function executable_code( $html ) {
		return array_values( self::code_snippets( $html ) );
	}

	/**
	 * Executable code in HTML, keyed by the whole snippet (whitespace
	 * collapsed), each value shortened to 160 characters.
	 *
	 * @param string $html HTML or text.
	 * @return array<string, string>
	 */
	private static function code_snippets( $html ) {
		$html = (string) $html;
		if ( '' === $html || strlen( $html ) > self::MAX_SCAN ) {
			return array();
		}
		$found = array();
		if ( preg_match_all( '#<script\b[^>]*>(?:.*?</script\s*>)?#is', $html, $matches ) ) {
			foreach ( $matches[0] as $snippet ) {
				$found[] = $snippet;
			}
		}
		if ( preg_match_all( '#<[a-z][^>]*?\son[a-z]{3,}\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+)[^>]*>#is', $html, $matches ) ) {
			foreach ( $matches[0] as $snippet ) {
				$found[] = $snippet;
			}
		}
		if ( preg_match_all( '#(?:href|src|action|formaction|xlink:href)\s*=\s*["\']?\s*javascript\s*:[^"\'>\s]*#is', $html, $matches ) ) {
			foreach ( $matches[0] as $snippet ) {
				$found[] = $snippet;
			}
		}
		$snippets = array();
		foreach ( $found as $snippet ) {
			$snippet              = (string) preg_replace( '/\s+/', ' ', trim( $snippet ) );
			$snippets[ $snippet ] = mb_substr( $snippet, 0, 160 );
		}
		return $snippets;
	}

	/**
	 * Code in the new value that the old value did not have.
	 *
	 * @param string $old Old HTML.
	 * @param string $new New HTML.
	 * @return string[]
	 */
	public static function added_code( $old, $new ) {
		$new_code = self::code_snippets( $new );
		if ( ! $new_code ) {
			return array();
		}
		return array_values( array_unique( array_diff_key( $new_code, self::code_snippets( $old ) ) ) );
	}

	/**
	 * All text of a value (arrays and objects flattened).
	 *
	 * @param mixed $value Value.
	 * @return string
	 */
	public static function text_of( $value ) {
		if ( is_string( $value ) ) {
			return $value;
		}
		if ( is_array( $value ) || is_object( $value ) ) {
			$parts = array();
			array_walk_recursive(
				$value,
				static function ( $item ) use ( &$parts ) {
					if ( is_string( $item ) ) {
						$parts[] = $item;
					}
				}
			);
			return implode( "\n", $parts );
		}
		return '';
	}

	/**
	 * Whether a field name looks like a secret.
	 *
	 * @param string $key Field name.
	 * @return bool
	 */
	public static function is_secret( $key ) {
		return (bool) preg_match( '/(?:secret|token|pass(?:word|phrase)?|api[_-]?key|private|signature|_key$|^key$|salt|credential|webhook)/i', (string) $key );
	}

	/**
	 * Old and new values of the fields that changed, secrets masked.
	 *
	 * @param mixed $old Old settings.
	 * @param mixed $new New settings.
	 * @return array<string, array{old: string, new: string}>
	 */
	public static function changed_fields( $old, $new ) {
		$old     = is_array( $old ) ? $old : array();
		$new     = is_array( $new ) ? $new : array();
		$changes = array();
		foreach ( array_unique( array_merge( array_keys( $old ), array_keys( $new ) ) ) as $key ) {
			$before = array_key_exists( $key, $old ) ? $old[ $key ] : null;
			$after  = array_key_exists( $key, $new ) ? $new[ $key ] : null;
			if ( $before === $after ) {
				continue;
			}
			if ( self::is_secret( (string) $key ) ) {
				$changes[ (string) $key ] = array(
					'old' => '***',
					'new' => __( 'changed', 'guard25' ),
				);
				continue;
			}
			$changes[ (string) $key ] = array(
				'old' => self::show( $before ),
				'new' => self::show( $after ),
			);
		}
		return $changes;
	}

	/**
	 * A setting value as short text.
	 *
	 * @param mixed $value Value.
	 * @return string
	 */
	private static function show( $value ) {
		if ( null === $value ) {
			return '';
		}
		if ( is_bool( $value ) ) {
			return $value ? 'yes' : 'no';
		}
		if ( is_scalar( $value ) ) {
			return mb_substr( (string) $value, 0, 120 );
		}
		return mb_substr( (string) wp_json_encode( $value ), 0, 120 );
	}

	/**
	 * An option was created.
	 *
	 * @param string $option Option.
	 * @param mixed  $value  Value.
	 * @return void
	 */
	public function option_added( $option, $value ) {
		$this->option_updated( $option, null, $value );
	}

	/**
	 * An option changed: payment methods, store emails, or code added.
	 *
	 * @param string $option    Option.
	 * @param mixed  $old_value Old value.
	 * @param mixed  $value     New value.
	 * @return void
	 */
	public function option_updated( $option, $old_value, $value ) {
		try {
			$option = (string) $option;
			if ( '' === $option ) {
				return;
			}
			if ( 0 === strpos( $option, 'woocommerce_' ) ) {
				$this->woocommerce_option( $old_value, $value, $option );
			}
			if ( in_array( $option, self::SKIP_OPTIONS, true ) ) {
				return;
			}
			foreach ( self::SKIP_PREFIXES as $prefix ) {
				if ( 0 === strpos( $option, $prefix ) ) {
					return;
				}
			}
			$new = self::text_of( $value );
			if ( '' === $new || ! preg_match( '/<script|javascript\s*:|\son[a-z]{3,}\s*=/i', $new ) ) {
				return;
			}
			$added = self::added_code( self::text_of( $old_value ), $new );
			if ( $added ) {
				$this->log_code( $added, self::option_label( $option ), array( 'option' => $option ) );
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Readable name of a setting with code.
	 *
	 * @param string $option Option.
	 * @return string
	 */
	private static function option_label( $option ) {
		if ( 0 === strpos( $option, 'widget_' ) ) {
			/* translators: %s: widget type. */
			return sprintf( __( 'the %s widgets', 'guard25' ), substr( $option, 7 ) );
		}
		if ( 0 === strpos( $option, 'theme_mods_' ) ) {
			/* translators: %s: theme. */
			return sprintf( __( 'the Customizer settings of the theme %s', 'guard25' ), substr( $option, 11 ) );
		}
		/* translators: %s: option name. */
		return sprintf( __( 'the setting %s', 'guard25' ), $option );
	}

	/**
	 * WooCommerce: payment method and store email settings.
	 *
	 * @param mixed  $old_value Old value.
	 * @param mixed  $value     New value.
	 * @param string $option    Option.
	 * @return void
	 */
	private function woocommerce_option( $old_value, $value, $option ) {
		if ( in_array( $option, self::STORE_EMAIL_OPTIONS, true ) ) {
			if ( (string) ( is_scalar( $old_value ) ? $old_value : '' ) === (string) ( is_scalar( $value ) ? $value : '' ) ) {
				return;
			}
			Event_Log::log(
				'store_email_changed',
				Event_Log::HIGH,
				/* translators: 1: option, 2: old value, 3: new value. */
				sprintf( __( 'WooCommerce store email setting %1$s changed from "%2$s" to "%3$s".', 'guard25' ), $option, self::show( $old_value ), self::show( $value ) ),
				array(
					'context' => array(
						'changes' => array(
							$option => array(
								'old' => self::show( $old_value ),
								'new' => self::show( $value ),
							),
						),
					),
				)
			);
			return;
		}
		if ( ! preg_match( '/^woocommerce_(.+)_settings$/', $option, $match ) ) {
			return;
		}
		$id      = $match[1];
		$kind    = self::woocommerce_kind( $id );
		$changes = self::changed_fields( $old_value, $value );
		if ( '' === $kind || ! $changes ) {
			return;
		}
		if ( 'gateway' === $kind ) {
			$enabled = isset( $changes['enabled'] ) ? ( 'yes' === ( is_array( $value ) ? ( $value['enabled'] ?? '' ) : '' ) ) : null;
			Event_Log::log(
				'payment_gateway_changed',
				null === $enabled ? Event_Log::HIGH : ( $enabled ? Event_Log::HIGH : Event_Log::MEDIUM ),
				null === $enabled
					/* translators: 1: payment method, 2: changed fields. */
					? sprintf( __( 'Payment method %1$s changed: %2$s.', 'guard25' ), $id, implode( ', ', array_keys( $changes ) ) )
					: ( $enabled
						/* translators: %s: payment method. */
						? sprintf( __( 'Payment method %s enabled.', 'guard25' ), $id )
						/* translators: %s: payment method. */
						: sprintf( __( 'Payment method %s disabled.', 'guard25' ), $id ) ),
				array(
					'context' => array(
						'gateway' => $id,
						'changes' => $changes,
					),
				)
			);
			return;
		}
		Event_Log::log(
			'store_email_changed',
			isset( $changes['recipient'] ) || isset( $changes['enabled'] ) ? Event_Log::HIGH : Event_Log::MEDIUM,
			/* translators: 1: email, 2: changed fields. */
			sprintf( __( 'WooCommerce email %1$s changed: %2$s.', 'guard25' ), $id, implode( ', ', array_keys( $changes ) ) ),
			array(
				'context' => array(
					'email'   => $id,
					'changes' => $changes,
				),
			)
		);
	}

	/**
	 * Whether a WooCommerce settings ID is a payment method or an email.
	 *
	 * @param string $id Settings ID.
	 * @return string gateway, email or ''.
	 */
	private static function woocommerce_kind( $id ) {
		if ( ! function_exists( 'WC' ) ) {
			return '';
		}
		$wc = WC();
		if ( is_object( $wc ) && method_exists( $wc, 'payment_gateways' ) ) {
			$gateways = $wc->payment_gateways();
			if ( is_object( $gateways ) && method_exists( $gateways, 'payment_gateways' ) && array_key_exists( $id, (array) $gateways->payment_gateways() ) ) {
				return 'gateway';
			}
		}
		if ( is_object( $wc ) && method_exists( $wc, 'mailer' ) ) {
			$mailer = $wc->mailer();
			if ( is_object( $mailer ) && method_exists( $mailer, 'get_emails' ) ) {
				foreach ( (array) $mailer->get_emails() as $email ) {
					if ( is_object( $email ) && isset( $email->id ) && $email->id === $id ) {
						return 'email';
					}
				}
			}
		}
		return '';
	}

	/**
	 * A post was saved: logs code that was not in it before.
	 *
	 * @param int           $post_id     Post ID.
	 * @param \WP_Post      $post        Post.
	 * @param bool          $update      Whether it existed.
	 * @param \WP_Post|null $post_before Post before the change.
	 * @return void
	 */
	public function post_saved( $post_id, $post, $update, $post_before = null ) {
		try {
			if ( ! $post instanceof \WP_Post || in_array( $post->post_type, self::SKIP_POST_TYPES, true ) || wp_is_post_revision( $post ) || wp_is_post_autosave( $post ) || 'auto-draft' === $post->post_status ) {
				return;
			}
			$old   = $post_before instanceof \WP_Post ? $post_before->post_content . "\n" . $post_before->post_excerpt : '';
			$new   = $post->post_content . "\n" . $post->post_excerpt;
			$added = 'custom_css' === $post->post_type ? self::added_css( $old, $new ) : self::added_code( $old, $new );
			if ( ! $added ) {
				return;
			}
			$label = 'custom_css' === $post->post_type
				? __( 'the Customizer additional CSS', 'guard25' )
				/* translators: 1: post title, 2: post type, 3: post ID. */
				: sprintf( __( '"%1$s" (%2$s #%3$d)', 'guard25' ), '' !== $post->post_title ? mb_substr( $post->post_title, 0, 100 ) : __( 'untitled', 'guard25' ), $post->post_type, (int) $post_id );
			$this->log_code(
				$added,
				$label,
				array(
					'post_id'   => (int) $post_id,
					'post_type' => $post->post_type,
				)
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Code in custom CSS that loads or runs something: @import, external
	 * url(), expression() and javascript: links.
	 *
	 * @param string $old Old CSS.
	 * @param string $new New CSS.
	 * @return string[]
	 */
	public static function added_css( $old, $new ) {
		$find = static function ( $css ) {
			if ( ! preg_match_all( '#@import[^;]*|url\(\s*["\']?\s*(?:https?:)?//[^)]*\)|expression\s*\([^)]*\)|javascript\s*:[^;"\')]*#i', (string) $css, $matches ) ) {
				return array();
			}
			return array_values( array_unique( array_map( 'trim', $matches[0] ) ) );
		};
		$added = array_diff( $find( $new ), $find( $old ) );
		return array_values(
			array_map(
				static function ( $snippet ) {
					return mb_substr( $snippet, 0, 160 );
				},
				$added
			)
		);
	}

	/**
	 * Logs added code.
	 *
	 * @param string[]             $added   Snippets.
	 * @param string               $where   Where it was added.
	 * @param array<string, mixed> $context Context.
	 * @return void
	 */
	private function log_code( array $added, $where, array $context ) {
		Event_Log::log(
			'code_added',
			Event_Log::HIGH,
			sprintf(
				/* translators: 1: where, 2: code snippets. */
				_n( 'Executable code added to %1$s: %2$s', 'Executable code added to %1$s: %2$s', count( $added ), 'guard25' ),
				$where,
				implode( ' | ', array_map( array( self::class, 'plain' ), array_slice( $added, 0, 3 ) ) ) . ( count( $added ) > 3 ? ' …' : '' )
			),
			array( 'context' => $context + array( 'snippets' => array_map( array( self::class, 'plain' ), array_slice( $added, 0, 5 ) ) ) )
		);
	}

	/**
	 * A code snippet as plain text that survives tag stripping in emails.
	 *
	 * @param string $snippet Snippet.
	 * @return string
	 */
	public static function plain( $snippet ) {
		return trim( str_replace( array( '<', '>' ), array( '', '' ), (string) $snippet ) );
	}

	/**
	 * A save in the theme or plugin file editor (AJAX), once the nonce and
	 * permission it needs are right.
	 *
	 * @return void
	 */
	public function file_editor_ajax() {
		$this->file_editor_save();
	}

	/**
	 * A save in the theme or plugin file editor (form without JavaScript).
	 *
	 * @return void
	 */
	public function file_editor_form() {
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] ) {
			$this->file_editor_save();
		}
	}

	/**
	 * Logs a file editor save with the nonce WordPress checks for it.
	 *
	 * @return void
	 */
	private function file_editor_save() {
		try {
			// phpcs:disable WordPress.Security.NonceVerification.Missing -- The nonce is verified below, as WordPress does.
			$file   = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
			$plugin = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : '';
			$theme  = isset( $_POST['theme'] ) ? sanitize_text_field( wp_unslash( $_POST['theme'] ) ) : '';
			$nonce  = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : ( isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '' );
			// phpcs:enable
			if ( '' === $file ) {
				return;
			}
			if ( '' !== $theme ) {
				if ( ! current_user_can( 'edit_themes' ) || ! wp_verify_nonce( $nonce, 'edit-theme_' . $theme . '_' . $file ) ) {
					return;
				}
				/* translators: 1: file, 2: theme. */
				$text    = sprintf( __( 'Theme file %1$s of %2$s saved in the theme file editor.', 'guard25' ), $file, $theme );
				$context = array(
					'theme' => $theme,
					'file'  => $file,
				);
			} else {
				if ( ! current_user_can( 'edit_plugins' ) || ! wp_verify_nonce( $nonce, 'edit-plugin_' . $file ) ) {
					return;
				}
				/* translators: %s: file. */
				$text    = sprintf( __( 'Plugin file %s saved in the plugin file editor.', 'guard25' ), $file );
				$context = array(
					'plugin' => $plugin,
					'file'   => $file,
				);
			}
			Event_Log::log( 'file_edited', Event_Log::HIGH, $text, array( 'context' => $context ) );
		} catch ( \Throwable $e ) {
			return;
		}
	}
}
