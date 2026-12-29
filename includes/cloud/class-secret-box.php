<?php
/**
 * Encryption of the connection secret and license key at rest.
 *
 * @package guard25
 */

namespace guard25\Cloud;

defined( 'ABSPATH' ) || exit;

/**
 * XSalsa20-Poly1305 with a key derived from the salts in wp-config.php, so a
 * copy of the database alone does not reveal the secrets.
 */
final class Secret_Box {

	/**
	 * Encrypts.
	 *
	 * @param string $plain Plain text.
	 * @return string "g1:" + base64(nonce + ciphertext).
	 */
	public static function seal( $plain ) {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return 'g1:' . base64_encode( $nonce . sodium_crypto_secretbox( (string) $plain, $nonce, self::key() ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Ciphertext encoding.
	}

	/**
	 * Decrypts; null when the value is damaged or the salts changed.
	 *
	 * @param string $sealed Sealed value.
	 * @return string|null
	 */
	public static function open( $sealed ) {
		if ( 0 !== strpos( (string) $sealed, 'g1:' ) ) {
			return null;
		}
		$raw = base64_decode( substr( (string) $sealed, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Ciphertext encoding.
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return null;
		}
		try {
			$plain = sodium_crypto_secretbox_open(
				substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
				substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
				self::key()
			);
		} catch ( \Exception $e ) {
			return null;
		}
		return false === $plain ? null : $plain;
	}

	/**
	 * 32-byte key from the site's secret salts.
	 *
	 * @return string
	 */
	private static function key() {
		return hash_hmac( 'sha256', 'guard25-cloud-secret-box', wp_salt( 'secure_auth' ), true );
	}
}
