<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Symmetric encryption for stored credentials (the EDD API key and token),
 * keyed from WordPress AUTH_KEY.
 *
 *  - 256-bit key: 32 raw bytes derived from AUTH_KEY.
 *  - Authenticated: AES-256-CBC + encrypt-then-HMAC-SHA256. A tampered
 *    ciphertext is rejected on decrypt.
 *  - No plaintext fallback: if OpenSSL or AUTH_KEY is unavailable, encrypt()
 *    refuses rather than storing a recoverable value.
 */
class SPKWB_AIG_Crypto {

	/** Marker prefix of the stored ciphertext format. */
	const V2_PREFIX = 'spkwbaig2:';

	// ── Public API ────────────────────────────────────────────────────────────

	/**
	 * Encrypt a string. Returns the authenticated, prefixed ciphertext, or '' on failure
	 * (including when OpenSSL or AUTH_KEY is unavailable — never a plaintext fallback).
	 */
	public static function encrypt( string $value ): string {
		if ( '' === $value ) return '';
		if ( ! extension_loaded( 'openssl' ) ) return ''; // never store recoverable plaintext

		$ekey = self::enc_key();
		$mkey = self::mac_key();
		if ( '' === $ekey || '' === $mkey ) return '';

		$iv  = openssl_random_pseudo_bytes( 16 );
		$enc = openssl_encrypt( $value, 'AES-256-CBC', $ekey, OPENSSL_RAW_DATA, $iv );
		if ( false === $enc ) return '';

		$blob = $iv . $enc;
		$mac  = hash_hmac( 'sha256', $blob, $mkey, true ); // encrypt-then-MAC
		return self::V2_PREFIX . base64_encode( $blob . $mac );
	}

	/**
	 * Decrypt a value produced by encrypt(). Returns '' on any failure, including a
	 * failed authentication tag (tamper / wrong key / rotated AUTH_KEY).
	 */
	public static function decrypt( string $stored ): string {
		if ( '' === $stored || ! extension_loaded( 'openssl' ) ) return '';
		if ( 0 !== strpos( $stored, self::V2_PREFIX ) ) return '';

		$raw = base64_decode( substr( $stored, strlen( self::V2_PREFIX ) ), true );
		if ( false === $raw || strlen( $raw ) < 16 + 1 + 32 ) return ''; // iv + >=1 byte + mac
		$mkey = self::mac_key();
		if ( '' === $mkey ) return '';

		$mac  = substr( $raw, -32 );
		$blob = substr( $raw, 0, -32 );
		if ( ! hash_equals( hash_hmac( 'sha256', $blob, $mkey, true ), $mac ) ) {
			return ''; // tampered, or key rotated
		}
		$iv     = substr( $blob, 0, 16 );
		$cipher = substr( $blob, 16 );
		$plain  = openssl_decrypt( $cipher, 'AES-256-CBC', self::enc_key(), OPENSSL_RAW_DATA, $iv );
		return false !== $plain ? $plain : '';
	}

	/**
	 * True only when $stored decrypts to a non-empty value — the credential is actually
	 * readable, not merely present (e.g. not after an AUTH_KEY rotation).
	 */
	public static function can_decrypt( string $stored ): bool {
		return '' !== self::decrypt( $stored );
	}

	/** True when $value already has the stored ciphertext format. */
	public static function is_encrypted( string $value ): bool {
		return 0 === strpos( $value, self::V2_PREFIX );
	}

	// ── Key derivation ────────────────────────────────────────────────────────

	/** The WordPress secret keys are derived from. Empty when unavailable. */
	private static function salt(): string {
		return ( defined( 'AUTH_KEY' ) && '' !== AUTH_KEY ) ? (string) AUTH_KEY : '';
	}

	/** 32 raw bytes (256-bit) AES key. */
	private static function enc_key(): string {
		$salt = self::salt();
		return '' === $salt ? '' : hash( 'sha256', $salt . 'spkwb_aig_enc_v2', true );
	}

	/** Separate 32-byte HMAC key (distinct derivation string from the enc key). */
	private static function mac_key(): string {
		$salt = self::salt();
		return '' === $salt ? '' : hash( 'sha256', $salt . 'spkwb_aig_mac_v2', true );
	}
}
