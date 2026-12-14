<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Time-based one-time codes (RFC 6238), compatible with Google Authenticator, Authy and others.
 * Recovery: backup codes, `wp mws 2fa-reset`, or define MWS_DISABLE_2FA in wp-config.php.
 */
class MWS_Two_Factor {

	const SECRET = 'mws_2fa_secret';
	const BACKUP = 'mws_2fa_backup';
	const LAST   = 'mws_2fa_last_step';
	const ALPHA  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	private static $app_password_used = false;

	public static function disabled() {
		return mws_safe_mode() || ( defined( 'MWS_DISABLE_2FA' ) && MWS_DISABLE_2FA ) || ! MWS_Settings::get( 'twofa_enabled' );
	}

	public static function init() {
		if ( self::disabled() ) {
			return;
		}
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'mark_app_password' ) );
		add_filter( 'authenticate', array( __CLASS__, 'check_code' ), 50, 3 );
		add_action( 'login_form', array( __CLASS__, 'login_field' ) );
		add_action( 'woocommerce_login_form', array( __CLASS__, 'login_field' ) );
	}

	public static function mark_app_password() {
		self::$app_password_used = true;
	}

	public static function login_field() {
		echo '<p><label for="mws_otp">Authentication code <span style="font-weight:400">(if two-factor is on)</span></label>'
			. '<input type="text" name="mws_otp" id="mws_otp" class="input" inputmode="numeric" autocomplete="one-time-code" size="20"></p>';
	}

	public static function generate_secret() {
		$secret = '';
		for ( $i = 0; $i < 32; $i++ ) {
			$secret .= self::ALPHA[ random_int( 0, 31 ) ];
		}
		return $secret;
	}

	public static function base32_decode( $secret ) {
		$bits = '';
		foreach ( str_split( strtoupper( preg_replace( '/[^A-Za-z2-7]/', '', $secret ) ) ) as $char ) {
			$bits .= str_pad( decbin( strpos( self::ALPHA, $char ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( bindec( $byte ) );
			}
		}
		return $out;
	}

	public static function code_at( $secret, $step ) {
		$hash   = hash_hmac( 'sha1', pack( 'N2', 0, $step ), self::base32_decode( $secret ), true );
		$offset = ord( $hash[19] ) & 0x0F;
		$value  = unpack( 'N', substr( $hash, $offset, 4 ) );
		return str_pad( (string) ( ( $value[1] & 0x7FFFFFFF ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/** Returns the matching time step (±30s window) or 0. */
	public static function verify_totp( $secret, $code, $now = null ) {
		$code = preg_replace( '/\s+/', '', (string) $code );
		if ( ! preg_match( '/^\d{6}$/', $code ) ) {
			return 0;
		}
		$step = (int) floor( ( null === $now ? time() : $now ) / 30 );
		foreach ( array( 0, -1, 1 ) as $drift ) {
			if ( hash_equals( self::code_at( $secret, $step + $drift ), $code ) ) {
				return $step + $drift;
			}
		}
		return 0;
	}

	private static function crypto_key() {
		return hash( 'sha256', wp_salt( 'auth' ), true );
	}

	private static function encrypt( $plain ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return 'p:' . $plain;
		}
		$iv = random_bytes( 16 );
		return 'e:' . base64_encode( $iv . openssl_encrypt( $plain, 'aes-256-cbc', self::crypto_key(), OPENSSL_RAW_DATA, $iv ) );
	}

	private static function decrypt( $stored ) {
		if ( 0 === strpos( $stored, 'p:' ) ) {
			return substr( $stored, 2 );
		}
		$raw = base64_decode( substr( $stored, 2 ) );
		return (string) openssl_decrypt( substr( $raw, 16 ), 'aes-256-cbc', self::crypto_key(), OPENSSL_RAW_DATA, substr( $raw, 0, 16 ) );
	}

	public static function is_enabled( $user_id ) {
		return (bool) get_user_meta( $user_id, self::SECRET, true );
	}

	/** Turns 2FA on after the user proves their app produces a valid code. Returns backup codes. */
	public static function enable( $user_id, $secret, $code ) {
		if ( ! self::verify_totp( $secret, $code ) ) {
			return false;
		}
		$plain  = array();
		$hashed = array();
		for ( $i = 0; $i < 8; $i++ ) {
			$backup   = bin2hex( random_bytes( 5 ) );
			$plain[]  = $backup;
			$hashed[] = wp_hash_password( $backup );
		}
		update_user_meta( $user_id, self::SECRET, self::encrypt( $secret ) );
		update_user_meta( $user_id, self::BACKUP, $hashed );
		return $plain;
	}

	public static function disable( $user_id ) {
		delete_user_meta( $user_id, self::SECRET );
		delete_user_meta( $user_id, self::BACKUP );
		delete_user_meta( $user_id, self::LAST );
	}

	/** Accepts a current code once, or an unused backup code. */
	public static function consume( $user_id, $code ) {
		$secret = self::decrypt( (string) get_user_meta( $user_id, self::SECRET, true ) );
		$step   = self::verify_totp( $secret, $code );
		if ( $step && $step > (int) get_user_meta( $user_id, self::LAST, true ) ) {
			update_user_meta( $user_id, self::LAST, $step );
			return true;
		}
		$code   = strtolower( preg_replace( '/\s+/', '', (string) $code ) );
		$hashed = (array) get_user_meta( $user_id, self::BACKUP, true );
		foreach ( $hashed as $i => $hash ) {
			if ( 10 === strlen( $code ) && wp_check_password( $code, $hash ) ) {
				unset( $hashed[ $i ] );
				update_user_meta( $user_id, self::BACKUP, array_values( $hashed ) );
				return true;
			}
		}
		return false;
	}

	public static function check_code( $user, $username = '', $password = '' ) {
		// An existing login cookie (no credentials typed) has already passed this check.
		if ( '' === (string) $username && '' === (string) $password ) {
			return $user;
		}
		if ( ! ( $user instanceof WP_User ) || self::$app_password_used || ! self::is_enabled( $user->ID ) ) {
			return $user;
		}
		$code = isset( $_POST['mws_otp'] ) ? sanitize_text_field( wp_unslash( $_POST['mws_otp'] ) ) : '';
		if ( '' !== $code && self::consume( $user->ID, $code ) ) {
			return $user;
		}
		return new WP_Error(
			'mws_2fa',
			'' === $code ? 'Enter the authentication code from your authenticator app.' : 'That authentication code is not valid.'
		);
	}
}
