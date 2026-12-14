<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Brute-force lockout, generic error messages and administrator login tracking. */
class MWS_Login {

	public static function init() {
		if ( MWS_Settings::get( 'login_limit' ) && ! mws_safe_mode() ) {
			add_action( 'wp_login_failed', array( __CLASS__, 'record_failure' ) );
			add_action( 'application_password_failed_authentication', array( __CLASS__, 'record_failure' ) );
			// Priority 100: after password and 2FA checks, so a lockout cannot be overridden.
			add_filter( 'authenticate', array( __CLASS__, 'enforce_lockout' ), 100, 2 );
		}
		if ( MWS_Settings::get( 'generic_errors' ) ) {
			add_filter( 'authenticate', array( __CLASS__, 'generic_error' ), 99 );
		}
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
	}

	private static function key( $ip ) {
		return 'mws_login_fail_' . md5( $ip );
	}

	public static function is_locked_out( $ip ) {
		return $ip && ! MWS_Firewall::is_whitelisted( $ip ) && (int) get_transient( self::key( $ip ) ) >= MWS_Settings::get( 'login_max' );
	}

	public static function clear( $ip ) {
		delete_transient( self::key( $ip ) );
	}

	public static function record_failure( $username = '' ) {
		$ip = MWS_DB::get_ip();
		// While locked out, further attempts must not extend the lockout forever.
		if ( ! $ip || MWS_Firewall::is_whitelisted( $ip ) || self::is_locked_out( $ip ) ) {
			return;
		}
		$count = (int) get_transient( self::key( $ip ) ) + 1;
		set_transient( self::key( $ip ), $count, MINUTE_IN_SECONDS * MWS_Settings::get( 'login_lockout' ) );
		$name = is_string( $username ) ? sanitize_user( $username ) : '';
		MWS_DB::log_event( 'login_failed', array( 'username' => $name ), 'low' );
		if ( $count >= MWS_Settings::get( 'login_max' ) ) {
			MWS_DB::log_event( 'login_lockout', array( 'ip' => $ip, 'username' => $name ), 'high' );
			MWS_Notifier::alert(
				'notify_lockout',
				'Login lockout',
				array( 'IP ' . $ip . ' was locked out after ' . $count . ' failed logins (last username: ' . $name . ').' )
			);
		}
	}

	public static function enforce_lockout( $user, $username ) {
		if ( '' !== (string) $username && self::is_locked_out( MWS_DB::get_ip() ) ) {
			return new WP_Error(
				'mws_locked_out',
				sprintf( 'Too many failed login attempts. Try again in %d minutes.', MWS_Settings::get( 'login_lockout' ) )
			);
		}
		return $user;
	}

	public static function generic_error( $user ) {
		if ( is_wp_error( $user ) && array_intersect( $user->get_error_codes(), array( 'invalid_username', 'invalid_email', 'incorrect_password' ) ) ) {
			return new WP_Error( 'mws_invalid_login', 'The username or password is incorrect.' );
		}
		return $user;
	}

	public static function on_login( $login, $user ) {
		MWS_DB::log_event( 'login_success', array( 'username' => $login ), 'low' );
		if ( ! $user || ! $user->has_cap( 'manage_options' ) ) {
			return;
		}
		$ip = MWS_DB::get_ip();
		if ( ! $ip ) {
			return;
		}
		$known = (array) get_user_meta( $user->ID, 'mws_known_ips', true );
		if ( ! in_array( $ip, $known, true ) ) {
			MWS_Notifier::alert( 'notify_admin_login', 'Administrator login from a new IP', array( 'User ' . $login . ' signed in from ' . $ip . '.' ) );
		}
		$known = array_slice( array_unique( array_merge( array( $ip ), array_filter( $known ) ) ), 0, 10 );
		update_user_meta( $user->ID, 'mws_known_ips', $known );
		$admin_ips = array_slice( array_unique( array_merge( array( $ip ), (array) get_option( 'mws_admin_ips', array() ) ) ), 0, 10 );
		update_option( 'mws_admin_ips', $admin_ips, false );
		MWS_Firewall::unban( $ip );
	}
}
