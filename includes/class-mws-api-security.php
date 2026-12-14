<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * REST API gate.
 *
 * Logged-in users (cookie + nonce, or application password) always pass: the block editor,
 * Elementor and other builders depend on the REST API, and WordPress already checks their
 * permissions. The gate only applies to anonymous requests.
 */
class MWS_API_Security {

	const KEYS = 'mws_api_keys';

	public static function init() {
		// After core's application-password (90) and cookie (100) checks, so we know who is asking.
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'authenticate' ), 120 );
	}

	public static function migrate_legacy_key() {
		$old = get_option( 'mws_api_secret_key', '' );
		if ( $old ) {
			self::store_key( $old, 'Key from version 3', 'write' );
			delete_option( 'mws_api_secret_key' );
		}
	}

	public static function get_keys() {
		return (array) get_option( self::KEYS, array() );
	}

	private static function store_key( $plain, $label, $scope ) {
		$keys = self::get_keys();
		$id   = substr( hash( 'sha256', $plain ), 0, 12 );
		$keys[ $id ] = array(
			'label'   => $label,
			'scope'   => 'read' === $scope ? 'read' : 'write',
			'hash'    => hash( 'sha256', $plain ),
			'hint'    => substr( $plain, 0, 8 ),
			'created' => current_time( 'mysql' ),
			'used'    => '',
		);
		update_option( self::KEYS, $keys, false );
	}

	/** Returns the plain key once. Only its hash is stored. */
	public static function create_key( $label, $scope ) {
		$plain = 'mws_' . bin2hex( random_bytes( 24 ) );
		self::store_key( $plain, $label ? $label : 'API key', $scope );
		return $plain;
	}

	public static function revoke_key( $id ) {
		$keys = self::get_keys();
		unset( $keys[ $id ] );
		update_option( self::KEYS, $keys, false );
	}

	private static function request_key() {
		if ( ! empty( $_SERVER['HTTP_X_API_KEY'] ) ) {
			return trim( wp_unslash( $_SERVER['HTTP_X_API_KEY'] ) );
		}
		foreach ( array( 'HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION' ) as $name ) {
			if ( ! empty( $_SERVER[ $name ] ) && preg_match( '/^Bearer\s+(\S+)$/i', wp_unslash( $_SERVER[ $name ] ), $m ) ) {
				return $m[1];
			}
		}
		if ( MWS_Settings::get( 'api_query_key' ) && ! empty( $_GET['api_key'] ) ) {
			return sanitize_text_field( wp_unslash( $_GET['api_key'] ) );
		}
		return '';
	}

	/** The key record matching the request, or null. */
	private static function find_key( $plain ) {
		if ( '' === $plain ) {
			return null;
		}
		$hash = hash( 'sha256', $plain );
		$keys = self::get_keys();
		foreach ( $keys as $id => $key ) {
			if ( hash_equals( $key['hash'], $hash ) ) {
				if ( substr( $key['used'], 0, 10 ) !== substr( current_time( 'mysql' ), 0, 10 ) ) {
					$keys[ $id ]['used'] = current_time( 'mysql' );
					update_option( self::KEYS, $keys, false );
				}
				return $key;
			}
		}
		return null;
	}

	public static function current_route() {
		$route = isset( $GLOBALS['wp']->query_vars['rest_route'] ) ? $GLOBALS['wp']->query_vars['rest_route'] : '';
		return '/' . trim( (string) $route, '/' );
	}

	public static function is_protected( $route, $method, $mode ) {
		$route = strtolower( $route );
		$write = ! in_array( $method, array( 'GET', 'HEAD', 'OPTIONS' ), true );
		if ( 'smart' === $mode ) {
			// Core only: user listing, and any change to core content or settings.
			if ( preg_match( '#^/wp/v2/(users|settings|plugins|themes)(/|$)#', $route ) ) {
				return true;
			}
			return $write && preg_match( '#^/(wp/v2|batch/v1|wp-site-health|wp-block-editor)(/|$)#', $route );
		}
		if ( 'strict' === $mode ) {
			foreach ( MWS_Settings::lines( 'api_allowed' ) as $allowed ) {
				$prefix = '/' . trim( strtolower( $allowed ), '/' );
				if ( $route === $prefix || 0 === strpos( $route, $prefix . '/' ) ) {
					return false;
				}
			}
			return true;
		}
		return false;
	}

	public static function authenticate( $result ) {
		$mode = MWS_Settings::get( 'api_mode' );
		if ( 'off' === $mode || mws_safe_mode() || is_wp_error( $result ) || is_user_logged_in() ) {
			return $result;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( $_SERVER['REQUEST_METHOD'] ) : 'GET';
		if ( 'OPTIONS' === $method || ! self::is_protected( self::current_route(), $method, $mode ) ) {
			return $result;
		}
		$key = self::find_key( self::request_key() );
		if ( ! $key ) {
			return new WP_Error( 'mws_api_key_required', 'This endpoint needs a valid API key (X-API-Key header) or a signed-in user.', array( 'status' => 401 ) );
		}
		if ( 'read' === $key['scope'] && ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return new WP_Error( 'mws_api_key_read_only', 'This API key is read-only.', array( 'status' => 403 ) );
		}
		return $result;
	}
}
