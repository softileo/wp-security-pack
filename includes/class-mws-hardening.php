<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MWS_Hardening {

	public static function init() {
		if ( MWS_Settings::get( 'disable_file_edit' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}
		if ( MWS_Settings::get( 'disable_file_mods' ) && ! defined( 'DISALLOW_FILE_MODS' ) ) {
			define( 'DISALLOW_FILE_MODS', true );
		}
		if ( MWS_Settings::get( 'hide_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'mask_version' ) );
			add_filter( 'script_loader_src', array( __CLASS__, 'mask_version' ) );
		}
		if ( MWS_Settings::get( 'disable_xmlrpc' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
		}
		if ( MWS_Settings::get( 'block_enumeration' ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'block_author_scan' ), 1 );
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_endpoints' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'hide_user_sitemap' ), 10, 2 );
		}
		if ( MWS_Settings::get( 'security_headers' ) ) {
			add_action( 'send_headers', array( __CLASS__, 'send_headers' ) );
			add_action( 'admin_init', array( __CLASS__, 'send_headers' ) );
			add_action( 'login_init', array( __CLASS__, 'send_headers' ) );
		}
		if ( MWS_Settings::get( 'disable_app_pass' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
	}

	/** Replaces only the WordPress version number; plugin and theme versions stay so caches still refresh. */
	public static function mask_version( $src ) {
		global $wp_version;
		if ( $src && false !== strpos( $src, 'ver=' . $wp_version ) ) {
			$src = add_query_arg( 'ver', substr( wp_hash( $wp_version ), 0, 8 ), $src );
		}
		return $src;
	}

	public static function block_author_scan() {
		if ( ! is_user_logged_in() && isset( $_GET['author'] ) ) {
			wp_safe_redirect( home_url( '/' ), 302 );
			exit;
		}
	}

	public static function hide_user_endpoints( $endpoints ) {
		if ( ! is_user_logged_in() ) {
			foreach ( array_keys( $endpoints ) as $route ) {
				if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
					unset( $endpoints[ $route ] );
				}
			}
		}
		return $endpoints;
	}

	public static function hide_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	public static function send_headers() {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		if ( MWS_Settings::get( 'hsts' ) && is_ssl() ) {
			header( 'Strict-Transport-Security: max-age=31536000' );
		}
	}
}
