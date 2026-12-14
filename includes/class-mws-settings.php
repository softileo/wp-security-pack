<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** One option, one list of defaults, one sanitizer. */
class MWS_Settings {

	const OPTION = 'mws_settings';

	private static $cache = null;

	/** key => array( type, default ). Types: bool, int, text, textarea, emails, or a list of allowed values. */
	public static function schema() {
		return array(
			// Firewall.
			'firewall_enabled'   => array( 'bool', 1 ),
			'firewall_mode'      => array( array( 'block', 'log' ), 'block' ),
			'fw_autoban'         => array( 'bool', 1 ),
			'fw_ban_threshold'   => array( 'int', 10, 3, 100 ),
			'fw_ban_minutes'     => array( 'int', 60, 5, 10080 ),
			'fw_blocklist'       => array( 'textarea', '' ),
			'fw_whitelist'       => array( 'textarea', '' ),
			'fw_excluded_paths'  => array( 'textarea', '' ),
			'trusted_proxies'    => array( 'textarea', '' ),
			// Uploads and forms.
			'upload_guard'       => array( 'bool', 1 ),
			'uploads_lock'       => array( 'bool', 1 ),
			'comment_ratelimit'  => array( 'bool', 1 ),
			// Login.
			'login_limit'        => array( 'bool', 1 ),
			'login_max'          => array( 'int', 5, 3, 50 ),
			'login_lockout'      => array( 'int', 30, 5, 1440 ),
			'generic_errors'     => array( 'bool', 1 ),
			'twofa_enabled'      => array( 'bool', 1 ),
			// Hardening.
			'disable_file_edit'  => array( 'bool', 0 ),
			'disable_file_mods'  => array( 'bool', 0 ),
			'hide_version'       => array( 'bool', 1 ),
			'disable_xmlrpc'     => array( 'bool', 0 ),
			'block_enumeration'  => array( 'bool', 1 ),
			'security_headers'   => array( 'bool', 1 ),
			'hsts'               => array( 'bool', 0 ),
			'disable_app_pass'   => array( 'bool', 0 ),
			// API.
			'api_mode'           => array( array( 'off', 'smart', 'strict' ), 'off' ),
			'api_allowed'        => array( 'textarea', "oembed/1.0\ncontact-form-7\nwpforms\nelementor\nelementor-pro\nwc/store\nwc-stripe\npaypal" ),
			'api_query_key'      => array( 'bool', 0 ),
			// Scanner.
			'scan_schedule'      => array( array( 'off', 'twicedaily', 'daily', 'weekly' ), 'daily' ),
			'scan_max_mb'        => array( 'int', 5, 1, 50 ),
			'scan_excluded'      => array( 'textarea', '' ),
			// Email.
			'email_recipients'   => array( 'emails', '' ),
			'notify_findings'    => array( 'bool', 1 ),
			'notify_clean'       => array( 'bool', 0 ),
			'notify_integrity'   => array( 'bool', 1 ),
			'notify_new_admin'   => array( 'bool', 1 ),
			'notify_lockout'     => array( 'bool', 0 ),
			'notify_admin_login' => array( 'bool', 0 ),
			'report_frequency'   => array( array( 'off', 'daily', 'weekly', 'monthly' ), 'weekly' ),
			// Other.
			'wpscan_token'       => array( 'text', '' ),
			'show_banner'        => array( 'bool', 1 ),
			'log_retention_days' => array( 'int', 90, 7, 365 ),
			'delete_on_uninstall' => array( 'bool', 0 ),
		);
	}

	public static function all() {
		if ( null === self::$cache ) {
			$defaults = array();
			foreach ( self::schema() as $key => $def ) {
				$defaults[ $key ] = $def[1];
			}
			self::$cache = array_merge( $defaults, (array) get_option( self::OPTION, array() ) );
		}
		return self::$cache;
	}

	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/** Non-empty trimmed lines of a textarea setting. */
	public static function lines( $key ) {
		return array_values( array_filter( array_map( 'trim', preg_split( '/[\r\n]+/', (string) self::get( $key ) ) ) ) );
	}

	public static function sanitize_value( $key, $value ) {
		$schema = self::schema();
		$def    = $schema[ $key ];
		$type   = $def[0];
		if ( is_array( $type ) ) {
			return in_array( $value, $type, true ) ? $value : $def[1];
		}
		switch ( $type ) {
			case 'bool':
				return empty( $value ) ? 0 : 1;
			case 'int':
				return max( $def[2], min( $def[3], (int) $value ) );
			case 'textarea':
				return sanitize_textarea_field( (string) $value );
			case 'emails':
				$emails = array_filter( array_map( 'sanitize_email', preg_split( '/[\s,;]+/', (string) $value ) ), 'is_email' );
				return implode( ', ', array_unique( $emails ) );
			default:
				return sanitize_text_field( (string) $value );
		}
	}

	/** Saves only the keys given; everything else keeps its value. */
	public static function update( array $values ) {
		$current = self::all();
		foreach ( $values as $key => $value ) {
			if ( isset( self::schema()[ $key ] ) ) {
				$current[ $key ] = self::sanitize_value( $key, $value );
			}
		}
		update_option( self::OPTION, $current );
		self::$cache = $current;
	}

	public static function flush() {
		self::$cache = null;
	}

	/** Carries settings over from version 3.x, once. */
	public static function migrate() {
		if ( false !== get_option( self::OPTION, false ) ) {
			return;
		}
		$map    = array(
			'mws_firewall_enabled'         => 'firewall_enabled',
			'mws_upload_guard_enabled'     => 'upload_guard',
			'mws_uploads_php_lock_enabled' => 'uploads_lock',
			'mws_form_ratelimit_enabled'   => 'comment_ratelimit',
			'mws_firewall_blocklist'       => 'fw_blocklist',
			'mws_firewall_whitelist'       => 'fw_whitelist',
			'mws_login_limit_enabled'      => 'login_limit',
			'mws_max_login_attempts'       => 'login_max',
			'mws_disable_file_edit'        => 'disable_file_edit',
			'mws_disable_file_mods'        => 'disable_file_mods',
			'mws_hide_wp_version'          => 'hide_version',
			'mws_xmlrpc_disable'           => 'disable_xmlrpc',
			'mws_integrity_alert_email'    => 'email_recipients',
		);
		$values = array();
		foreach ( $map as $old => $new ) {
			$v = get_option( $old, null );
			if ( null !== $v ) {
				$values[ $new ] = $v;
			}
		}
		// Old "API protection" required a key from everyone; logged-in users now pass, so keep it strict.
		if ( get_option( 'mws_api_protect_enabled' ) ) {
			$values['api_mode'] = 'strict';
		}
		self::$cache = null;
		self::update( $values );
		MWS_API_Security::migrate_legacy_key();
	}
}
