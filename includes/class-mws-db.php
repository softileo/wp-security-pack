<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MWS_DB {

	public static function results_table() {
		global $wpdb;
		return $wpdb->prefix . 'mws_scan_results';
	}

	public static function log_table() {
		global $wpdb;
		return $wpdb->prefix . 'mws_scan_log';
	}

	public static function events_table() {
		global $wpdb;
		return $wpdb->prefix . 'mws_security_events';
	}

	/** dbDelta creates missing tables and adds missing columns, so this is also the upgrade path. */
	public static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$collate = $wpdb->get_charset_collate();

		dbDelta(
			'CREATE TABLE ' . self::results_table() . " (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id VARCHAR(32) NOT NULL,
			file_path TEXT NOT NULL,
			line_number INT UNSIGNED DEFAULT 0,
			signature_key VARCHAR(64) NOT NULL,
			signature_label TEXT NOT NULL,
			category VARCHAR(50) NOT NULL DEFAULT 'other',
			risk_weight TINYINT UNSIGNED NOT NULL,
			snippet TEXT NOT NULL,
			file_hash VARCHAR(64) DEFAULT '',
			file_mtime DATETIME DEFAULT NULL,
			status VARCHAR(20) NOT NULL DEFAULT 'active',
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_id (scan_id),
			KEY status (status)
		) {$collate};"
		);

		dbDelta(
			'CREATE TABLE ' . self::log_table() . " (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id VARCHAR(32) NOT NULL,
			started_at DATETIME NOT NULL,
			finished_at DATETIME DEFAULT NULL,
			files_scanned INT UNSIGNED DEFAULT 0,
			findings INT UNSIGNED DEFAULT 0,
			trigger_type VARCHAR(20) DEFAULT 'manual',
			PRIMARY KEY  (id),
			KEY scan_id (scan_id)
		) {$collate};"
		);

		dbDelta(
			'CREATE TABLE ' . self::events_table() . " (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type VARCHAR(40) NOT NULL,
			severity VARCHAR(20) NOT NULL DEFAULT 'medium',
			ip_address VARCHAR(45) DEFAULT '',
			request_uri TEXT,
			details TEXT,
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY created_at (created_at)
		) {$collate};"
		);
	}

	public static function log_event( $type, $details = '', $severity = 'medium' ) {
		global $wpdb;
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		// Never keep secrets that arrive in a query string.
		$uri = preg_replace( '/((?:api_key|key|token|pwd|password)=)[^&]*/i', '$1***', $uri );
		$wpdb->insert(
			self::events_table(),
			array(
				'event_type'  => sanitize_key( $type ),
				'severity'    => sanitize_key( $severity ),
				'ip_address'  => self::get_ip(),
				'request_uri' => substr( $uri, 0, 500 ),
				'details'     => is_scalar( $details ) ? (string) $details : wp_json_encode( $details ),
				'created_at'  => current_time( 'mysql' ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/** Cloudflare's published edge ranges. A visitor cannot fake REMOTE_ADDR, so the header is safe from these. */
	private static function cloudflare_ranges() {
		return array(
			'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
			'108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
			'162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
			'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
			'2a06:98c0::/29', '2c0f:f248::/32',
		);
	}

	/** Matches an IP against a single address or CIDR range, IPv4 or IPv6. */
	public static function ip_matches( $ip, $range ) {
		$parts = explode( '/', trim( $range ), 2 );
		$a     = @inet_pton( $ip );
		$b     = @inet_pton( $parts[0] );
		if ( false === $a || false === $b || strlen( $a ) !== strlen( $b ) ) {
			return false;
		}
		$bits  = isset( $parts[1] ) ? (int) $parts[1] : strlen( $a ) * 8;
		$bytes = intdiv( $bits, 8 );
		if ( substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
		return ( ord( $a[ $bytes ] ) & $mask ) === ( ord( $b[ $bytes ] ) & $mask );
	}

	public static function ip_in_list( $ip, array $ranges ) {
		foreach ( $ranges as $range ) {
			if ( self::ip_matches( $ip, $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Client IP. Forwarding headers are believed only when the request really comes from
	 * Cloudflare or a proxy the admin listed, so attackers cannot spoof their way past a ban.
	 */
	public static function get_ip() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		if ( ! filter_var( $remote, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$trusted = MWS_Settings::lines( 'trusted_proxies' );
		if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::ip_in_list( $remote, self::cloudflare_ranges() ) ) {
			$cf = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
			if ( filter_var( $cf, FILTER_VALIDATE_IP ) ) {
				return $cf;
			}
		}
		if ( $trusted && ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && self::ip_in_list( $remote, $trusted ) ) {
			$chain = array_reverse( array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) ) );
			foreach ( $chain as $ip ) {
				if ( filter_var( $ip, FILTER_VALIDATE_IP ) && ! self::ip_in_list( $ip, $trusted ) ) {
					return $ip;
				}
			}
		}
		return $remote;
	}
}
