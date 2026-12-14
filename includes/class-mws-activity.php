<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Audit trail of the changes that matter after an incident. */
class MWS_Activity {

	public static function init() {
		add_action( 'activated_plugin', array( __CLASS__, 'plugin_on' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'plugin_off' ) );
		add_action( 'switch_theme', array( __CLASS__, 'theme' ) );
		add_action( 'delete_user', array( __CLASS__, 'user_deleted' ) );
		add_action( 'after_password_reset', array( __CLASS__, 'password_reset' ) );
	}

	private static function who() {
		$user = wp_get_current_user();
		return $user && $user->ID ? $user->user_login : 'system';
	}

	public static function plugin_on( $plugin ) {
		MWS_DB::log_event( 'plugin_activated', array( 'plugin' => $plugin, 'by' => self::who() ), 'low' );
	}

	public static function plugin_off( $plugin ) {
		MWS_DB::log_event( 'plugin_deactivated', array( 'plugin' => $plugin, 'by' => self::who() ), 'medium' );
	}

	public static function theme( $name ) {
		MWS_DB::log_event( 'theme_switched', array( 'theme' => $name, 'by' => self::who() ), 'medium' );
	}

	public static function user_deleted( $id ) {
		$user = get_userdata( $id );
		MWS_DB::log_event( 'user_deleted', array( 'username' => $user ? $user->user_login : $id, 'by' => self::who() ), 'medium' );
	}

	public static function password_reset( $user ) {
		MWS_DB::log_event( 'password_reset', array( 'username' => $user->user_login ), 'medium' );
	}

	public static function recent( $limit = 100 ) {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MWS_DB::events_table() . ' ORDER BY id DESC LIMIT %d', $limit ) );
	}

	public static function counts_since( $days ) {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', current_time( 'timestamp' ) - $days * DAY_IN_SECONDS );
		$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT event_type, COUNT(*) AS total FROM ' . MWS_DB::events_table() . ' WHERE created_at >= %s GROUP BY event_type', $since ) );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row->event_type ] = (int) $row->total;
		}
		return $out;
	}

	public static function prune() {
		global $wpdb;
		$before = gmdate( 'Y-m-d H:i:s', current_time( 'timestamp' ) - MWS_Settings::get( 'log_retention_days' ) * DAY_IN_SECONDS );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . MWS_DB::events_table() . ' WHERE created_at < %s', $before ) );
	}
}
