<?php
/** Removes plugin data only if the site owner asked for that under Settings. */
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$mws = (array) get_option( 'mws_settings', array() );
foreach ( array( 'mws_scheduled_scan', 'mws_continue_scan', 'mws_daily_integrity_check' ) as $mws_hook ) {
	wp_clear_scheduled_hook( $mws_hook );
}
if ( empty( $mws['delete_on_uninstall'] ) ) {
	return;
}

global $wpdb;
foreach ( array( 'mws_scan_results', 'mws_scan_log', 'mws_security_events', 'mws_security_log' ) as $mws_table ) {
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$mws_table}" );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'mws\\_%' OR option_name LIKE '\\_transient\\_mws\\_%' OR option_name LIKE '\\_transient\\_timeout\\_mws\\_%'" );
$wpdb->query( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE 'mws\\_%'" );
// Quarantined files are left on disk on purpose: deleting them cannot be undone.
