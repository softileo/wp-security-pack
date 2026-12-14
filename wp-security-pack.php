<?php
/**
 * Plugin Name:       WP Security Pack
 * Plugin URI:        https://softileo.com
 * Description:       Firewall, malware scanner with official-checksum verification, two-factor login, API protection, vulnerability audit and email reports. Developed by Softileo.
 * Version:           4.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Mujahid Farooq (Softileo)
 * Author URI:        https://mujahidfarooq.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       wp-security-pack
 *
 * @package WPSecurityPack
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'MWS_VERSION', '4.0.0' );
define( 'MWS_PLUGIN_FILE', __FILE__ );
define( 'MWS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'MWS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
if ( ! defined( 'MWS_QUARANTINE_DIR' ) ) {
	define( 'MWS_QUARANTINE_DIR', WP_CONTENT_DIR . '/mws-quarantine' );
}

foreach ( array( 'settings', 'db', 'signatures', 'verdict', 'checksums', 'scanner', 'quarantine', 'firewall', 'upload-guard', 'api-security', 'login', 'two-factor', 'hardening', 'audit', 'integrity-monitor', 'activity', 'notifier', 'file-lock', 'cron', 'admin' ) as $mws_file ) {
	require_once MWS_PLUGIN_DIR . 'includes/class-mws-' . $mws_file . '.php';
}
unset( $mws_file );

/**
 * Recovery switch. Add define( 'MWS_SAFE_MODE', true ); to wp-config.php to turn off
 * every blocking feature (firewall, IP bans, login lockout, 2FA, API gate).
 */
function mws_safe_mode() {
	return defined( 'MWS_SAFE_MODE' ) && MWS_SAFE_MODE;
}

function mws_activate() {
	MWS_DB::create_tables();
	MWS_Settings::migrate();
	MWS_Quarantine::prepare_dir();
	MWS_Cron::schedule();
}
register_activation_hook( __FILE__, 'mws_activate' );
register_deactivation_hook( __FILE__, array( 'MWS_Cron', 'unschedule' ) );

/** Runs the database and settings upgrade once after a plugin update. */
function mws_maybe_upgrade() {
	if ( get_option( 'mws_version' ) === MWS_VERSION ) {
		return;
	}
	mws_activate();
	update_option( 'mws_version', MWS_VERSION );
}

function mws_boot() {
	mws_maybe_upgrade();
	MWS_Firewall::init();
	MWS_Upload_Guard::init();
	MWS_API_Security::init();
	MWS_Login::init();
	MWS_Two_Factor::init();
	MWS_Hardening::init();
	MWS_Integrity_Monitor::init();
	MWS_Activity::init();
	MWS_Cron::init();
	if ( is_admin() ) {
		MWS_Admin::init();
	}
	if ( defined( 'WP_CLI' ) && WP_CLI ) {
		require_once MWS_PLUGIN_DIR . 'includes/class-mws-cli.php';
		WP_CLI::add_command( 'mws', 'MWS_CLI' );
	}
}
add_action( 'plugins_loaded', 'mws_boot' );
