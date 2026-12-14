<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Menus, pages, form handling and UI helpers. */
class MWS_Admin {

	const BANNER_SNOOZE_DAYS = 7;

	public static function pages() {
		return array(
			'mws-dashboard'    => array( 'Dashboard', 'dashboard' ),
			'mws-scanner'      => array( 'Malware Scanner', 'scanner' ),
			'mws-firewall'     => array( 'Firewall', 'firewall' ),
			'mws-login'        => array( 'Login Security', 'login' ),
			'mws-api-security' => array( 'API Security', 'api' ),
			'mws-hardening'    => array( 'Hardening', 'hardening' ),
			'mws-vulns'        => array( 'Vulnerabilities', 'vulnerabilities' ),
			'mws-integrity'    => array( 'Integrity', 'integrity' ),
			'mws-file-lock'    => array( 'File Lock', 'file-lock' ),
			'mws-quarantine'   => array( 'Quarantine', 'quarantine' ),
			'mws-activity'     => array( 'Activity & Reports', 'activity' ),
			'mws-settings'     => array( 'Settings', 'settings' ),
		);
	}

	public static function sections() {
		return array(
			'firewall'  => array( 'firewall_enabled', 'firewall_mode', 'fw_autoban', 'fw_ban_threshold', 'fw_ban_minutes', 'fw_blocklist', 'fw_whitelist', 'fw_excluded_paths', 'trusted_proxies', 'upload_guard', 'uploads_lock', 'comment_ratelimit' ),
			'login'     => array( 'login_limit', 'login_max', 'login_lockout', 'generic_errors', 'twofa_enabled' ),
			'api'       => array( 'api_mode', 'api_allowed', 'api_query_key' ),
			'hardening' => array( 'disable_file_edit', 'disable_file_mods', 'hide_version', 'disable_xmlrpc', 'block_enumeration', 'security_headers', 'hsts', 'disable_app_pass' ),
			'settings'  => array( 'email_recipients', 'notify_findings', 'notify_clean', 'notify_integrity', 'notify_new_admin', 'notify_lockout', 'notify_admin_login', 'report_frequency', 'scan_schedule', 'scan_max_mb', 'scan_excluded', 'wpscan_token', 'show_banner', 'log_retention_days', 'delete_on_uninstall' ),
		);
	}

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_post_mws_save', array( __CLASS__, 'handle_save' ) );
		add_action( 'admin_post_mws_do', array( __CLASS__, 'handle_task' ) );
		add_action( 'wp_ajax_mws_scan_start', array( __CLASS__, 'ajax_scan_start' ) );
		add_action( 'wp_ajax_mws_scan_step', array( __CLASS__, 'ajax_scan_step' ) );
		add_action( 'wp_ajax_mws_hide_banner', array( __CLASS__, 'ajax_hide_banner' ) );
		add_action( 'admin_notices', array( __CLASS__, 'home_banner' ) );
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'dashboard_widget' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'user_2fa_field' ) );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'user_2fa_save' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( MWS_PLUGIN_FILE ), array( __CLASS__, 'action_links' ) );
	}

	public static function menu() {
		add_menu_page( 'WP Security Pack', 'Security Pack', 'manage_options', 'mws-dashboard', array( __CLASS__, 'render' ), 'dashicons-shield-alt', 76 );
		foreach ( self::pages() as $slug => $page ) {
			add_submenu_page( 'mws-dashboard', $page[0] . ' ‹ WP Security Pack', $page[0], 'manage_options', $slug, array( __CLASS__, 'render' ) );
		}
		// Every user can protect their own account.
		add_users_page( 'Two-Factor Auth', 'Two-Factor Auth', 'read', 'mws-2fa', array( __CLASS__, 'render_2fa' ) );
	}

	private static function current_slug() {
		return isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';
	}

	private static function is_plugin_screen() {
		return 0 === strpos( self::current_slug(), 'mws-' );
	}

	public static function assets( $hook ) {
		if ( ! self::is_plugin_screen() && 'index.php' !== $hook ) {
			return;
		}
		wp_enqueue_style( 'mws-admin', MWS_PLUGIN_URL . 'assets/admin.css', array(), MWS_VERSION );
		$deps = array( 'jquery' );
		if ( 'mws-2fa' === self::current_slug() ) {
			wp_enqueue_script( 'mws-qrcode', MWS_PLUGIN_URL . 'assets/vendor/qrcode.js', array(), '1.4.4', true );
			$deps[] = 'mws-qrcode';
		}
		wp_enqueue_script( 'mws-admin', MWS_PLUGIN_URL . 'assets/admin.js', $deps, MWS_VERSION, true );
		wp_localize_script( 'mws-admin', 'MWS', array( 'ajax' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'mws_nonce' ) ) );
	}

	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=mws-dashboard' ) ) . '">Dashboard</a>' );
		return $links;
	}

	/* ----- Rendering ----- */

	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Insufficient permissions.' );
		}
		$slug  = self::current_slug();
		$pages = self::pages();
		$slug  = isset( $pages[ $slug ] ) ? $slug : 'mws-dashboard';
		self::header( $slug, $pages[ $slug ][0] );
		include MWS_PLUGIN_DIR . 'includes/views/' . $pages[ $slug ][1] . '.php';
		self::footer();
	}

	public static function render_2fa() {
		self::header( 'mws-2fa', 'Two-Factor Auth' );
		include MWS_PLUGIN_DIR . 'includes/views/two-factor.php';
		self::footer();
	}

	private static function header( $slug, $title ) {
		$protected = MWS_Settings::get( 'firewall_enabled' ) && 'block' === MWS_Settings::get( 'firewall_mode' ) && ! mws_safe_mode();
		echo '<div class="wrap mws-app"><hr class="wp-header-end">';
		echo '<header class="mws-top"><div class="mws-brand">' . self::logo() . '<div><h1>' . esc_html( $title ) . '</h1><span>WP Security Pack ' . esc_html( MWS_VERSION ) . ' · Developed by <a href="https://softileo.com" target="_blank" rel="noopener">Softileo</a></span></div></div>';
		echo '<span class="mws-pill ' . ( $protected ? 'is-good' : 'is-bad' ) . '">' . ( $protected ? 'Firewall active' : 'Firewall not blocking' ) . '</span></header>';
		if ( current_user_can( 'manage_options' ) ) {
			echo '<nav class="mws-tabs" aria-label="Security sections">';
			foreach ( self::pages() as $page_slug => $page ) {
				echo '<a href="' . esc_url( admin_url( 'admin.php?page=' . $page_slug ) ) . '"' . ( $page_slug === $slug ? ' class="is-active" aria-current="page"' : '' ) . '>' . esc_html( $page[0] ) . '</a>';
			}
			echo '</nav>';
		}
		if ( mws_safe_mode() ) {
			echo '<div class="mws-alert is-warn">Safe mode is on (MWS_SAFE_MODE in wp-config.php). Blocking features are disabled.</div>';
		}
		self::flash_output();
		if ( 'mws-dashboard' === $slug ) {
			self::banner();
		}
	}

	private static function footer() {
		echo '<footer class="mws-footer"><strong>WP Security Pack</strong> · Developed by <a href="https://softileo.com" target="_blank" rel="noopener">Softileo</a> · <a href="mailto:hello@softileo.com">hello@softileo.com</a></footer></div>';
	}

	public static function logo() {
		return '<svg class="mws-logo" viewBox="0 0 40 44" width="40" height="44" aria-hidden="true"><path d="M20 2 37 8v13c0 11-7.2 18.3-17 21C10.200 39.300 3 32 3 21V8Z" fill="#3457ff"/><path d="m12.5 21.500 5.200 5.200 10-10.400" fill="none" stroke="#fff" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
	}

	private static function banner_visible() {
		return MWS_Settings::get( 'show_banner' ) && (int) get_user_meta( get_current_user_id(), 'mws_banner_hidden_until', true ) < time();
	}

	/** Softileo services banner. Closing it hides it for a week; it can be turned off in Settings. */
	public static function banner() {
		if ( ! self::banner_visible() ) {
			return;
		}
		$services = array( 'Web App Development', 'WordPress & WooCommerce', 'Shopify', 'AI & Automation', 'DevOps & Servers', 'Digital Marketing & SEO', 'Mobile Apps', 'UI & Graphic Design' );
		echo '<section class="mws-banner"><button type="button" class="mws-banner-close" aria-label="Hide for a week">×</button>';
		echo '<div><p class="mws-banner-title">WP Security Pack — Developed By Softileo</p>';
		echo '<p>Need a hand with your site or your next product? Softileo can help.</p><ul>';
		foreach ( $services as $service ) {
			echo '<li>' . esc_html( $service ) . '</li>';
		}
		echo '</ul></div><div class="mws-banner-cta">';
		echo '<a class="mws-btn is-light" href="https://softileo.com" target="_blank" rel="noopener">Visit softileo.com</a>';
		echo '<a class="mws-btn is-ghost" href="https://softileo.com/consultation" target="_blank" rel="noopener">Free consultation</a>';
		echo '<span>hello@softileo.com · +1 (725) 228-9346</span></div></section>';
	}

	public static function home_banner() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && 'dashboard' === $screen->id && current_user_can( 'manage_options' ) && self::banner_visible() ) {
			echo '<div class="mws-app mws-home-banner">';
			self::banner();
			echo '</div>';
		}
	}

	public static function dashboard_widget() {
		if ( current_user_can( 'manage_options' ) ) {
			wp_add_dashboard_widget( 'mws_widget', 'WP Security Pack', array( __CLASS__, 'widget_body' ) );
		}
	}

	public static function widget_body() {
		$rows = MWS_Notifier::report_rows( 7 );
		echo '<table class="widefat striped">';
		foreach ( array_slice( $rows, 0, 5, true ) as $label => $value ) {
			echo '<tr><td>' . esc_html( $label ) . '</td><td><strong>' . esc_html( $value ) . '</strong></td></tr>';
		}
		echo '</table><p><a href="' . esc_url( admin_url( 'admin.php?page=mws-dashboard' ) ) . '">Open security dashboard</a> · Developed by <a href="https://softileo.com" target="_blank" rel="noopener">Softileo</a></p>';
	}

	public static function ajax_hide_banner() {
		check_ajax_referer( 'mws_nonce', 'nonce' );
		update_user_meta( get_current_user_id(), 'mws_banner_hidden_until', time() + self::BANNER_SNOOZE_DAYS * DAY_IN_SECONDS );
		wp_send_json_success();
	}

	/* ----- Form helpers ----- */

	public static function form_open( $section ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="mws_save"><input type="hidden" name="section" value="' . esc_attr( $section ) . '">';
		wp_nonce_field( 'mws_save_' . $section );
	}

	public static function form_close( $label = 'Save changes' ) {
		echo '<p class="mws-savebar"><button type="submit" class="mws-btn">' . esc_html( $label ) . '</button></p></form>';
	}

	public static function toggle( $key, $title, $help = '' ) {
		echo '<label class="mws-row"><span class="mws-row-text"><strong>' . esc_html( $title ) . '</strong>';
		if ( $help ) {
			echo '<small>' . esc_html( $help ) . '</small>';
		}
		echo '</span><input type="checkbox" class="mws-switch" name="' . esc_attr( $key ) . '" value="1" ' . checked( (bool) MWS_Settings::get( $key ), true, false ) . '></label>';
	}

	public static function field( $key, $title, $help = '', $type = 'text', $options = array() ) {
		$value = MWS_Settings::get( $key );
		echo '<div class="mws-field"><label for="mws-' . esc_attr( $key ) . '"><strong>' . esc_html( $title ) . '</strong></label>';
		if ( $help ) {
			echo '<small>' . esc_html( $help ) . '</small>';
		}
		$attr = 'id="mws-' . esc_attr( $key ) . '" name="' . esc_attr( $key ) . '"';
		if ( 'textarea' === $type ) {
			echo '<textarea ' . $attr . ' rows="4">' . esc_textarea( $value ) . '</textarea>';
		} elseif ( 'select' === $type ) {
			echo '<select ' . $attr . '>';
			foreach ( $options as $option => $label ) {
				echo '<option value="' . esc_attr( $option ) . '" ' . selected( $value, $option, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select>';
		} else {
			echo '<input type="' . esc_attr( $type ) . '" ' . $attr . ' value="' . esc_attr( $value ) . '">';
		}
		echo '</div>';
	}

	/** A single-button action form. */
	public static function button( $task, $label, $args = array(), $style = '', $confirm = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="mws-inline"' . ( $confirm ? ' data-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>';
		echo '<input type="hidden" name="action" value="mws_do"><input type="hidden" name="task" value="' . esc_attr( $task ) . '">';
		foreach ( $args as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		wp_nonce_field( 'mws_do_' . $task );
		echo '<button type="submit" class="mws-btn ' . esc_attr( $style ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/* ----- Flash messages ----- */

	public static function flash( $message, $type = 'good', $secret = '' ) {
		set_transient( 'mws_flash_' . get_current_user_id(), compact( 'message', 'type', 'secret' ), 5 * MINUTE_IN_SECONDS );
	}

	private static function flash_output() {
		$key   = 'mws_flash_' . get_current_user_id();
		$flash = get_transient( $key );
		if ( ! $flash ) {
			return;
		}
		delete_transient( $key );
		echo '<div class="mws-alert is-' . esc_attr( $flash['type'] ) . '" role="status">' . esc_html( $flash['message'] );
		if ( $flash['secret'] ) {
			echo '<pre class="mws-secret">' . esc_html( $flash['secret'] ) . '</pre>';
		}
		echo '</div>';
	}

	private static function back( $fallback = 'mws-dashboard' ) {
		$url = wp_get_referer();
		wp_safe_redirect( $url ? $url : admin_url( 'admin.php?page=' . $fallback ) );
		exit;
	}

	/* ----- Handlers ----- */

	private static function posted( $key ) {
		return isset( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : '';
	}

	public static function handle_save() {
		$section  = sanitize_key( self::posted( 'section' ) );
		$sections = self::sections();
		if ( ! current_user_can( 'manage_options' ) || ! isset( $sections[ $section ] ) ) {
			wp_die( 'Insufficient permissions.' );
		}
		check_admin_referer( 'mws_save_' . $section );
		$values = array();
		foreach ( $sections[ $section ] as $key ) {
			$values[ $key ] = self::posted( $key );
		}
		$message = 'Settings saved.';
		$type    = 'good';
		// The token field is never pre-filled; blank means "keep the saved one".
		if ( 'settings' === $section && '' === $values['wpscan_token'] && ! self::posted( 'remove_token' ) ) {
			unset( $values['wpscan_token'] );
		}
		if ( 'firewall' === $section ) {
			$ip    = MWS_DB::get_ip();
			$lines = array_filter( array_map( 'trim', explode( "\n", (string) $values['fw_blocklist'] ) ) );
			$safe  = array_filter(
				$lines,
				function ( $range ) use ( $ip ) {
					return ! MWS_DB::ip_matches( $ip, $range );
				}
			);
			if ( count( $safe ) !== count( $lines ) ) {
				$message = 'Saved. Entries that would have blocked your own IP (' . $ip . ') were removed.';
				$type    = 'warn';
			}
			$values['fw_blocklist'] = implode( "\n", $safe );
		}
		MWS_Settings::update( $values );
		MWS_Cron::schedule();
		MWS_DB::log_event( 'settings_changed', array( 'section' => $section, 'by' => wp_get_current_user()->user_login ), 'low' );
		self::flash( $message, $type );
		self::back();
	}

	private static function outcome( $result, $success ) {
		if ( is_wp_error( $result ) ) {
			self::flash( $result->get_error_message(), 'bad' );
		} else {
			self::flash( $success );
		}
	}

	public static function handle_task() {
		$task = sanitize_key( self::posted( 'task' ) );
		check_admin_referer( 'mws_do_' . $task );
		$own_account = in_array( $task, array( 'twofa_enable', 'twofa_disable' ), true );
		if ( ! current_user_can( $own_account ? 'read' : 'manage_options' ) ) {
			wp_die( 'Insufficient permissions.' );
		}
		$path  = sanitize_text_field( self::posted( 'path' ) );
		$token = preg_replace( '/[^A-Za-z0-9]/', '', (string) self::posted( 'token' ) );
		$user  = wp_get_current_user();

		switch ( $task ) {
			case 'quarantine':
				$result = MWS_Quarantine::quarantine_file( $path );
				if ( ! is_wp_error( $result ) ) {
					global $wpdb;
					$wpdb->update( MWS_DB::results_table(), array( 'status' => 'quarantined' ), array( 'file_path' => $path ) );
				}
				self::outcome( $result, 'File moved to quarantine.' );
				break;
			case 'restore_official':
				$known  = self::is_reported_path( $path );
				$result = $known ? MWS_Checksums::restore_official( $path ) : new WP_Error( 'mws_path', 'That file is not in the current findings.' );
				if ( true === $result ) {
					global $wpdb;
					$wpdb->update( MWS_DB::results_table(), array( 'status' => 'fixed' ), array( 'file_path' => $path ) );
				}
				self::outcome( $result, 'Official copy restored.' );
				break;
			case 'dismiss':
				MWS_Scanner::dismiss( (int) self::posted( 'id' ) );
				self::flash( 'Marked as safe. It will be reported again only if the file changes.' );
				break;
			case 'q_restore':
				self::outcome( MWS_Quarantine::restore_file( $token ), 'File restored.' );
				break;
			case 'q_delete':
				self::outcome( MWS_Quarantine::delete_permanently( $token ), 'File permanently deleted.' );
				break;
			case 'audit':
				@set_time_limit( 120 );
				$report = MWS_Audit::run();
				self::flash( 'Check finished. Security score: ' . $report['score'] . '/100.' );
				break;
			case 'integrity':
				MWS_Integrity_Monitor::run_full_check( false );
				self::flash( 'Integrity check finished.' );
				break;
			case 'approve_admins':
				MWS_Integrity_Monitor::approve_admins();
				MWS_Integrity_Monitor::run_full_check( false );
				self::flash( 'Current administrators approved.' );
				break;
			case 'unban':
				$ip = sanitize_text_field( self::posted( 'ip' ) );
				MWS_Firewall::unban( $ip );
				MWS_Login::clear( $ip );
				self::flash( 'IP unblocked.' );
				break;
			case 'key_create':
				$plain = MWS_API_Security::create_key( sanitize_text_field( self::posted( 'label' ) ), sanitize_key( self::posted( 'scope' ) ) );
				self::flash( 'Copy this key now. It is stored only as a hash and cannot be shown again.', 'good', $plain );
				break;
			case 'key_revoke':
				MWS_API_Security::revoke_key( sanitize_key( self::posted( 'key' ) ) );
				self::flash( 'Key revoked.' );
				break;
			case 'file_lock':
				$lock = (bool) self::posted( 'lock' );
				self::outcome( MWS_File_Lock::set( $path, $lock ), $lock ? 'File locked.' : 'File unlocked.' );
				break;
			case 'report_send':
				$sent = MWS_Notifier::send_report();
				self::flash( $sent ? 'Report sent to ' . implode( ', ', MWS_Notifier::recipients() ) . '.' : 'WordPress could not send the email. Check your site mail setup.', $sent ? 'good' : 'bad' );
				break;
			case 'export_csv':
				self::export_csv();
				break;
			case 'export_settings':
				$data = MWS_Settings::all();
				unset( $data['wpscan_token'] );
				self::download( 'wp-security-pack-settings.json', 'application/json', wp_json_encode( $data, JSON_PRETTY_PRINT ) );
				break;
			case 'import_settings':
				$data = json_decode( (string) self::posted( 'json' ), true );
				if ( is_array( $data ) ) {
					MWS_Settings::update( array_filter( $data, 'is_scalar' ) );
					MWS_Cron::schedule();
					self::flash( 'Settings imported.' );
				} else {
					self::flash( 'That is not a valid settings file.', 'bad' );
				}
				break;
			case 'logout_all':
				WP_Session_Tokens::destroy_all_for_all_users();
				wp_set_auth_cookie( $user->ID );
				MWS_DB::log_event( 'all_sessions_ended', array( 'by' => $user->user_login ), 'high' );
				self::flash( 'Everyone else has been signed out.' );
				break;
			case 'clear_logs':
				global $wpdb;
				$wpdb->query( 'DELETE FROM ' . MWS_DB::events_table() );
				MWS_DB::log_event( 'logs_cleared', array( 'by' => $user->user_login ), 'high' );
				self::flash( 'Activity log cleared.' );
				break;
			case 'twofa_enable':
				$secret = (string) get_user_meta( $user->ID, 'mws_2fa_pending', true );
				$codes  = $secret ? MWS_Two_Factor::enable( $user->ID, $secret, self::posted( 'code' ) ) : false;
				if ( $codes ) {
					delete_user_meta( $user->ID, 'mws_2fa_pending' );
					self::flash( 'Two-factor login is on. Save these backup codes somewhere safe; each works once.', 'good', implode( "\n", $codes ) );
				} else {
					self::flash( 'The code did not match. Check your phone clock and try again.', 'bad' );
				}
				break;
			case 'twofa_disable':
				if ( MWS_Two_Factor::consume( $user->ID, self::posted( 'code' ) ) ) {
					MWS_Two_Factor::disable( $user->ID );
					self::flash( 'Two-factor login turned off.', 'warn' );
				} else {
					self::flash( 'Enter a valid current code or backup code to turn it off.', 'bad' );
				}
				break;
		}
		self::back();
	}

	private static function is_reported_path( $path ) {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . MWS_DB::results_table() . " WHERE file_path = %s AND status = 'active' LIMIT 1", $path ) );
	}

	private static function download( $name, $type, $body ) {
		nocache_headers();
		header( 'Content-Type: ' . $type . '; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . $name . '"' );
		echo $body;
		exit;
	}

	private static function export_csv() {
		$out = fopen( 'php://temp', 'w+' );
		fputcsv( $out, array( 'Time', 'Event', 'Severity', 'IP', 'URL', 'Details' ), ',', '"', '' );
		foreach ( MWS_Activity::recent( 5000 ) as $e ) {
			$row = array( $e->created_at, $e->event_type, $e->severity, $e->ip_address, $e->request_uri, $e->details );
			// Stop spreadsheet programs from running attacker text as a formula.
			$row = array_map(
				function ( $cell ) {
					return preg_match( '/^[=+\-@\t\r]/', (string) $cell ) ? "'" . $cell : $cell;
				},
				$row
			);
			fputcsv( $out, $row, ',', '"', '' );
		}
		rewind( $out );
		self::download( 'security-activity.csv', 'text/csv', stream_get_contents( $out ) );
	}

	private static function verify_ajax() {
		check_ajax_referer( 'mws_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( 'Insufficient permissions.' );
		}
	}

	public static function ajax_scan_start() {
		self::verify_ajax();
		@set_time_limit( 120 );
		$state = MWS_Scanner::start( 'manual' );
		if ( is_wp_error( $state ) ) {
			wp_send_json_error( $state->get_error_message() );
		}
		wp_send_json_success( $state );
	}

	public static function ajax_scan_step() {
		self::verify_ajax();
		@set_time_limit( 60 );
		wp_send_json_success( MWS_Scanner::step( 8 ) );
	}

	/* ----- Admin reset of another user's 2FA ----- */

	public static function user_2fa_field( $user ) {
		if ( current_user_can( 'manage_options' ) && MWS_Two_Factor::is_enabled( $user->ID ) ) {
			echo '<h2>Two-factor login</h2><label><input type="checkbox" name="mws_reset_2fa" value="1"> Turn off two-factor login for this user (lost phone)</label>';
		}
	}

	public static function user_2fa_save( $user_id ) {
		if ( current_user_can( 'manage_options' ) && ! empty( $_POST['mws_reset_2fa'] ) ) {
			check_admin_referer( 'update-user_' . $user_id );
			MWS_Two_Factor::disable( $user_id );
			MWS_DB::log_event( '2fa_reset', array( 'user_id' => $user_id ), 'high' );
		}
	}
}
