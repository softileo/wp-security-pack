<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Every email goes through here, so the owner's choices are always respected. */
class MWS_Notifier {

	public static function recipients() {
		$list = array_filter( array_map( 'trim', explode( ',', (string) MWS_Settings::get( 'email_recipients' ) ) ) );
		return $list ? $list : array( get_option( 'admin_email' ) );
	}

	/** Sends only when the matching "notify_*" setting is on. */
	public static function alert( $setting, $subject, array $lines ) {
		if ( ! MWS_Settings::get( $setting ) ) {
			return false;
		}
		$body = '';
		foreach ( $lines as $line ) {
			$body .= '<p style="margin:0 0 10px">' . esc_html( $line ) . '</p>';
		}
		return self::send( $subject, $body );
	}

	public static function send( $subject, $inner_html ) {
		$html = '<div style="background:#f3f5f9;padding:28px 12px;font-family:Arial,Helvetica,sans-serif;color:#1c2434">'
			. '<div style="max-width:560px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden">'
			. '<div style="background:#0b1533;color:#fff;padding:20px 24px"><strong style="font-size:18px">WP Security Pack</strong><br><span style="font-size:12px;color:#aab6d6">Developed by Softileo</span></div>'
			. '<div style="padding:24px"><h2 style="margin:0 0 14px;font-size:18px">' . esc_html( $subject ) . '</h2>' . $inner_html
			. '<p style="margin:22px 0 0"><a href="' . esc_url( admin_url( 'admin.php?page=mws-dashboard' ) ) . '" style="background:#3457ff;color:#fff;padding:11px 18px;border-radius:8px;text-decoration:none">Open security dashboard</a></p></div>'
			. '<div style="padding:14px 24px;font-size:12px;color:#6b7690;border-top:1px solid #e6e9f2">' . esc_html( home_url() ) . ' &middot; Change email preferences under WP Security Pack &gt; Settings.<br>Need help? <a href="https://softileo.com">softileo.com</a></div></div></div>';
		return wp_mail(
			self::recipients(),
			'[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . $subject,
			$html,
			array( 'Content-Type: text/html; charset=UTF-8' )
		);
	}

	public static function report_days() {
		$days = array( 'daily' => 1, 'weekly' => 7, 'monthly' => 30 );
		$freq = MWS_Settings::get( 'report_frequency' );
		return isset( $days[ $freq ] ) ? $days[ $freq ] : 7;
	}

	/** label => number for the report period. */
	public static function report_rows( $days ) {
		global $wpdb;
		$counts = MWS_Activity::counts_since( $days );
		$get    = function ( $type ) use ( $counts ) {
			return isset( $counts[ $type ] ) ? $counts[ $type ] : 0;
		};
		$audit  = MWS_Audit::last();
		return array(
			'Security score'                 => isset( $audit['score'] ) ? $audit['score'] . ' / 100' : 'Not checked yet',
			'Open scan findings (files)'     => (int) $wpdb->get_var( 'SELECT COUNT(DISTINCT file_path) FROM ' . MWS_DB::results_table() . " WHERE status = 'active'" ),
			'Attacks blocked by firewall'    => $get( 'firewall_block' ),
			'IPs temporarily banned'         => $get( 'auto_ban' ),
			'Failed logins'                  => $get( 'login_failed' ),
			'Login lockouts'                 => $get( 'login_lockout' ),
			'Dangerous uploads stopped'      => $get( 'upload_blocked_extension' ) + $get( 'upload_blocked_content' ),
			'New administrator accounts'     => $get( 'new_admin_user' ),
		);
	}

	public static function send_report() {
		$days = self::report_days();
		$body = '<p>Summary of the last ' . (int) $days . ' day(s):</p><table style="width:100%;border-collapse:collapse">';
		foreach ( self::report_rows( $days ) as $label => $value ) {
			$body .= '<tr><td style="padding:9px 0;border-bottom:1px solid #eef0f6">' . esc_html( $label ) . '</td><td style="padding:9px 0;border-bottom:1px solid #eef0f6;text-align:right"><strong>' . esc_html( $value ) . '</strong></td></tr>';
		}
		return self::send( 'Security report', $body . '</table>' );
	}

	/** Called daily; sends when the chosen interval has passed. */
	public static function maybe_send_report() {
		if ( 'off' === MWS_Settings::get( 'report_frequency' ) ) {
			return;
		}
		$last = (int) get_option( 'mws_last_report', 0 );
		if ( time() - $last >= self::report_days() * DAY_IN_SECONDS - HOUR_IN_SECONDS ) {
			update_option( 'mws_last_report', time(), false );
			self::send_report();
		}
	}
}
