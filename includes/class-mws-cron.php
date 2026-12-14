<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MWS_Cron {

	const SCAN     = 'mws_scheduled_scan';
	const CONTINUE_SCAN = 'mws_continue_scan';
	const DAILY    = 'mws_daily_integrity_check';

	public static function init() {
		add_action( self::SCAN, array( __CLASS__, 'start_scan' ) );
		add_action( self::CONTINUE_SCAN, array( __CLASS__, 'continue_scan' ) );
		add_action( self::DAILY, array( __CLASS__, 'daily' ) );
		add_filter( 'cron_schedules', array( __CLASS__, 'weekly' ) );
	}

	public static function weekly( $schedules ) {
		if ( ! isset( $schedules['weekly'] ) ) {
			$schedules['weekly'] = array( 'interval' => WEEK_IN_SECONDS, 'display' => 'Once weekly' );
		}
		return $schedules;
	}

	public static function schedule() {
		add_filter( 'cron_schedules', array( __CLASS__, 'weekly' ) );
		$frequency = MWS_Settings::get( 'scan_schedule' );
		if ( wp_get_schedule( self::SCAN ) !== $frequency ) {
			wp_clear_scheduled_hook( self::SCAN );
			if ( 'off' !== $frequency ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, $frequency, self::SCAN );
			}
		}
		if ( ! wp_next_scheduled( self::DAILY ) ) {
			wp_schedule_event( time() + 2 * HOUR_IN_SECONDS, 'daily', self::DAILY );
		}
	}

	public static function unschedule() {
		foreach ( array( self::SCAN, self::CONTINUE_SCAN, self::DAILY ) as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
	}

	public static function start_scan() {
		if ( ! is_wp_error( MWS_Scanner::start( 'cron' ) ) ) {
			self::continue_scan();
		}
	}

	public static function continue_scan() {
		$state = MWS_Scanner::step( 20 );
		if ( isset( $state['status'] ) && 'running' === $state['status'] ) {
			wp_schedule_single_event( time() + 60, self::CONTINUE_SCAN, array() );
		}
	}

	public static function daily() {
		MWS_Integrity_Monitor::run_full_check( true );
		if ( MWS_Settings::get( 'uploads_lock' ) ) {
			MWS_Upload_Guard::ensure_uploads_lock();
		}
		$audit = MWS_Audit::last();
		if ( empty( $audit['time'] ) || strtotime( $audit['time'] ) < current_time( 'timestamp' ) - 6 * DAY_IN_SECONDS ) {
			MWS_Audit::run();
		}
		MWS_Activity::prune();
		MWS_Notifier::maybe_send_report();
	}
}
