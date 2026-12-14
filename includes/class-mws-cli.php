<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** WP Security Pack commands, including the ways back in if you lock yourself out. */
class MWS_CLI {

	/** Run a full scan now. */
	public function scan() {
		$state = MWS_Scanner::run_all();
		if ( is_wp_error( $state ) ) {
			WP_CLI::error( $state->get_error_message() );
		}
		WP_CLI::success( $state['done'] . ' files checked, ' . $state['findings'] . ' finding(s).' );
	}

	/**
	 * Remove a ban and login lockout for an IP.
	 *
	 * ## OPTIONS
	 * <ip>
	 */
	public function unblock( $args ) {
		MWS_Firewall::unban( $args[0] );
		MWS_Login::clear( $args[0] );
		WP_CLI::success( 'Unblocked ' . $args[0] . '. Check the permanent blocklist in settings too.' );
	}

	/**
	 * Turn off two-factor login for a user.
	 *
	 * ## OPTIONS
	 * <user>
	 *
	 * @subcommand 2fa-reset
	 */
	public function reset_2fa( $args ) {
		$user = get_user_by( 'login', $args[0] );
		if ( ! $user ) {
			WP_CLI::error( 'User not found.' );
		}
		MWS_Two_Factor::disable( $user->ID );
		WP_CLI::success( 'Two-factor turned off for ' . $args[0] );
	}

	/** Switch off the firewall and API gate. */
	public function disarm() {
		MWS_Settings::update( array( 'firewall_enabled' => 0, 'api_mode' => 'off' ) );
		WP_CLI::success( 'Firewall and API protection are off.' );
	}
}
