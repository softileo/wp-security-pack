<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Watches the places malware hides outside theme and plugin files. */
class MWS_Integrity_Monitor {

	const RESULTS = 'mws_integrity_last_results';

	public static function init() {
		add_action( 'user_register', array( __CLASS__, 'check_new_user' ) );
		add_action( 'set_user_role', array( __CLASS__, 'check_role_change' ), 10, 3 );
	}

	private static function code_markers() {
		return array( 'eval(', 'base64_decode(', 'gzinflate(', 'str_rot13(', 'create_function(', 'shell_exec(', 'passthru(' );
	}

	private static function first_marker( $text ) {
		foreach ( self::code_markers() as $marker ) {
			if ( false !== stripos( (string) $text, $marker ) ) {
				return $marker;
			}
		}
		return '';
	}

	public static function run_full_check( $notify = true ) {
		$results = array(
			'db_backdoors'  => self::scan_database(),
			'cron_abuse'    => self::scan_cron(),
			'new_admins'    => self::scan_admins(),
			'mu_plugins'    => self::scan_auto_loaded( glob( trailingslashit( WPMU_PLUGIN_DIR ) . '*.php' ) ),
			'drop_ins'      => self::scan_auto_loaded( self::drop_in_paths() ),
		);
		update_option( 'mws_integrity_last_run', current_time( 'mysql' ), false );
		update_option( self::RESULTS, $results, false );

		$lines = array();
		foreach ( $results as $group => $items ) {
			if ( $items ) {
				$lines[] = ucwords( str_replace( '_', ' ', $group ) ) . ': ' . count( $items );
			}
		}
		if ( $lines && $notify ) {
			MWS_Notifier::alert( 'notify_integrity', 'Integrity check found items to review', $lines );
		}
		return $results;
	}

	public static function scan_database() {
		global $wpdb;
		$found = array();
		// Our own options hold samples of blocked attacks, so they are left out.
		$options = $wpdb->get_results(
			"SELECT option_name, option_value FROM {$wpdb->options}
			WHERE ( autoload IN ('yes','on','auto','auto-on') OR option_name LIKE 'widget\\_%' )
			AND option_name NOT LIKE 'mws\\_%' AND option_name NOT LIKE '\\_transient%' AND option_name NOT LIKE '\\_site\\_transient%'"
		);
		foreach ( (array) $options as $opt ) {
			$marker = self::first_marker( $opt->option_value );
			if ( ! $marker && 0 === strpos( $opt->option_name, 'widget_' ) && preg_match( '/<script\b/i', $opt->option_value ) ) {
				$marker = '<script';
			}
			if ( $marker ) {
				$found[] = array(
					'type'   => 'option',
					'option' => $opt->option_name,
					'marker' => $marker,
				);
			}
		}
		$posts = $wpdb->get_results(
			"SELECT ID, post_title FROM {$wpdb->posts}
			WHERE post_status = 'publish'
			AND ( post_content LIKE '%<script%' OR post_content LIKE '%eval(%' OR post_content LIKE '%base64\\_decode(%' )
			LIMIT 100"
		);
		foreach ( (array) $posts as $post ) {
			$found[] = array(
				'type'    => 'post content with script or code',
				'post_id' => (int) $post->ID,
				'title'   => $post->post_title,
			);
		}
		return $found;
	}

	/** Random-looking scheduled hooks with nothing listening are a common reinfection loop. */
	public static function scan_cron() {
		$found = array();
		foreach ( (array) _get_cron_array() as $timestamp => $hooks ) {
			foreach ( (array) $hooks as $hook => $events ) {
				if ( preg_match( '/^([a-f0-9]{16,}|(wp_|_)?[a-z0-9]{20,})$/i', $hook ) && ! has_action( $hook ) ) {
					$found[] = array(
						'type' => 'cron hook',
						'hook' => $hook,
						'next' => gmdate( 'Y-m-d H:i', (int) $timestamp ),
					);
				}
			}
		}
		return $found;
	}

	private static function admin_ids() {
		return array_map( 'intval', (array) get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) ) );
	}

	/** Administrators added since the approved baseline. They stay listed until someone approves them. */
	public static function scan_admins() {
		$current  = self::admin_ids();
		$approved = (array) get_option( 'mws_known_admin_ids', array() );
		if ( ! $approved ) {
			update_option( 'mws_known_admin_ids', $current, false );
			return array();
		}
		$found = array();
		foreach ( array_diff( $current, array_map( 'intval', $approved ) ) as $id ) {
			$user = get_user_by( 'id', $id );
			if ( $user ) {
				$found[] = array(
					'type'     => 'new administrator',
					'username' => $user->user_login,
					'email'    => $user->user_email,
					'created'  => $user->user_registered,
				);
			}
		}
		return $found;
	}

	public static function approve_admins() {
		update_option( 'mws_known_admin_ids', self::admin_ids(), false );
	}

	private static function drop_in_paths() {
		$paths = array();
		foreach ( array( 'advanced-cache.php', 'db.php', 'object-cache.php', 'db-error.php', 'install.php', 'maintenance.php', 'sunrise.php' ) as $file ) {
			$paths[] = trailingslashit( WP_CONTENT_DIR ) . $file;
		}
		return $paths;
	}

	private static function scan_auto_loaded( $paths ) {
		$found = array();
		foreach ( (array) $paths as $path ) {
			if ( ! is_file( $path ) ) {
				continue;
			}
			$marker = self::first_marker( file_get_contents( $path ) );
			if ( $marker ) {
				$found[] = array(
					'type'   => 'auto-loaded file',
					'file'   => MWS_Scanner::relative( $path ),
					'marker' => $marker,
				);
			}
		}
		return $found;
	}

	public static function check_new_user( $user_id ) {
		$user = get_user_by( 'id', $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::report_admin( $user );
		}
	}

	public static function check_role_change( $user_id, $role, $old_roles ) {
		if ( 'administrator' === $role && $old_roles && ! in_array( 'administrator', (array) $old_roles, true ) ) {
			$user = get_user_by( 'id', $user_id );
			if ( $user ) {
				self::report_admin( $user );
			}
		}
	}

	private static function report_admin( $user ) {
		MWS_DB::log_event( 'new_admin_user', array( 'username' => $user->user_login ), 'high' );
		MWS_Notifier::alert( 'notify_new_admin', 'New administrator account', array( $user->user_login . ' (' . $user->user_email . ') now has administrator access.' ) );
	}
}
