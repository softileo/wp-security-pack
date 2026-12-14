<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MWS_Quarantine {

	const MANIFEST = 'mws_quarantine_manifest';

	public static function prepare_dir() {
		if ( ! is_dir( MWS_QUARANTINE_DIR ) ) {
			wp_mkdir_p( MWS_QUARANTINE_DIR );
		}
		$rules = MWS_QUARANTINE_DIR . '/.htaccess';
		if ( is_dir( MWS_QUARANTINE_DIR ) && ! file_exists( $rules ) ) {
			@file_put_contents( $rules, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" );
			@file_put_contents( MWS_QUARANTINE_DIR . '/index.php', "<?php // Silence is golden.\n" );
		}
	}

	/** Files whose removal would take the site down. These should be restored, not quarantined. */
	private static function is_vital( $relative ) {
		return in_array( $relative, array( 'wp-config.php', 'index.php', '.htaccess', 'wp-load.php', 'wp-settings.php', 'wp-blog-header.php', 'wp-login.php' ), true )
			|| realpath( ABSPATH . $relative ) === realpath( MWS_PLUGIN_FILE );
	}

	/** Real path of a file that is safely inside the WordPress folder, or an error. */
	public static function resolve( $relative ) {
		$relative = ltrim( str_replace( '\\', '/', $relative ), '/' );
		$real     = realpath( ABSPATH . $relative );
		$root     = realpath( ABSPATH );
		if ( ! $real || ! is_file( $real ) ) {
			return new WP_Error( 'mws_missing', 'File no longer exists.' );
		}
		if ( 0 !== strpos( $real, rtrim( $root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR ) ) {
			return new WP_Error( 'mws_outside', 'That file is outside the WordPress folder.' );
		}
		return $real;
	}

	public static function quarantine_file( $relative ) {
		$relative = ltrim( $relative, '/' );
		$real     = self::resolve( $relative );
		if ( is_wp_error( $real ) ) {
			return $real;
		}
		if ( self::is_vital( $relative ) ) {
			return new WP_Error( 'mws_vital', 'Removing this file would break the site. Restore the official copy or edit it by hand.' );
		}
		self::prepare_dir();
		$token = wp_generate_password( 20, false );
		$dest  = MWS_QUARANTINE_DIR . '/' . $token . '.quarantined';
		if ( ! @rename( $real, $dest ) && ! ( @copy( $real, $dest ) && @unlink( $real ) ) ) {
			return new WP_Error( 'mws_move_failed', 'Could not move the file. Check permissions.' );
		}
		$manifest           = self::list_quarantined();
		$manifest[ $token ] = array(
			'original_path'  => $relative,
			'quarantined_at' => current_time( 'mysql' ),
		);
		update_option( self::MANIFEST, $manifest, false );
		return $token;
	}

	public static function restore_file( $token ) {
		$manifest = self::list_quarantined();
		if ( empty( $manifest[ $token ] ) ) {
			return new WP_Error( 'mws_unknown', 'Unknown quarantine item.' );
		}
		$src  = MWS_QUARANTINE_DIR . '/' . $token . '.quarantined';
		$dest = ABSPATH . ltrim( $manifest[ $token ]['original_path'], '/' );
		if ( ! is_file( $src ) ) {
			return new WP_Error( 'mws_missing', 'Quarantined file not found on disk.' );
		}
		if ( file_exists( $dest ) ) {
			return new WP_Error( 'mws_exists', 'A file already exists at the original location.' );
		}
		wp_mkdir_p( dirname( $dest ) );
		if ( ! @rename( $src, $dest ) ) {
			return new WP_Error( 'mws_restore_failed', 'Could not restore the file. Check permissions.' );
		}
		unset( $manifest[ $token ] );
		update_option( self::MANIFEST, $manifest, false );
		return true;
	}

	public static function delete_permanently( $token ) {
		$manifest = self::list_quarantined();
		if ( empty( $manifest[ $token ] ) ) {
			return new WP_Error( 'mws_unknown', 'Unknown quarantine item.' );
		}
		$src = MWS_QUARANTINE_DIR . '/' . $token . '.quarantined';
		if ( is_file( $src ) && ! @unlink( $src ) ) {
			return new WP_Error( 'mws_delete', 'Could not delete the file.' );
		}
		unset( $manifest[ $token ] );
		update_option( self::MANIFEST, $manifest, false );
		return true;
	}

	public static function list_quarantined() {
		return (array) get_option( self::MANIFEST, array() );
	}
}
