<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Makes critical files read-only. Stops careless or simple tampering, not an attacker with server access. */
class MWS_File_Lock {

	public static function files() {
		return array(
			'wp-config.php'         => 'Database credentials and site configuration',
			'.htaccess'             => 'Rewrite rules. WordPress cannot update permalinks while locked',
			'index.php'             => 'Front controller',
			'wp-admin/index.php'    => 'Dashboard entry point',
			'wp-admin/.htaccess'    => 'Admin folder access rules',
			'wp-includes/.htaccess' => 'Core folder access rules',
			'wp-content/index.php'  => 'Directory listing guard',
			'wp-content/.htaccess'  => 'Content folder access rules',
		);
	}

	public static function is_locked( $relative ) {
		$path = ABSPATH . $relative;
		clearstatcache( true, $path );
		return is_file( $path ) && 0 === ( fileperms( $path ) & 0222 );
	}

	public static function set( $relative, $lock ) {
		if ( ! array_key_exists( $relative, self::files() ) || ! is_file( ABSPATH . $relative ) ) {
			return new WP_Error( 'mws_file', 'That file cannot be changed here.' );
		}
		if ( ! @chmod( ABSPATH . $relative, $lock ? 0444 : 0644 ) ) {
			return new WP_Error( 'mws_chmod', 'The server did not allow the permission change.' );
		}
		MWS_DB::log_event( $lock ? 'file_locked' : 'file_unlocked', array( 'file' => $relative ), 'low' );
		return true;
	}
}
