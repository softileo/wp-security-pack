<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Stops executable uploads and keeps PHP from running inside wp-content/uploads. */
class MWS_Upload_Guard {

	const MARKER = '# BEGIN WP Security Pack';

	public static function init() {
		if ( MWS_Settings::get( 'upload_guard' ) ) {
			add_filter( 'wp_handle_upload_prefilter', array( __CLASS__, 'guard_upload' ) );
			add_filter( 'wp_handle_sideload_prefilter', array( __CLASS__, 'guard_upload' ) );
			add_filter( 'wp_check_filetype_and_ext', array( __CLASS__, 'guard_filetype' ), 10, 4 );
		}
		if ( MWS_Settings::get( 'uploads_lock' ) ) {
			add_action( 'admin_init', array( __CLASS__, 'ensure_uploads_lock' ) );
		}
	}

	public static function dangerous_extensions() {
		return array( 'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps', 'cgi', 'pl', 'py', 'asp', 'aspx', 'jsp', 'jspx', 'exe', 'sh', 'bash', 'dll', 'so', 'htaccess', 'htpasswd' );
	}

	/** True for shell.php, shell.php.jpg and .htaccess; false for a file merely called "sh.png". */
	public static function has_dangerous_name( $name ) {
		$parts = explode( '.', strtolower( trim( $name, " \t\n\r\0\x0B." ) ) );
		if ( 1 === count( $parts ) ) {
			return in_array( ltrim( strtolower( $name ), '.' ), array( 'htaccess', 'htpasswd' ), true );
		}
		array_shift( $parts );
		return (bool) array_intersect( $parts, self::dangerous_extensions() );
	}

	public static function file_contains_php( $path ) {
		$handle = @fopen( $path, 'rb' );
		if ( ! $handle ) {
			return false;
		}
		$tail  = '';
		$found = false;
		while ( ! $found && ! feof( $handle ) ) {
			$chunk = $tail . fread( $handle, 65536 );
			$found = false !== stripos( $chunk, '<?php' );
			$tail  = substr( $chunk, -8 );
		}
		fclose( $handle );
		return $found;
	}

	public static function guard_upload( $file ) {
		$name = isset( $file['name'] ) ? $file['name'] : '';
		if ( self::has_dangerous_name( $name ) ) {
			MWS_DB::log_event( 'upload_blocked_extension', array( 'file' => $name ), 'high' );
			$file['error'] = 'WP Security Pack: executable or script files cannot be uploaded.';
			return $file;
		}
		// Plugin and theme ZIPs are compressed, and admins may attach code samples as documents.
		$ext = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( ! in_array( $ext, array( 'zip', 'txt', 'md', 'csv', 'pdf' ), true ) && ! empty( $file['tmp_name'] ) && self::file_contains_php( $file['tmp_name'] ) ) {
			MWS_DB::log_event( 'upload_blocked_content', array( 'file' => $name ), 'high' );
			$file['error'] = 'WP Security Pack: this file contains PHP code and was rejected.';
		}
		return $file;
	}

	public static function guard_filetype( $data, $file, $filename, $mimes ) {
		if ( self::has_dangerous_name( $filename ) ) {
			$data['ext']             = false;
			$data['type']            = false;
			$data['proper_filename'] = false;
		}
		return $data;
	}

	/** Adds our block to uploads/.htaccess without touching rules other plugins wrote there. */
	public static function ensure_uploads_lock() {
		$dir  = wp_get_upload_dir();
		$base = isset( $dir['basedir'] ) ? $dir['basedir'] : WP_CONTENT_DIR . '/uploads';
		if ( ! is_dir( $base ) || ! wp_is_writable( $base ) ) {
			return;
		}
		$path    = trailingslashit( $base ) . '.htaccess';
		$current = is_file( $path ) ? (string) file_get_contents( $path ) : '';
		if ( false === strpos( $current, self::MARKER ) ) {
			$block = self::MARKER . "\n"
				. "<FilesMatch \"\\.(?i:php[0-9]?|phtml|pht|phar|phps|cgi|pl)$\">\n"
				. "  <IfModule mod_authz_core.c>\n    Require all denied\n  </IfModule>\n"
				. "  <IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n  </IfModule>\n"
				. "</FilesMatch>\n# END WP Security Pack\n";
			if ( false !== @file_put_contents( $path, $current . ( '' === $current ? '' : "\n" ) . $block ) ) {
				MWS_DB::log_event( 'uploads_htaccess_restored', array( 'path' => $path ), 'low' );
			}
		}
		$index = trailingslashit( $base ) . 'index.php';
		if ( ! file_exists( $index ) ) {
			@file_put_contents( $index, "<?php\n// Silence is golden.\n" );
		}
	}
}
