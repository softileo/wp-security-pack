<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Official WordPress.org checksums. A file that matches its published hash is known good and
 * needs no pattern matching, so popular plugins can be scanned fully without false alarms.
 */
class MWS_Checksums {

	private static $plugins = null;

	private static function fetch_json( $url ) {
		$response = wp_remote_get( $url, array( 'timeout' => 15 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}
		return json_decode( wp_remote_retrieve_body( $response ), true );
	}

	public static function wp_version() {
		global $wp_version;
		return $wp_version;
	}

	/** path => md5 for core files, or empty array when unavailable. */
	public static function core() {
		$locale = get_locale();
		$key    = 'mws_core_sums_' . md5( self::wp_version() . $locale );
		$sums   = get_transient( $key );
		if ( false === $sums ) {
			$sums = array();
			foreach ( array_unique( array( $locale, 'en_US' ) ) as $try ) {
				$data = self::fetch_json( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( self::wp_version() ) . '&locale=' . rawurlencode( $try ) );
				if ( ! empty( $data['checksums'] ) ) {
					$sums = $data['checksums'];
					break;
				}
			}
			set_transient( $key, $sums, $sums ? DAY_IN_SECONDS : HOUR_IN_SECONDS );
		}
		return (array) $sums;
	}

	/** slug => version for installed plugins that live in their own folder. */
	public static function installed_plugins() {
		if ( null === self::$plugins ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			self::$plugins = array();
			foreach ( get_plugins() as $file => $data ) {
				$slug = dirname( $file );
				if ( '.' !== $slug && ! empty( $data['Version'] ) ) {
					self::$plugins[ $slug ] = $data['Version'];
				}
			}
		}
		return self::$plugins;
	}

	/** path => checksum record for one plugin release; empty for premium or custom plugins. */
	public static function plugin( $slug ) {
		$versions = self::installed_plugins();
		if ( empty( $versions[ $slug ] ) ) {
			return array();
		}
		$key  = 'mws_plugin_sums_' . md5( $slug . '|' . $versions[ $slug ] );
		$sums = get_transient( $key );
		if ( false === $sums ) {
			$data = self::fetch_json( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $versions[ $slug ] ) . '.json' );
			$sums = isset( $data['files'] ) ? $data['files'] : array();
			set_transient( $key, $sums, DAY_IN_SECONDS );
		}
		return (array) $sums;
	}

	private static function matches( $file, $expected ) {
		return in_array( md5_file( $file ), (array) $expected, true );
	}

	/**
	 * Compares one file with the official release.
	 *
	 * @return string 'ok', 'modified', 'extra' (not part of the release) or 'unknown'.
	 */
	public static function check( $relative ) {
		$file = ABSPATH . $relative;
		$core = self::core();
		if ( $core && 0 !== strpos( $relative, 'wp-content/' ) ) {
			if ( isset( $core[ $relative ] ) ) {
				return self::matches( $file, $core[ $relative ] ) ? 'ok' : 'modified';
			}
			return preg_match( '#^(wp-admin|wp-includes)/.+\.(php\d?|phtml|phar)$#i', $relative ) ? 'extra' : 'unknown';
		}
		if ( preg_match( '#^wp-content/plugins/([^/]+)/(.+)$#', $relative, $m ) ) {
			$sums = self::plugin( $m[1] );
			if ( ! $sums ) {
				return 'unknown';
			}
			if ( isset( $sums[ $m[2] ]['md5'] ) ) {
				return self::matches( $file, $sums[ $m[2] ]['md5'] ) ? 'ok' : 'modified';
			}
			return preg_match( '/\.(php\d?|phtml|phar)$/i', $m[2] ) ? 'extra' : 'unknown';
		}
		return 'unknown';
	}

	/** Replaces a modified core or WordPress.org plugin file with the official copy. */
	public static function restore_official( $relative ) {
		$core = self::core();
		if ( isset( $core[ $relative ] ) && 0 !== strpos( $relative, 'wp-content/' ) ) {
			$url      = 'https://core.svn.wordpress.org/tags/' . self::wp_version() . '/' . $relative;
			$expected = $core[ $relative ];
		} elseif ( preg_match( '#^wp-content/plugins/([^/]+)/(.+)$#', $relative, $m ) ) {
			$sums     = self::plugin( $m[1] );
			$versions = self::installed_plugins();
			if ( ! isset( $sums[ $m[2] ]['md5'] ) ) {
				return new WP_Error( 'mws_no_official', 'No official copy of this file is published.' );
			}
			$url      = 'https://plugins.svn.wordpress.org/' . $m[1] . '/tags/' . $versions[ $m[1] ] . '/' . $m[2];
			$expected = $sums[ $m[2] ]['md5'];
		} else {
			return new WP_Error( 'mws_no_official', 'Only WordPress core and WordPress.org plugin files can be restored.' );
		}
		$response = wp_remote_get( str_replace( ' ', '%20', $url ), array( 'timeout' => 30 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new WP_Error( 'mws_download', 'Could not download the official file.' );
		}
		$body = wp_remote_retrieve_body( $response );
		if ( ! in_array( md5( $body ), (array) $expected, true ) ) {
			return new WP_Error( 'mws_hash', 'The downloaded file failed checksum verification, so nothing was changed.' );
		}
		if ( false === file_put_contents( ABSPATH . $relative, $body ) ) {
			return new WP_Error( 'mws_write', 'Could not write the file. Check permissions or unlock it first.' );
		}
		return true;
	}
}
