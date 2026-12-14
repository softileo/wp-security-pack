<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Compares core WP files against official checksums from api.wordpress.org.
 * Any mismatch or unexpected extra .php file in core folders is a strong
 * infection indicator, since core files should never be hand-modified.
 */
class MWS_Core_Integrity {

	public static function check() {
		global $wp_version;
		require ABSPATH . WPINC . '/version.php'; // ensures $wp_version, $wp_local_package available

		$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$url = sprintf(
			'https://api.wordpress.org/core/checksums/1.0/?version=%s&locale=%s',
			rawurlencode( $wp_version ),
			rawurlencode( $locale )
		);

		$response = wp_remote_get( $url, array( 'timeout' => 15 ) );
		if ( is_wp_error( $response ) ) {
			return array( 'error' => $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( empty( $data['checksums'] ) ) {
			return array( 'error' => 'Could not retrieve checksums for this WP version/locale.' );
		}

		$checksums = $data['checksums'];
		$modified = array();
		$missing  = array();

		foreach ( $checksums as $rel_path => $expected_hash ) {
			// Skip wp-content - core checksums don't cover it, and it's user content.
			if ( strpos( $rel_path, 'wp-content/' ) === 0 ) {
				continue;
			}
			$full_path = ABSPATH . $rel_path;
			if ( ! file_exists( $full_path ) ) {
				$missing[] = $rel_path;
				continue;
			}
			$actual_hash = md5_file( $full_path );
			if ( $actual_hash !== $expected_hash ) {
				$modified[] = $rel_path;
			}
		}

		return array(
			'wp_version' => $wp_version,
			'modified'   => $modified,
			'missing'    => $missing,
		);
	}
}
