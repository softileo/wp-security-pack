<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Resumable scanner. Work is split into short steps so large sites finish on shared hosting
 * without hitting PHP or gateway time limits.
 */
class MWS_Scanner {

	const STATE   = 'mws_scan_state';
	const IGNORED = 'mws_ignored_findings';

	private static $code_ext = array( 'php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'pht', 'phar', 'inc', 'js', 'htaccess', 'ico' );

	public static function relative( $path ) {
		$root = str_replace( '\\', '/', ABSPATH );
		$path = str_replace( '\\', '/', $path );
		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : ltrim( $path, '/' );
	}

	private static function queue_file() {
		return MWS_QUARANTINE_DIR . '/queue-' . substr( wp_hash( 'mws-queue' ), 0, 16 ) . '.php';
	}

	public static function state() {
		return (array) get_option( self::STATE, array() );
	}

	private static function should_skip( $relative ) {
		if ( preg_match( '#(^|/)(node_modules|\.git|mws-quarantine)/#', $relative ) ) {
			return true;
		}
		// Only our own pattern list is skipped, because it necessarily matches itself.
		if ( substr( $relative, -strlen( '/includes/class-mws-signatures.php' ) ) === '/includes/class-mws-signatures.php'
			&& 0 === strpos( ABSPATH . $relative, MWS_PLUGIN_DIR ) ) {
			return true;
		}
		foreach ( MWS_Settings::lines( 'scan_excluded' ) as $excluded ) {
			if ( 0 === strpos( $relative, ltrim( $excluded, '/' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** Builds the list of files to inspect and creates the scan record. */
	public static function start( $trigger = 'manual' ) {
		global $wpdb;
		MWS_Quarantine::prepare_dir();
		$handle = fopen( self::queue_file(), 'wb' );
		if ( ! $handle ) {
			return new WP_Error( 'mws_queue', 'wp-content is not writable, so a scan cannot start.' );
		}
		fwrite( $handle, "<?php exit; ?>\n" );
		$offset   = ftell( $handle );
		$total    = 0;
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( untrailingslashit( ABSPATH ), FilesystemIterator::SKIP_DOTS ),
			RecursiveIteratorIterator::LEAVES_ONLY,
			RecursiveIteratorIterator::CATCH_GET_CHILD
		);
		foreach ( $iterator as $info ) {
			if ( ! $info->isFile() ) {
				continue;
			}
			$relative = self::relative( $info->getPathname() );
			$ext      = strtolower( $info->getExtension() );
			// Images and other non-code files matter only inside uploads, where PHP is hidden in them.
			$upload_file = 0 === strpos( $relative, 'wp-content/uploads/' ) && in_array( $ext, array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg' ), true );
			if ( ( ! in_array( $ext, self::$code_ext, true ) && ! $upload_file ) || self::should_skip( $relative ) || false !== strpos( $relative, "\n" ) ) {
				continue;
			}
			fwrite( $handle, $relative . "\n" );
			$total++;
		}
		fclose( $handle );

		$state = array(
			'scan_id'  => str_replace( '.', '', uniqid( 'scan_', true ) ),
			'offset'   => $offset,
			'total'    => $total,
			'done'     => 0,
			'findings' => 0,
			'status'   => 'running',
			'updated'  => time(),
		);
		update_option( self::STATE, $state, false );
		$wpdb->insert(
			MWS_DB::log_table(),
			array(
				'scan_id'      => $state['scan_id'],
				'started_at'   => current_time( 'mysql' ),
				'trigger_type' => $trigger,
			)
		);
		return $state;
	}

	/** Scans for up to $seconds and returns the updated state. */
	public static function step( $seconds = 8 ) {
		$state = self::state();
		if ( empty( $state['status'] ) || 'running' !== $state['status'] ) {
			return $state;
		}
		$handle = @fopen( self::queue_file(), 'rb' );
		if ( ! $handle ) {
			$state['status'] = 'failed';
			update_option( self::STATE, $state, false );
			return $state;
		}
		fseek( $handle, $state['offset'] );
		$deadline = microtime( true ) + $seconds;
		$complete = false;
		do {
			$line = fgets( $handle );
			if ( false === $line ) {
				$complete = true;
				break;
			}
			$relative = rtrim( $line, "\n" );
			foreach ( self::scan_relative( $relative ) as $hit ) {
				if ( self::store( $state['scan_id'], $relative, $hit ) ) {
					$state['findings']++;
				}
			}
			$state['done']++;
			$state['offset'] = ftell( $handle );
		} while ( microtime( true ) < $deadline );
		fclose( $handle );

		$state['updated'] = time();
		if ( $complete ) {
			$state['status'] = 'complete';
			self::finish( $state );
		}
		update_option( self::STATE, $state, false );
		return $state;
	}

	/** Blocking full scan for WP-CLI. */
	public static function run_all( $trigger = 'cli' ) {
		$state = self::start( $trigger );
		while ( ! is_wp_error( $state ) && 'running' === $state['status'] ) {
			$state = self::step( 30 );
		}
		return $state;
	}

	private static function finish( array $state ) {
		global $wpdb;
		// Replace the previous results only now, so the dashboard is never empty mid-scan.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . MWS_DB::results_table() . " WHERE status = 'active' AND scan_id <> %s", $state['scan_id'] ) );
		$wpdb->update(
			MWS_DB::log_table(),
			array(
				'finished_at'   => current_time( 'mysql' ),
				'files_scanned' => $state['done'],
				'findings'      => $state['findings'],
			),
			array( 'scan_id' => $state['scan_id'] )
		);
		@unlink( self::queue_file() );
		$lines = array( $state['done'] . ' files checked, ' . $state['findings'] . ' finding(s).' );
		if ( $state['findings'] > 0 ) {
			MWS_Notifier::alert( 'notify_findings', 'Scan found ' . $state['findings'] . ' item(s) to review', $lines );
		} else {
			MWS_Notifier::alert( 'notify_clean', 'Scan finished: no problems found', $lines );
		}
	}

	private static function hit( $key, $label, $weight, $category, $line = 0, $snippet = '' ) {
		return compact( 'key', 'label', 'weight', 'category', 'line', 'snippet' );
	}

	public static function scan_relative( $relative ) {
		$path = ABSPATH . $relative;
		if ( ! is_file( $path ) ) {
			return array();
		}
		$ext      = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		$official = MWS_Checksums::check( $relative );
		if ( 'ok' === $official ) {
			return array();
		}
		$hits = array();
		foreach ( MWS_Signatures::suspicious_paths() as $pattern => $data ) {
			if ( preg_match( $pattern, '/' . $relative ) && ! self::is_silence_stub( $path ) ) {
				$hits[] = self::hit( 'path:' . md5( $pattern ), $data[1], $data[0], $data[2], 0, '(flagged by file location)' );
				break;
			}
		}
		if ( 'modified' === $official && preg_match( '/^(php\d?|phtml|phar|js|htaccess)$/', $ext ) && 'wp-config-sample.php' !== $relative ) {
			$hits[] = self::hit( 'checksum_modified', 'File differs from the official release', 6, 'modified' );
		}
		if ( 'extra' === $official ) {
			$hits[] = self::hit( 'checksum_extra', 'PHP file that is not part of the official release', 7, 'modified' );
		}
		if ( filesize( $path ) > MWS_Settings::get( 'scan_max_mb' ) * 1048576 ) {
			return $hits;
		}
		if ( in_array( $ext, array( 'ico', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg' ), true ) ) {
			if ( MWS_Upload_Guard::file_contains_php( $path ) ) {
				$hits[] = self::hit( 'php_in_image', 'PHP code hidden inside an image or icon file', 9, 'disguise' );
			}
			return $hits;
		}
		return array_merge( $hits, self::scan_content( $path ) );
	}

	private static function is_silence_stub( $path ) {
		return 'index.php' === basename( $path ) && filesize( $path ) < 120
			&& preg_match( '#^<\?php\s*(//[^\n]*|/\*.*?\*/)?\s*(\?>)?\s*$#s', (string) file_get_contents( $path ) );
	}

	/** Signature matches for one file, at most five per signature. */
	public static function scan_content( $path ) {
		$content = @file_get_contents( $path );
		if ( false === $content || '' === $content ) {
			return array();
		}
		$hits  = array();
		$lines = null;
		foreach ( MWS_Signatures::all() as $key => $sig ) {
			list( $pattern, $weight, $label, $category ) = $sig;
			if ( ! preg_match_all( $pattern, $content, $matches, PREG_OFFSET_CAPTURE ) ) {
				continue;
			}
			if ( null === $lines ) {
				$lines = explode( "\n", $content );
			}
			foreach ( array_slice( $matches[0], 0, 5 ) as $match ) {
				$line    = substr_count( substr( $content, 0, $match[1] ), "\n" ) + 1;
				$snippet = isset( $lines[ $line - 1 ] ) ? substr( trim( $lines[ $line - 1 ] ), 0, 300 ) : '';
				$hits[]  = self::hit( $key, $label, $weight, $category, $line, $snippet );
			}
		}
		return $hits;
	}

	/** A dismissal holds for this exact file content; if the file changes it is reported again. */
	private static function ignore_key( $relative, $signature, $hash ) {
		return md5( $relative . '|' . $signature . '|' . $hash );
	}

	private static function store( $scan_id, $relative, array $hit ) {
		global $wpdb;
		$path    = ABSPATH . $relative;
		$hash    = (string) @hash_file( 'sha256', $path );
		$ignored = (array) get_option( self::IGNORED, array() );
		if ( isset( $ignored[ self::ignore_key( $relative, $hit['key'], $hash ) ] ) ) {
			return false;
		}
		$mtime = @filemtime( $path );
		$wpdb->insert(
			MWS_DB::results_table(),
			array(
				'scan_id'         => $scan_id,
				'file_path'       => $relative,
				'line_number'     => $hit['line'],
				'signature_key'   => $hit['key'],
				'signature_label' => $hit['label'],
				'category'        => $hit['category'],
				'risk_weight'     => $hit['weight'],
				'snippet'         => wp_check_invalid_utf8( $hit['snippet'], true ),
				'file_hash'       => $hash,
				'file_mtime'      => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : null,
				'status'          => 'active',
				'created_at'      => current_time( 'mysql' ),
			)
		);
		return true;
	}

	public static function dismiss( $id ) {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MWS_DB::results_table() . ' WHERE id = %d', $id ) );
		if ( ! $row ) {
			return false;
		}
		$ignored = (array) get_option( self::IGNORED, array() );
		$ignored[ self::ignore_key( $row->file_path, $row->signature_key, $row->file_hash ) ] = $row->file_path;
		update_option( self::IGNORED, $ignored, false );
		$wpdb->update( MWS_DB::results_table(), array( 'status' => 'dismissed' ), array( 'id' => $id ) );
		return true;
	}

	/** Heuristic hints on how a file probably got there. */
	public static function infer_vector( $relative, $mtime ) {
		$clues = array();
		if ( false !== strpos( $relative, 'wp-content/uploads/' ) ) {
			$clues[] = 'Inside uploads/: usually planted through an upload form or a vulnerable plugin.';
		}
		if ( preg_match( '#wp-content/plugins/([^/]+)/#', $relative, $m ) ) {
			$clues[] = 'Inside plugin "' . $m[1] . '": check the Vulnerabilities page and reinstall it from a trusted source.';
		}
		if ( preg_match( '#wp-content/themes/([^/]+)/#', $relative, $m ) ) {
			$clues[] = 'Inside theme "' . $m[1] . '": nulled or outdated themes are a common entry point.';
		}
		if ( false !== strpos( $relative, 'wp-config' ) ) {
			$clues[] = 'Touches wp-config.php: change your database password and security salts.';
		}
		if ( $mtime && time() - strtotime( $mtime . ' UTC' ) < 7 * DAY_IN_SECONDS ) {
			$clues[] = 'Changed in the last 7 days: check server access logs around that time.';
		}
		return $clues ? $clues : array( 'Compare the file modification time with your server access logs.' );
	}
}
