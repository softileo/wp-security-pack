<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Looks for weaknesses before someone else does: configuration, exposed files and risky software. */
class MWS_Audit {

	const RESULTS = 'mws_audit';

	private static function item( $status, $title, $detail, $fix = '', $weight = 5 ) {
		return compact( 'status', 'title', 'detail', 'fix', 'weight' );
	}

	/** $pass true => 'pass', otherwise the failure level given. */
	private static function check( $pass, $title, $ok, $problem, $fix, $weight = 5, $level = 'fail' ) {
		return self::item( $pass ? 'pass' : $level, $title, $pass ? $ok : $problem, $pass ? '' : $fix, $weight );
	}

	public static function configuration() {
		global $wpdb;
		$items   = array();
		$items[] = self::check( version_compare( PHP_VERSION, '8.2', '>=' ), 'PHP version', 'PHP ' . PHP_VERSION, 'PHP ' . PHP_VERSION . ' is old and may no longer get security fixes.', 'Ask your host to switch to a supported PHP version.', 8 );
		$items[] = self::check( 0 === strpos( home_url(), 'https://' ), 'HTTPS', 'The site address uses HTTPS.', 'The site is served without HTTPS.', 'Install an SSL certificate and change both site URLs to https://.', 8 );
		$items[] = self::check( ! ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ), 'Error display', 'PHP errors are not shown to visitors.', 'Errors are printed on pages and leak server paths.', 'Set WP_DEBUG_DISPLAY to false in wp-config.php.', 5 );
		$items[] = self::check( ! file_exists( WP_CONTENT_DIR . '/debug.log' ), 'Debug log', 'No public debug.log.', 'wp-content/debug.log exists and is often downloadable by anyone.', 'Delete it, or set WP_DEBUG_LOG to a path outside the web root.', 6 );

		$exposed = array();
		foreach ( array( '.env', '.git', '*.sql', '*.sql.gz', '*.zip', 'wp-config*.bak', 'wp-config*.old', 'wp-config*.save', 'wp-config*.txt', 'wp-config.php~', 'phpinfo.php', 'adminer*.php' ) as $pattern ) {
			foreach ( (array) glob( ABSPATH . $pattern ) as $path ) {
				$exposed[] = basename( $path );
			}
		}
		$items[] = self::check( ! $exposed, 'Sensitive files in the web root', 'No backups, dumps or repository folders found.', 'Publicly reachable: ' . implode( ', ', array_slice( $exposed, 0, 8 ) ), 'Delete them or move them outside the web root.', 10 );

		$items[] = self::check( ! get_user_by( 'login', 'admin' ), '"admin" username', 'No account uses the name "admin".', 'An account called "admin" is the first one attackers guess.', 'Create a new administrator and remove this one.', 5, 'warn' );
		$items[] = self::check( 'wp_' !== $wpdb->prefix, 'Database prefix', 'Custom table prefix.', 'Tables use the default wp_ prefix.', 'Low priority; change only with a full backup.', 1, 'warn' );

		$weak_salts = false;
		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY' ) as $salt ) {
			$weak_salts = $weak_salts || ! defined( $salt ) || strlen( constant( $salt ) ) < 32 || 'put your unique phrase here' === constant( $salt );
		}
		$items[] = self::check( ! $weak_salts, 'Security salts', 'Unique salts are set.', 'Login cookies are signed with missing or default salts.', 'Paste new salts from api.wordpress.org/secret-key into wp-config.php.', 9 );
		$items[] = self::check( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT, 'Theme and plugin editor', 'The built-in code editor is off.', 'A stolen admin login can edit PHP from the dashboard.', 'Turn on "Disable file editor" under Hardening.', 6, 'warn' );
		$items[] = self::check( ! ( get_option( 'users_can_register' ) && ! in_array( get_option( 'default_role' ), array( 'subscriber', 'customer' ), true ) ), 'Registration role', 'New sign-ups cannot get elevated access.', 'Anyone can register and receive the "' . get_option( 'default_role' ) . '" role.', 'Settings > General: set the default role to Subscriber.', 10 );
		$items[] = self::check( ! is_writable( ABSPATH . 'wp-config.php' ) || ! ( fileperms( ABSPATH . 'wp-config.php' ) & 0x0002 ), 'wp-config.php permissions', 'Not world-writable.', 'Any account on the server can change wp-config.php.', 'Set permissions to 640 or 600.', 9 );
		$items[] = self::check( (bool) MWS_Settings::get( 'disable_xmlrpc' ), 'XML-RPC', 'XML-RPC is off.', 'XML-RPC is often used for password guessing.', 'Disable it under Hardening unless Jetpack or the mobile app needs it.', 3, 'warn' );
		$items[] = self::check( MWS_Settings::get( 'firewall_enabled' ) && 'block' === MWS_Settings::get( 'firewall_mode' ), 'Firewall', 'The firewall is blocking attacks.', 'The firewall is off or only logging.', 'Enable blocking under Firewall.', 8 );

		$admins  = get_users( array( 'role' => 'administrator' ) );
		$without = array();
		foreach ( $admins as $admin ) {
			if ( ! MWS_Two_Factor::is_enabled( $admin->ID ) ) {
				$without[] = $admin->user_login;
			}
		}
		$items[] = self::check( ! $without, 'Two-factor login for administrators', 'Every administrator uses 2FA.', 'Without 2FA: ' . implode( ', ', array_slice( $without, 0, 8 ) ), 'Each administrator: Users > Two-Factor Auth.', 8, 'warn' );
		$items[] = self::check( count( $admins ) <= 3, 'Number of administrators', count( $admins ) . ' administrator account(s).', count( $admins ) . ' accounts have full control.', 'Downgrade accounts that do not need it.', 3, 'warn' );
		return $items;
	}

	public static function software() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$items = array();
		wp_version_check();
		wp_update_plugins();
		wp_update_themes();

		$core     = get_core_updates();
		$outdated = is_array( $core ) && ! empty( $core[0]->response ) && 'upgrade' === $core[0]->response;
		$items[]  = self::check( ! $outdated, 'WordPress core', 'WordPress is up to date.', 'A newer WordPress version is available.', 'Dashboard > Updates.', 10 );

		$plugins = get_plugins();
		foreach ( (array) get_plugin_updates() as $file => $data ) {
			$items[] = self::item( 'fail', 'Outdated plugin: ' . $data->Name, 'Installed ' . $data->Version . ', available ' . $data->update->new_version . '.', 'Update it from Dashboard > Updates.', 8 );
		}
		foreach ( (array) get_theme_updates() as $theme ) {
			$items[] = self::item( 'fail', 'Outdated theme: ' . $theme->get( 'Name' ), 'Installed ' . $theme->get( 'Version' ) . ', available ' . $theme->update['new_version'] . '.', 'Update it from Dashboard > Updates.', 7 );
		}
		$inactive = array();
		foreach ( $plugins as $file => $data ) {
			if ( is_plugin_inactive( $file ) ) {
				$inactive[] = $data['Name'];
			}
		}
		$items[] = self::check( ! $inactive, 'Inactive plugins', 'No unused plugins.', 'Unused code can still be attacked: ' . implode( ', ', array_slice( $inactive, 0, 8 ) ), 'Delete plugins you do not use.', 3, 'warn' );

		// Closed or abandoned plugins on WordPress.org.
		$deadline = time() + 40;
		foreach ( $plugins as $file => $data ) {
			$slug = dirname( $file );
			if ( '.' === $slug || time() > $deadline ) {
				continue;
			}
			$info = self::remote_json( 'mws_info_' . md5( $slug ), 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=' . rawurlencode( $slug ) );
			if ( isset( $info['error'] ) && 'closed' === $info['error'] ) {
				$items[] = self::item( 'fail', 'Closed plugin: ' . $data['Name'], 'WordPress.org has removed it from the directory, often for security reasons.', 'Replace it.', 10 );
			} elseif ( ! empty( $info['last_updated'] ) && strtotime( $info['last_updated'] ) < time() - 2 * YEAR_IN_SECONDS ) {
				$items[] = self::item( 'warn', 'Abandoned plugin: ' . $data['Name'], 'No release since ' . substr( $info['last_updated'], 0, 10 ) . '.', 'Look for a maintained alternative.', 4 );
			}
		}
		return array_merge( $items, self::known_vulnerabilities( $plugins ) );
	}

	/** Known CVEs from WPScan. Runs only when the site owner has added their own API token. */
	public static function known_vulnerabilities( array $plugins ) {
		$token = MWS_Settings::get( 'wpscan_token' );
		if ( ! $token ) {
			return array( self::item( 'info', 'Known vulnerability database', 'Add a WPScan API token under Settings to match your plugins against published vulnerabilities.', '', 0 ) );
		}
		$items = array();
		foreach ( $plugins as $file => $data ) {
			$slug = '.' === dirname( $file ) ? basename( $file, '.php' ) : dirname( $file );
			$info = self::remote_json(
				'mws_vuln_' . md5( $slug ),
				'https://wpscan.com/api/v3/plugins/' . rawurlencode( $slug ),
				array( 'headers' => array( 'Authorization' => 'Token token=' . $token ) )
			);
			if ( null === $info ) {
				$items[] = self::item( 'info', 'WPScan lookup stopped', 'The token was rejected or the daily request limit was reached.', '', 0 );
				break;
			}
			foreach ( (array) ( isset( $info[ $slug ]['vulnerabilities'] ) ? $info[ $slug ]['vulnerabilities'] : array() ) as $vuln ) {
				$fixed = isset( $vuln['fixed_in'] ) ? $vuln['fixed_in'] : '';
				if ( ! $fixed || version_compare( $data['Version'], $fixed, '<' ) ) {
					$items[] = self::item( 'fail', 'Vulnerable plugin: ' . $data['Name'], $vuln['title'], $fixed ? 'Update to ' . $fixed . ' or later.' : 'No fix published. Deactivate and replace it.', 10 );
				}
			}
		}
		return $items;
	}

	/** Decoded JSON cached for a day; array() for not found, null when the service refused. */
	private static function remote_json( $cache_key, $url, $args = array() ) {
		$cached = get_transient( $cache_key );
		if ( false !== $cached ) {
			return $cached;
		}
		$response = wp_remote_get( $url, $args + array( 'timeout' => 10 ) );
		if ( is_wp_error( $response ) ) {
			return array();
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( in_array( $code, array( 401, 403, 429 ), true ) ) {
			return null;
		}
		$data = (array) json_decode( wp_remote_retrieve_body( $response ), true );
		if ( isset( $data['sections'] ) ) {
			unset( $data['sections'], $data['versions'], $data['screenshots'] );
		}
		set_transient( $cache_key, $data, DAY_IN_SECONDS );
		return $data;
	}

	public static function score( array $items ) {
		$total = 0;
		$lost  = 0;
		foreach ( $items as $item ) {
			$total += $item['weight'];
			if ( 'fail' === $item['status'] ) {
				$lost += $item['weight'];
			} elseif ( 'warn' === $item['status'] ) {
				$lost += $item['weight'] / 2;
			}
		}
		return $total ? (int) round( 100 * ( $total - $lost ) / $total ) : 100;
	}

	public static function run() {
		$items = array_merge( self::configuration(), self::software() );
		$order = array( 'fail' => 0, 'warn' => 1, 'info' => 2, 'pass' => 3 );
		usort(
			$items,
			function ( $a, $b ) use ( $order ) {
				return array( $order[ $a['status'] ], -$a['weight'] ) <=> array( $order[ $b['status'] ], -$b['weight'] );
			}
		);
		$report = array(
			'time'  => current_time( 'mysql' ),
			'score' => self::score( $items ),
			'items' => $items,
		);
		update_option( self::RESULTS, $report, false );
		return $report;
	}

	public static function last() {
		return (array) get_option( self::RESULTS, array() );
	}
}
