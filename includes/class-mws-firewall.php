<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Request firewall. Rules look for attack *structure*, never for single characters,
 * so names like O'Brien, "#1" or a password with quotes pass through.
 */
class MWS_Firewall {

	const BANS = 'mws_temp_bans';

	public static function rules() {
		return array(
			'sqli_union'     => '/\bunion\b[\s(]+(?:(?:all|distinct)[\s(]+)?\bselect\b[\s(]*(?:null\b|\d|[\'"@*]|concat|user\b|version\b|database\b|char\b|[a-z_]+\s*,)/i',
			'sqli_tautology' => '/[\'"`)]\s*(?:\bor\b|\band\b|\|\||&&)\s*[\'"(]*(\w+)[\'"]?\s*=\s*[\'"]?\1\b/i',
			'sqli_time'      => '/(?:[\'"`)\d]\s*(?:;|\band\b|\bor\b|\bxor\b|\+|\|\|)|\bselect\b)\s*\(?\s*(?:sleep|pg_sleep|benchmark)\s*\(\s*\d+/i',
			'sqli_schema'    => '/\b(?:from|join)\s+[`\'"]?information_schema\b/i',
			'sqli_stacked'   => '/[\'"`)\d]\s*;\s*(?:drop|truncate|alter)\s+table\b|[\'"`)]\s*;\s*(?:insert\s+into|delete\s+from|update\s+\w+\s+set)\b/i',
			'sqli_file'      => '/\bload_file\s*\(\s*(?:[\'"]|0x)|\binto\s+(?:out|dump)file\s+[\'"]/i',
			'xss_script'     => '/<script\b[^>]*>/i',
			'xss_event'      => '/<[a-z][^<>]*[\s\/"\']on(?:error|load|click|mouseover|focus|toggle|animationstart|pointerenter)\s*=/i',
			'xss_protocol'   => '/(?:(?:href|src|action|formaction)\s*=\s*[\'"]?\s*|^\s*)javascript\s*:\s*[^\s]*[\(`=]/i',
			'traversal'      => '/(?:\.\.[\/\\\\]){2,}|[\/\\\\]etc[\/\\\\](?:passwd|shadow)\b|\bboot\.ini\b/i',
			'stream_wrapper' => '/\b(?:php:\/\/(?:input|filter)|phar:\/\/|expect:\/\/)/i',
			'php_code'       => '/<\?php\b|<\?=|\b(?:eval|assert|system|shell_exec|passthru|proc_open)\s*\(\s*(?:\$_(?:get|post|request|cookie)|base64_decode|gzinflate)/i',
			'jndi'           => '/\$\{jndi:/i',
		);
	}

	public static function init() {
		if ( mws_safe_mode() ) {
			return;
		}
		add_action( 'init', array( __CLASS__, 'run' ), 0 );
		if ( MWS_Settings::get( 'comment_ratelimit' ) ) {
			add_filter( 'preprocess_comment', array( __CLASS__, 'rate_limit_comments' ) );
		}
	}

	/** Returns the name of the first rule a string trips, or ''. */
	public static function match( $value ) {
		if ( ! is_string( $value ) || strlen( $value ) < 4 ) {
			return '';
		}
		if ( strlen( $value ) > 200000 ) {
			$value = substr( $value, 0, 100000 ) . substr( $value, -100000 );
		}
		// Undo one extra layer of URL encoding and inline SQL comments used to dodge filters.
		$normal = preg_replace( '#/\*.*?\*/#s', ' ', rawurldecode( $value ) );
		foreach ( self::rules() as $name => $regex ) {
			if ( preg_match( $regex, $value ) || preg_match( $regex, $normal ) ) {
				return $name;
			}
		}
		return '';
	}

	private static function password_keys() {
		return array( 'pwd', 'password', 'pass', 'pass1', 'pass2', 'pass1-text', 'password_1', 'password_2', 'password_current', 'account_password', 'post_password', 'user_pass', 'mws_otp' );
	}

	private static function flatten( $data, $depth = 0, &$out = array() ) {
		if ( $depth > 8 ) {
			return $out;
		}
		foreach ( (array) $data as $key => $value ) {
			if ( is_string( $key ) ) {
				if ( in_array( strtolower( $key ), self::password_keys(), true ) && is_string( $value ) ) {
					continue;
				}
				$out[] = $key;
			}
			if ( is_array( $value ) ) {
				self::flatten( $value, $depth + 1, $out );
			} elseif ( is_string( $value ) ) {
				$out[] = $value;
			}
		}
		return $out;
	}

	/** Everything in the current request that an attacker controls. */
	public static function collect_inputs() {
		// WordPress adds slashes to superglobals; rules must see the raw text.
		$cookies = array();
		foreach ( (array) $_COOKIE as $name => $value ) {
			if ( ! preg_match( '/^(wordpress|wp-|wp_|comment_author)/i', (string) $name ) ) {
				$cookies[ $name ] = $value;
			}
		}
		$values = self::flatten( wp_unslash( $_GET ) );
		self::flatten( wp_unslash( $_POST ), 0, $values );
		self::flatten( wp_unslash( $cookies ), 0, $values );
		if ( isset( $_SERVER['REQUEST_URI'] ) ) {
			$values[] = rawurldecode( wp_unslash( $_SERVER['REQUEST_URI'] ) );
		}
		$type = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( $_SERVER['CONTENT_TYPE'] ) : '';
		if ( false !== strpos( $type, 'json' ) ) {
			$json = json_decode( (string) file_get_contents( 'php://input', false, null, 0, 500000 ), true );
			if ( is_array( $json ) ) {
				self::flatten( $json, 0, $values );
			}
		}
		return $values;
	}

	public static function is_whitelisted( $ip ) {
		return $ip && MWS_DB::ip_in_list( $ip, MWS_Settings::lines( 'fw_whitelist' ) );
	}

	/** Logged-in authors, editors and admins write real HTML and code, so they are not inspected. */
	private static function is_trusted_user() {
		return is_user_logged_in() && current_user_can( 'edit_posts' );
	}

	private static function is_excluded_path() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		foreach ( MWS_Settings::lines( 'fw_excluded_paths' ) as $path ) {
			if ( 0 === strpos( $uri, '/' . ltrim( $path, '/' ) ) ) {
				return true;
			}
		}
		return false;
	}

	public static function run() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}
		$ip = MWS_DB::get_ip();
		if ( self::is_whitelisted( $ip ) ) {
			return;
		}
		if ( $ip && ( MWS_DB::ip_in_list( $ip, MWS_Settings::lines( 'fw_blocklist' ) ) || self::is_banned( $ip ) ) ) {
			self::deny( 'blocked_ip', 'Access denied.' );
			return;
		}
		if ( ! MWS_Settings::get( 'firewall_enabled' ) || self::is_trusted_user() || self::is_excluded_path() ) {
			return;
		}
		foreach ( self::collect_inputs() as $value ) {
			$rule = self::match( $value );
			if ( '' === $rule ) {
				continue;
			}
			$blocking = 'block' === MWS_Settings::get( 'firewall_mode' );
			MWS_DB::log_event(
				$blocking ? 'firewall_block' : 'firewall_flag',
				array(
					'rule'   => $rule,
					'sample' => substr( $value, 0, 200 ),
				),
				'high'
			);
			if ( $blocking ) {
				self::count_strike( $ip );
				self::deny( $rule, 'Request blocked by WP Security Pack firewall (rule: ' . $rule . ').' );
			}
			return;
		}
	}

	private static function deny( $reason, $message ) {
		status_header( 403 );
		nocache_headers();
		wp_die( esc_html( $message ), 'Forbidden', array( 'response' => 403 ) );
	}

	public static function get_bans() {
		$bans = (array) get_option( self::BANS, array() );
		return array_filter(
			$bans,
			function ( $until ) {
				return $until > time();
			}
		);
	}

	public static function is_banned( $ip ) {
		$bans = self::get_bans();
		return isset( $bans[ $ip ] );
	}

	public static function unban( $ip ) {
		$bans = self::get_bans();
		unset( $bans[ $ip ] );
		update_option( self::BANS, $bans );
	}

	/** Temporary ban after repeated hits. IPs that administrators log in from are never auto-banned. */
	private static function count_strike( $ip ) {
		if ( ! $ip || ! MWS_Settings::get( 'fw_autoban' ) || in_array( $ip, (array) get_option( 'mws_admin_ips', array() ), true ) ) {
			return;
		}
		$key  = 'mws_fw_hits_' . md5( $ip );
		$hits = (int) get_transient( $key ) + 1;
		set_transient( $key, $hits, HOUR_IN_SECONDS );
		if ( $hits >= MWS_Settings::get( 'fw_ban_threshold' ) ) {
			$bans        = self::get_bans();
			$bans[ $ip ] = time() + MINUTE_IN_SECONDS * MWS_Settings::get( 'fw_ban_minutes' );
			update_option( self::BANS, $bans );
			delete_transient( $key );
			MWS_DB::log_event( 'auto_ban', array( 'ip' => $ip ), 'high' );
		}
	}

	public static function rate_limit_comments( $data ) {
		$ip = MWS_DB::get_ip();
		if ( ! $ip || self::is_trusted_user() || self::is_whitelisted( $ip ) ) {
			return $data;
		}
		$key   = 'mws_comment_rl_' . md5( $ip );
		$count = (int) get_transient( $key );
		if ( $count >= 5 ) {
			MWS_DB::log_event( 'form_rate_limited', array( 'ip' => $ip ) );
			wp_die( 'Too many submissions. Please wait a few minutes and try again.', 'Rate limited', array( 'response' => 429 ) );
		}
		set_transient( $key, $count + 1, 10 * MINUTE_IN_SECONDS );
		return $data;
	}
}
