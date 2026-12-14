<?php
/** Minimal stand-ins for the WordPress functions the tests reach. Not a WordPress replacement. */
$GLOBALS['opt'] = array();
$GLOBALS['tr']  = array();
$GLOBALS['um']  = array();
$GLOBALS['user_caps'] = array();
$GLOBALS['logged_in'] = false;
$GLOBALS['events'] = array();
$GLOBALS['mail'] = array();

$root = sys_get_temp_dir() . '/mws-test-' . getmypid() . '/';
@mkdir( $root . 'wp-content/uploads', 0777, true );
define( 'ABSPATH', $root );
define( 'WP_CONTENT_DIR', $root . 'wp-content' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'WEEK_IN_SECONDS', 604800 );
define( 'YEAR_IN_SECONDS', 31536000 );

class WP_Error {
	public $code, $message, $data;
	public function __construct( $c = '', $m = '', $d = null ) { $this->code = $c; $this->message = $m; $this->data = $d; }
	public function get_error_message() { return $this->message; }
	public function get_error_codes() { return array( $this->code ); }
}
class WP_User { public $ID; public function __construct( $id = 1 ) { $this->ID = $id; } }
class Test_Die extends Exception {}
class Test_DB {
	public $prefix = 'wp_', $options = 'wp_options', $posts = 'wp_posts';
	public function insert( $t, $d ) { $GLOBALS['events'][] = array( $t, $d ); return 1; }
	public function update() { return 1; }
	public function query() { return 1; }
	public function prepare( $q ) { return $q; }
	public function get_var() { return 0; }
	public function get_row() { return null; }
	public function get_results() { return array(); }
}
$GLOBALS['wpdb'] = new Test_DB();

function is_wp_error( $v ) { return $v instanceof WP_Error; }
function get_option( $k, $d = false ) { return array_key_exists( $k, $GLOBALS['opt'] ) ? $GLOBALS['opt'][ $k ] : $d; }
function update_option( $k, $v ) { $GLOBALS['opt'][ $k ] = $v; return true; }
function delete_option( $k ) { unset( $GLOBALS['opt'][ $k ] ); }
function get_transient( $k ) { return isset( $GLOBALS['tr'][ $k ] ) ? $GLOBALS['tr'][ $k ] : false; }
function set_transient( $k, $v ) { $GLOBALS['tr'][ $k ] = $v; }
function delete_transient( $k ) { unset( $GLOBALS['tr'][ $k ] ); }
function get_user_meta( $u, $k ) { return isset( $GLOBALS['um'][ $u ][ $k ] ) ? $GLOBALS['um'][ $u ][ $k ] : ''; }
function update_user_meta( $u, $k, $v ) { $GLOBALS['um'][ $u ][ $k ] = $v; }
function delete_user_meta( $u, $k ) { unset( $GLOBALS['um'][ $u ][ $k ] ); }
function sanitize_text_field( $s ) { return trim( strip_tags( (string) $s ) ); }
function sanitize_textarea_field( $s ) { return trim( strip_tags( (string) $s ) ); }
function sanitize_key( $s ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $s ) ); }
function sanitize_user( $s ) { return sanitize_text_field( $s ); }
function sanitize_email( $s ) { return trim( $s ); }
function is_email( $s ) { return (bool) filter_var( $s, FILTER_VALIDATE_EMAIL ); }
function wp_unslash( $v ) { return is_array( $v ) ? array_map( 'wp_unslash', $v ) : ( is_string( $v ) ? stripslashes( $v ) : $v ); }
function wp_json_encode( $v, $f = 0 ) { return json_encode( $v, $f ); }
function current_time( $t ) { return 'timestamp' === $t ? time() : gmdate( 'Y-m-d H:i:s' ); }
function add_action() {}
function add_filter() {}
function status_header() {}
function nocache_headers() {}
function wp_die( $m ) { throw new Test_Die( $m ); }
function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
function is_user_logged_in() { return $GLOBALS['logged_in']; }
function current_user_can( $c ) { return in_array( $c, $GLOBALS['user_caps'], true ); }
function wp_salt() { return 'test-salt-value'; }
function wp_hash( $s ) { return md5( 'salt' . $s ); }
function wp_hash_password( $p ) { return password_hash( $p, PASSWORD_BCRYPT, array( 'cost' => 4 ) ); }
function wp_check_password( $p, $h ) { return password_verify( $p, $h ); }
function wp_generate_password( $n ) { return substr( bin2hex( random_bytes( $n ) ), 0, $n ); }
function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
function untrailingslashit( $s ) { return rtrim( $s, '/' ); }
function trailingslashit( $s ) { return rtrim( $s, '/' ) . '/'; }
function get_locale() { return 'en_US'; }
function get_transient_timeout() { return 0; }
function wp_remote_get() { return new WP_Error( 'offline', 'no network in tests' ); }
function wp_remote_retrieve_response_code() { return 0; }
function get_plugins() { return array(); }
function wp_get_upload_dir() { return array( 'basedir' => WP_CONTENT_DIR . '/uploads' ); }
function wp_is_writable( $p ) { return is_writable( $p ); }
function get_bloginfo() { return 'Test Site'; }
function wp_specialchars_decode( $s ) { return $s; }
function home_url( $p = '' ) { return 'https://example.test' . $p; }
function admin_url( $p = '' ) { return 'https://example.test/wp-admin/' . $p; }
function esc_url( $u ) { return $u; }
function wp_check_invalid_utf8( $s ) { return $s; }
function wp_mail( $to, $s, $b ) { $GLOBALS['mail'][] = array( $to, $s, $b ); return true; }
