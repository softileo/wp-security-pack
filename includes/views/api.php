<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$keys = MWS_API_Security::get_keys();
MWS_Admin::form_open( 'api' );
?>
<section class="mws-card"><h2>REST API protection</h2>
	<div class="mws-alert is-info">Signed-in users always pass, so Elementor, the block editor and other builders keep working. WordPress still checks their permissions.</div>
	<?php
	MWS_Admin::field( 'api_mode', 'Protection level for anonymous requests', '', 'select', array( 'off' => 'Off', 'smart' => 'Smart (recommended): hide users, block anonymous changes to WordPress core data', 'strict' => 'Strict: require an API key for every route not listed below' ) );
	MWS_Admin::field( 'api_allowed', 'Public routes in Strict mode', 'Front-end forms, shops and payment gateways need their routes here. One namespace per line.', 'textarea' );
	MWS_Admin::toggle( 'api_query_key', 'Also accept ?api_key= in the URL', 'Not recommended: URLs end up in server logs.' );
	?>
</section>
<?php MWS_Admin::form_close(); ?>
<section class="mws-card"><h2>API keys</h2>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="mws-formrow">
		<input type="hidden" name="action" value="mws_do"><input type="hidden" name="task" value="key_create"><?php wp_nonce_field( 'mws_do_key_create' ); ?>
		<input type="text" name="label" placeholder="Name, e.g. Mobile app" required aria-label="Key name">
		<select name="scope" aria-label="Access"><option value="read">Read only</option><option value="write">Read and write</option></select>
		<button type="submit" class="mws-btn">Create key</button>
	</form>
	<?php if ( ! $keys ) : ?><p class="mws-empty">No keys yet.</p><?php endif; ?>
	<?php foreach ( $keys as $id => $key ) : ?>
		<div class="mws-flex mws-listrow"><span><strong><?php echo esc_html( $key['label'] ); ?></strong> <code><?php echo esc_html( $key['hint'] ); ?>…</code> <span class="mws-tag is-info"><?php echo 'read' === $key['scope'] ? 'Read' : 'Read + write'; ?></span> <small class="mws-muted"><?php echo $key['used'] ? 'Last used ' . esc_html( $key['used'] ) : 'Never used'; ?></small></span>
		<?php MWS_Admin::button( 'key_revoke', 'Revoke', array( 'key' => $id ), 'is-small is-danger', 'Revoke this key? Apps using it will stop working.' ); ?></div>
	<?php endforeach; ?>
	<p class="mws-muted">Send it as a header: <code>X-API-Key: your-key</code>. A key opens the gate only; it does not grant WordPress permissions.</p>
</section>
