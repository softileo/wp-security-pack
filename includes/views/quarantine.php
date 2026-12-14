<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$items = MWS_Quarantine::list_quarantined();
?>
<section class="mws-card"><h2>Quarantine</h2>
	<p class="mws-muted">These files were moved away from their original place and cannot run. Nothing is deleted until you say so.</p>
	<?php if ( ! $items ) : ?><p class="mws-empty">Quarantine is empty.</p><?php endif; ?>
	<?php foreach ( $items as $token => $info ) : ?>
		<div class="mws-flex mws-listrow"><span><code><?php echo esc_html( $info['original_path'] ); ?></code><br><small class="mws-muted"><?php echo esc_html( $info['quarantined_at'] ); ?></small></span>
		<span><?php
			MWS_Admin::button( 'q_restore', 'Restore', array( 'token' => $token ), 'is-small is-quiet', 'Restore this file to its original location?' );
			MWS_Admin::button( 'q_delete', 'Delete', array( 'token' => $token ), 'is-small is-danger', 'Delete permanently? This cannot be undone.' );
		?></span></div>
	<?php endforeach; ?>
</section>
