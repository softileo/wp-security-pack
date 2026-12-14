<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<section class="mws-card"><h2>Lock critical files</h2>
	<p class="mws-muted">A locked file is read-only. Unlock it before updating WordPress or changing permalinks.</p>
	<?php foreach ( MWS_File_Lock::files() as $file => $about ) : if ( ! is_file( ABSPATH . $file ) ) { continue; } $locked = MWS_File_Lock::is_locked( $file ); ?>
		<div class="mws-flex mws-listrow"><span><code><?php echo esc_html( $file ); ?></code> <span class="mws-tag is-<?php echo $locked ? 'good' : 'info'; ?>"><?php echo $locked ? 'Locked' : 'Writable'; ?></span><br><small class="mws-muted"><?php echo esc_html( $about ); ?></small></span>
		<?php MWS_Admin::button( 'file_lock', $locked ? 'Unlock' : 'Lock', array( 'path' => $file, 'lock' => $locked ? '' : '1' ), $locked ? 'is-small is-quiet' : 'is-small' ); ?></div>
	<?php endforeach; ?>
</section>
