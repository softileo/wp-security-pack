<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$results = (array) get_option( MWS_Integrity_Monitor::RESULTS, array() );
$last = get_option( 'mws_integrity_last_run', '' );
$titles = array( 'db_backdoors' => 'Database content', 'cron_abuse' => 'Scheduled tasks', 'new_admins' => 'New administrators', 'mu_plugins' => 'Must-use plugins', 'drop_ins' => 'Drop-in files' );
?>
<section class="mws-card mws-flex">
	<div><h2>Hidden reinfection check</h2><p class="mws-muted">Database, scheduled tasks, administrator accounts and auto-loaded files. Runs daily.<?php echo $last ? ' Last run ' . esc_html( $last ) . '.' : ''; ?></p></div>
	<?php MWS_Admin::button( 'integrity', 'Check now' ); ?>
</section>
<div class="mws-grid">
<?php foreach ( $titles as $group => $title ) : if ( ! isset( $results[ $group ] ) ) { continue; } $items = $results[ $group ]; ?>
	<section class="mws-card"><h2><?php echo esc_html( $title ); ?> <span class="mws-tag is-<?php echo $items ? 'warn' : 'good'; ?>"><?php echo $items ? count( $items ) . ' to review' : 'Clean'; ?></span></h2>
		<?php foreach ( $items as $item ) : ?>
			<p class="mws-kv"><?php foreach ( $item as $k => $v ) : ?><span><b><?php echo esc_html( $k ); ?>:</b> <?php echo esc_html( $v ); ?></span><?php endforeach; ?></p>
		<?php endforeach; ?>
		<?php if ( 'new_admins' === $group && $items ) { MWS_Admin::button( 'approve_admins', 'These are all mine', array(), 'is-quiet', 'Approve every current administrator?' ); } ?>
	</section>
<?php endforeach; ?>
</div>
