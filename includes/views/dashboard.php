<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
global $wpdb;
$audit = MWS_Audit::last();
if ( empty( $audit['items'] ) ) {
	$audit = array( 'items' => MWS_Audit::configuration(), 'time' => '' );
	$audit['score'] = MWS_Audit::score( $audit['items'] );
}
$rows  = MWS_Notifier::report_rows( 7 );
$scan  = $wpdb->get_row( 'SELECT * FROM ' . MWS_DB::log_table() . ' WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1' );
$todo  = array_slice( array_filter( $audit['items'], function ( $i ) { return in_array( $i['status'], array( 'fail', 'warn' ), true ); } ), 0, 6 );
$score = (int) $audit['score'];
$tone  = $score >= 80 ? '#12a26b' : ( $score >= 55 ? '#d98a00' : '#d93a4a' );
?>
<div class="mws-grid is-split">
	<section class="mws-card mws-score">
		<div class="mws-ring" style="--score:<?php echo $score; ?>;--tone:<?php echo esc_attr( $tone ); ?>"><b><?php echo $score; ?></b><span>/ 100</span></div>
		<h2>Security score</h2>
		<p class="mws-muted"><?php echo $audit['time'] ? 'Last full check ' . esc_html( $audit['time'] ) : 'Configuration only. Run a full check for software too.'; ?></p>
		<?php MWS_Admin::button( 'audit', 'Run full check' ); ?>
	</section>
	<section class="mws-card">
		<h2>Fix these first</h2>
		<?php if ( ! $todo ) : ?>
			<p class="mws-empty">Nothing urgent. Keep scans and updates running.</p>
		<?php else : foreach ( $todo as $item ) : ?>
			<div class="mws-issue"><span class="mws-tag is-<?php echo 'fail' === $item['status'] ? 'bad' : 'warn'; ?>"><?php echo 'fail' === $item['status'] ? 'Fix' : 'Improve'; ?></span>
				<div><strong><?php echo esc_html( $item['title'] ); ?></strong><small><?php echo esc_html( $item['detail'] . ' ' . $item['fix'] ); ?></small></div></div>
		<?php endforeach; endif; ?>
	</section>
</div>
<div class="mws-grid is-stats">
	<?php foreach ( array( 'Open scan findings (files)', 'Attacks blocked by firewall', 'Failed logins', 'Dangerous uploads stopped' ) as $label ) : ?>
		<div class="mws-stat"><b><?php echo esc_html( $rows[ $label ] ); ?></b><span><?php echo esc_html( $label ); ?></span></div>
	<?php endforeach; ?>
</div>
<p class="mws-muted">Firewall and login figures cover the last 7 days.</p>
<section class="mws-card mws-flex">
	<div><h2>Malware scan</h2>
	<p class="mws-muted"><?php echo $scan ? esc_html( 'Last scan ' . $scan->finished_at . ': ' . $scan->files_scanned . ' files, ' . $scan->findings . ' finding(s).' ) : 'No scan has been run yet.'; ?></p></div>
	<a class="mws-btn" href="<?php echo esc_url( admin_url( 'admin.php?page=mws-scanner' ) ); ?>">Open scanner</a>
</section>
