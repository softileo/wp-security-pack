<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$report = MWS_Audit::last();
$tags = array( 'fail' => array( 'Fix', 'bad' ), 'warn' => array( 'Improve', 'warn' ), 'info' => array( 'Note', 'info' ), 'pass' => array( 'OK', 'good' ) );
?>
<section class="mws-card mws-flex">
	<div><h2>Vulnerability check</h2><p class="mws-muted">Updates, closed and abandoned plugins, exposed files and risky configuration.<?php echo empty( $report['time'] ) ? '' : ' Last run ' . esc_html( $report['time'] ) . ', score ' . (int) $report['score'] . '/100.'; ?></p></div>
	<?php MWS_Admin::button( 'audit', 'Check now' ); ?>
</section>
<?php if ( ! empty( $report['items'] ) ) : ?>
<section class="mws-card">
	<?php foreach ( $report['items'] as $item ) : ?>
		<div class="mws-issue"><span class="mws-tag is-<?php echo esc_attr( $tags[ $item['status'] ][1] ); ?>"><?php echo esc_html( $tags[ $item['status'] ][0] ); ?></span>
			<div><strong><?php echo esc_html( $item['title'] ); ?></strong><small><?php echo esc_html( $item['detail'] ); ?></small><?php if ( $item['fix'] ) : ?><small><em><?php echo esc_html( $item['fix'] ); ?></em></small><?php endif; ?></div></div>
	<?php endforeach; ?>
</section>
<?php endif; ?>
