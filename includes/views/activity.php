<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$days = MWS_Notifier::report_days();
?>
<section class="mws-card">
	<div class="mws-flex"><h2>Report: last <?php echo (int) $days; ?> day(s)</h2><span><?php MWS_Admin::button( 'report_send', 'Email this report' ); MWS_Admin::button( 'export_csv', 'Download log (CSV)', array(), 'is-quiet' ); ?></span></div>
	<div class="mws-grid is-stats"><?php foreach ( MWS_Notifier::report_rows( $days ) as $label => $value ) : ?><div class="mws-stat"><b><?php echo esc_html( $value ); ?></b><span><?php echo esc_html( $label ); ?></span></div><?php endforeach; ?></div>
</section>
<section class="mws-card">
	<div class="mws-flex"><h2>Activity log</h2><?php MWS_Admin::button( 'clear_logs', 'Clear log', array(), 'is-small is-quiet', 'Delete the whole activity log?' ); ?></div>
	<div class="mws-table-wrap"><table class="mws-table"><thead><tr><th>Time</th><th>Event</th><th>Severity</th><th>IP</th><th>Details</th></tr></thead><tbody>
	<?php foreach ( MWS_Activity::recent( 100 ) as $e ) : ?>
		<tr><td><?php echo esc_html( $e->created_at ); ?></td><td><?php echo esc_html( str_replace( '_', ' ', $e->event_type ) ); ?></td><td><span class="mws-tag is-<?php echo 'high' === $e->severity ? 'bad' : ( 'medium' === $e->severity ? 'warn' : 'info' ); ?>"><?php echo esc_html( $e->severity ); ?></span></td><td><?php echo esc_html( $e->ip_address ); ?></td><td><code class="mws-snippet"><?php echo esc_html( substr( (string) $e->details, 0, 160 ) ); ?></code></td></tr>
	<?php endforeach; ?>
	</tbody></table></div>
</section>
