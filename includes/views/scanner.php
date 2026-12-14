<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
global $wpdb;
$results = (array) $wpdb->get_results( 'SELECT * FROM ' . MWS_DB::results_table() . " WHERE status = 'active' ORDER BY risk_weight DESC, file_path ASC LIMIT 2000" );
$files = array();
foreach ( $results as $row ) {
	$files[ $row->file_path ][] = $row;
}
$verdicts = array_map( array( 'MWS_Verdict', 'summarize' ), $files );
$rank = array( 'malicious' => 0, 'suspicious' => 1, 'info' => 2 );
uksort( $files, function ( $a, $b ) use ( $verdicts, $rank ) { return $rank[ $verdicts[ $a ]['level'] ] <=> $rank[ $verdicts[ $b ]['level'] ]; } );
$labels = array( 'malicious' => array( 'Malicious', 'bad' ), 'suspicious' => array( 'Review', 'warn' ), 'info' => array( 'Low risk', 'info' ) );
$state = MWS_Scanner::state();
?>
<section class="mws-card">
	<div class="mws-flex">
		<div><h2>Full site scan</h2><p class="mws-muted">Core and WordPress.org plugin files are compared with official checksums. Everything else is checked against malware patterns. Keep this tab open, or let the scheduled scan do it.</p></div>
		<button type="button" id="mws-scan" class="mws-btn" data-running="<?php echo isset( $state['status'] ) && 'running' === $state['status'] ? '1' : '0'; ?>">Start scan</button>
	</div>
	<div class="mws-progress" id="mws-progress" hidden><i></i></div>
	<p id="mws-scan-status" class="mws-muted" role="status"></p>
</section>
<?php if ( ! $files ) : ?>
	<section class="mws-card"><p class="mws-empty">No open findings.</p></section>
<?php endif; ?>
<?php foreach ( $files as $path => $hits ) : $verdict = $verdicts[ $path ]; $label = $labels[ $verdict['level'] ]; $official = MWS_Checksums::check( $path ); ?>
	<section class="mws-card mws-finding is-<?php echo esc_attr( $label[1] ); ?>">
		<div class="mws-finding-head"><span class="mws-tag is-<?php echo esc_attr( $label[1] ); ?>"><?php echo esc_html( $label[0] ); ?></span><code><?php echo esc_html( $path ); ?></code></div>
		<?php foreach ( $verdict['explanations'] as $exp ) : ?>
			<p><strong><?php echo esc_html( $exp['icon_label'] ); ?>.</strong> <?php echo esc_html( $exp['text'] ); ?></p>
		<?php endforeach; ?>
		<ul class="mws-clues"><?php foreach ( MWS_Scanner::infer_vector( $path, $hits[0]->file_mtime ) as $clue ) : ?><li><?php echo esc_html( $clue ); ?></li><?php endforeach; ?></ul>
		<div class="mws-actions">
			<?php
			if ( 'modified' === $official ) {
				MWS_Admin::button( 'restore_official', 'Restore official copy', array( 'path' => $path ), '', 'Replace this file with the official WordPress.org copy? Your changes to it will be lost.' );
			}
			MWS_Admin::button( 'quarantine', 'Quarantine file', array( 'path' => $path ), 'is-danger', 'Move this file to quarantine? Anything that depends on it will stop working.' );
			?>
		</div>
		<details><summary>Technical details (<?php echo count( $hits ); ?>)</summary>
			<div class="mws-table-wrap"><table class="mws-table"><thead><tr><th>Line</th><th>Risk</th><th>What matched</th><th>Code</th><th></th></tr></thead><tbody>
			<?php foreach ( $hits as $hit ) : ?>
				<tr><td><?php echo $hit->line_number ? (int) $hit->line_number : '-'; ?></td><td><?php echo (int) $hit->risk_weight; ?>/10</td><td><?php echo esc_html( $hit->signature_label ); ?></td>
				<td><code class="mws-snippet"><?php echo esc_html( $hit->snippet ); ?></code></td><td><?php MWS_Admin::button( 'dismiss', 'Mark safe', array( 'id' => $hit->id ), 'is-small is-quiet' ); ?></td></tr>
			<?php endforeach; ?>
			</tbody></table></div>
		</details>
	</section>
<?php endforeach; ?>
