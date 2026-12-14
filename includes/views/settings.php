<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
MWS_Admin::form_open( 'settings' );
?>
<div class="mws-grid">
	<section class="mws-card"><h2>Email alerts</h2>
		<?php
		MWS_Admin::field( 'email_recipients', 'Send to', 'Separate addresses with commas. Empty uses the site admin email.' );
		MWS_Admin::toggle( 'notify_findings', 'Scan found something' );
		MWS_Admin::toggle( 'notify_clean', 'Scan finished with no problems' );
		MWS_Admin::toggle( 'notify_integrity', 'Integrity check found something' );
		MWS_Admin::toggle( 'notify_new_admin', 'New administrator account' );
		MWS_Admin::toggle( 'notify_lockout', 'Login lockout' );
		MWS_Admin::toggle( 'notify_admin_login', 'Administrator login from a new IP' );
		MWS_Admin::field( 'report_frequency', 'Summary report', '', 'select', array( 'off' => 'Never', 'daily' => 'Daily', 'weekly' => 'Weekly', 'monthly' => 'Monthly' ) );
		?>
	</section>
	<div>
		<section class="mws-card"><h2>Scanning</h2>
			<?php
			MWS_Admin::field( 'scan_schedule', 'Automatic scan', '', 'select', array( 'off' => 'Off', 'twicedaily' => 'Twice a day', 'daily' => 'Daily', 'weekly' => 'Weekly' ) );
			MWS_Admin::field( 'scan_max_mb', 'Skip content checks above (MB)', '', 'number' );
			MWS_Admin::field( 'scan_excluded', 'Folders to skip', 'One path per line, e.g. wp-content/cache/', 'textarea' );
			?>
		</section>
		<section class="mws-card"><h2>General</h2>
			<div class="mws-field"><label for="mws-token"><strong>WPScan API token (optional)</strong></label><small>For known-vulnerability matching. Check WPScan's terms for your plan.</small>
				<input type="password" id="mws-token" name="wpscan_token" autocomplete="off" placeholder="<?php echo MWS_Settings::get( 'wpscan_token' ) ? 'Saved. Leave blank to keep it.' : ''; ?>">
				<label><input type="checkbox" name="remove_token" value="1"> Remove saved token</label></div>
			<?php
			MWS_Admin::toggle( 'show_banner', 'Show the Softileo banner' );
			MWS_Admin::field( 'log_retention_days', 'Keep activity log (days)', '', 'number' );
			MWS_Admin::toggle( 'delete_on_uninstall', 'Delete all plugin data on uninstall' );
			?>
		</section>
	</div>
</div>
<?php MWS_Admin::form_close(); ?>
<div class="mws-grid">
	<section class="mws-card"><h2>After a hack</h2>
		<p class="mws-muted">End every session except yours. Then change passwords and the security salts.</p>
		<?php MWS_Admin::button( 'logout_all', 'Sign out all users', array(), 'is-danger', 'Sign out every other user now?' ); ?>
	</section>
	<section class="mws-card"><h2>Move settings</h2>
		<?php MWS_Admin::button( 'export_settings', 'Export settings', array(), 'is-quiet' ); ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="mws_do"><input type="hidden" name="task" value="import_settings"><?php wp_nonce_field( 'mws_do_import_settings' ); ?>
			<div class="mws-field"><label for="mws-import"><strong>Import</strong></label><textarea id="mws-import" name="json" rows="3" placeholder="Paste exported settings here"></textarea></div>
			<button type="submit" class="mws-btn is-quiet">Import settings</button>
		</form>
	</section>
</div>
