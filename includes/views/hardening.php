<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
MWS_Admin::form_open( 'hardening' );
?>
<div class="mws-grid">
	<section class="mws-card"><h2>Files and code</h2>
		<?php
		MWS_Admin::toggle( 'disable_file_edit', 'Disable file editor', 'Removes the theme and plugin code editors.' );
		MWS_Admin::toggle( 'disable_file_mods', 'Freeze plugins and themes', 'Blocks installs AND updates, including security updates. Use only if you deploy updates another way.' );
		?>
	</section>
	<section class="mws-card"><h2>Information leaks</h2>
		<?php
		MWS_Admin::toggle( 'hide_version', 'Hide WordPress version' );
		MWS_Admin::toggle( 'block_enumeration', 'Block username harvesting', 'Stops ?author=1 probing, the public users API and the users sitemap.' );
		?>
	</section>
	<section class="mws-card"><h2>Remote access</h2>
		<?php
		MWS_Admin::toggle( 'disable_xmlrpc', 'Disable XML-RPC', 'Keep it on if you use Jetpack or the WordPress mobile app.' );
		MWS_Admin::toggle( 'disable_app_pass', 'Disable application passwords' );
		?>
	</section>
	<section class="mws-card"><h2>Browser protection</h2>
		<?php
		MWS_Admin::toggle( 'security_headers', 'Send security headers', 'Stops clickjacking and MIME sniffing.' );
		MWS_Admin::toggle( 'hsts', 'Force HTTPS in browsers (HSTS)', 'Turn on only if HTTPS will stay on for at least a year.' );
		?>
	</section>
</div>
<?php MWS_Admin::form_close(); ?>
