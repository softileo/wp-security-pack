<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$bans = MWS_Firewall::get_bans();
MWS_Admin::form_open( 'firewall' );
?>
<div class="mws-grid">
	<section class="mws-card"><h2>Request firewall</h2>
		<?php
		MWS_Admin::toggle( 'firewall_enabled', 'Enable firewall', 'Stops SQL injection, cross-site scripting, path traversal and code injection from visitors.' );
		MWS_Admin::field( 'firewall_mode', 'Mode', 'Log only records matches without blocking. Use it to test a new site.', 'select', array( 'block' => 'Block attacks', 'log' => 'Log only' ) );
		MWS_Admin::toggle( 'fw_autoban', 'Temporarily ban repeat attackers' );
		MWS_Admin::field( 'fw_ban_threshold', 'Blocked requests before a ban (per hour)', '', 'number' );
		MWS_Admin::field( 'fw_ban_minutes', 'Ban length in minutes', '', 'number' );
		?>
	</section>
	<section class="mws-card"><h2>Uploads and forms</h2>
		<?php
		MWS_Admin::toggle( 'upload_guard', 'Block dangerous uploads', 'Scripts, double extensions such as shell.php.jpg, and PHP hidden inside images.' );
		MWS_Admin::toggle( 'uploads_lock', 'Stop PHP running in uploads', 'Adds a rule to uploads/.htaccess. On Nginx, add the rule in your server config.' );
		MWS_Admin::toggle( 'comment_ratelimit', 'Limit comment flooding', '5 comments per IP every 10 minutes.' );
		?>
	</section>
	<section class="mws-card"><h2>IP rules</h2>
		<p class="mws-muted">Your IP right now: <code><?php echo esc_html( MWS_DB::get_ip() ); ?></code></p>
		<?php
		MWS_Admin::field( 'fw_whitelist', 'Always allow', 'One IP or CIDR range per line.', 'textarea' );
		MWS_Admin::field( 'fw_blocklist', 'Always block', 'One IP or CIDR range per line.', 'textarea' );
		?>
	</section>
	<section class="mws-card"><h2>Advanced</h2>
		<?php
		MWS_Admin::field( 'fw_excluded_paths', 'Paths the firewall ignores', 'For payment callbacks or an API that sends code. One path per line, e.g. /wp-json/my-app/', 'textarea' );
		MWS_Admin::field( 'trusted_proxies', 'Trusted proxy IPs', 'Only if a load balancer or reverse proxy sits in front of the site. Cloudflare is detected automatically.', 'textarea' );
		?>
	</section>
</div>
<?php MWS_Admin::form_close(); ?>
<section class="mws-card"><h2>Temporary bans</h2>
	<?php if ( ! $bans ) : ?><p class="mws-empty">No IPs are banned.</p><?php endif; ?>
	<?php foreach ( $bans as $ip => $until ) : ?>
		<div class="mws-flex mws-listrow"><span><code><?php echo esc_html( $ip ); ?></code> for <?php echo esc_html( human_time_diff( time(), $until ) ); ?></span><?php MWS_Admin::button( 'unban', 'Unban', array( 'ip' => $ip ), 'is-small is-quiet' ); ?></div>
	<?php endforeach; ?>
</section>
