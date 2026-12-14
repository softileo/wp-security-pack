<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
MWS_Admin::form_open( 'login' );
?>
<div class="mws-grid">
	<section class="mws-card"><h2>Brute-force protection</h2>
		<?php
		MWS_Admin::toggle( 'login_limit', 'Lock out repeated failed logins' );
		MWS_Admin::field( 'login_max', 'Failed attempts allowed', '', 'number' );
		MWS_Admin::field( 'login_lockout', 'Lockout in minutes', '', 'number' );
		MWS_Admin::toggle( 'generic_errors', 'Hide whether a username exists', 'Shows one message for a wrong username or password.' );
		?>
	</section>
	<section class="mws-card"><h2>Two-factor login</h2>
		<?php MWS_Admin::toggle( 'twofa_enabled', 'Allow two-factor login', 'Each user sets it up under Users > Two-Factor Auth.' ); ?>
		<p><a class="mws-btn is-quiet" href="<?php echo esc_url( admin_url( 'users.php?page=mws-2fa' ) ); ?>">Set up my account</a></p>
		<p class="mws-muted">Lost access? Add <code>define( 'MWS_DISABLE_2FA', true );</code> to wp-config.php.</p>
	</section>
</div>
<?php MWS_Admin::form_close(); ?>
