<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$user = wp_get_current_user();
$enabled = MWS_Two_Factor::is_enabled( $user->ID );
?>
<?php if ( MWS_Two_Factor::disabled() ) : ?>
	<section class="mws-card"><p class="mws-empty">Two-factor login is currently turned off for this site.</p></section>
<?php elseif ( $enabled ) : ?>
	<section class="mws-card mws-narrow"><h2>Two-factor login <span class="mws-tag is-good">On</span></h2>
		<p class="mws-muted">To turn it off, enter a current code or a backup code.</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="mws-formrow">
			<input type="hidden" name="action" value="mws_do"><input type="hidden" name="task" value="twofa_disable"><?php wp_nonce_field( 'mws_do_twofa_disable' ); ?>
			<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required aria-label="Code">
			<button type="submit" class="mws-btn is-danger">Turn off</button>
		</form>
	</section>
<?php else :
	$secret = get_user_meta( $user->ID, 'mws_2fa_pending', true );
	if ( ! $secret ) {
		$secret = MWS_Two_Factor::generate_secret();
		update_user_meta( $user->ID, 'mws_2fa_pending', $secret );
	}
	$issuer = rawurlencode( wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
	$uri = 'otpauth://totp/' . $issuer . ':' . rawurlencode( $user->user_login ) . '?secret=' . $secret . '&issuer=' . $issuer;
	?>
	<section class="mws-card mws-narrow"><h2>Set up two-factor login</h2>
		<p>1. Scan this with Google Authenticator, Authy or a similar app.</p>
		<div id="mws-qr" data-uri="<?php echo esc_attr( $uri ); ?>"></div>
		<p class="mws-muted">Or type the key: <code><?php echo esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ); ?></code></p>
		<p>2. Enter the 6-digit code the app shows.</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="mws-formrow">
			<input type="hidden" name="action" value="mws_do"><input type="hidden" name="task" value="twofa_enable"><?php wp_nonce_field( 'mws_do_twofa_enable' ); ?>
			<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" required aria-label="Code">
			<button type="submit" class="mws-btn">Turn on</button>
		</form>
	</section>
<?php endif; ?>
