<?php
/**
 * Standalone full-screen pages (lock screens, two-factor login step).
 *
 * @package guard25
 */

namespace guard25;

defined( 'ABSPATH' ) || exit;

/**
 * Prints a complete HTML page outside of the admin and the theme.
 */
final class Screen {

	/**
	 * Prints the page.
	 *
	 * @param array    $args    {
	 *     Page options.
	 *
	 *     @type string   $title      Document title.
	 *     @type string   $kicker     Small text above the heading.
	 *     @type string   $heading    Heading.
	 *     @type string   $icon       One character shown in the banner circle.
	 *     @type string   $tone       'alert' (red) or 'neutral' (dark).
	 *     @type string[] $styles     Extra registered style handles to print.
	 *     @type string[] $scripts    Registered script handles to print.
	 *     @type string[] $body_class Extra body classes.
	 * }
	 * @param callable $content Prints the page body.
	 * @return void
	 */
	public static function render( $args, $content ) {
		$args = wp_parse_args(
			$args,
			array(
				'title'      => '',
				'kicker'     => '',
				'heading'    => '',
				'icon'       => '!',
				'tone'       => 'alert',
				'styles'     => array(),
				'scripts'    => array(),
				'body_class' => array(),
			)
		);

		wp_register_style( 'guard25-lock', GUARD25_URL . 'assets/css/lock-screen.css', array(), GUARD25_VERSION );

		$classes = array_merge( array( 'guard25-lock-page', 'g25-tone-' . $args['tone'] ), (array) $args['body_class'] );

		if ( ! headers_sent() ) {
			nocache_headers();
			header( 'X-Frame-Options: SAMEORIGIN' );
			header( 'Referrer-Policy: same-origin' );
		}
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php bloginfo( 'charset' ); ?>" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<meta name="robots" content="noindex, nofollow" />
	<title><?php echo esc_html( $args['title'] ); ?></title>
		<?php wp_print_styles( array_merge( array( 'guard25-lock' ), (array) $args['styles'] ) ); ?>
</head>
<body class="<?php echo esc_attr( implode( ' ', array_map( 'sanitize_html_class', $classes ) ) ); ?>">
	<main class="g25-lock" role="main">
		<header class="g25-lock-banner">
			<span class="g25-lock-icon" aria-hidden="true"><?php echo esc_html( $args['icon'] ); ?></span>
			<div>
				<?php if ( '' !== $args['kicker'] ) : ?>
					<p class="g25-lock-kicker"><?php echo esc_html( $args['kicker'] ); ?></p>
				<?php endif; ?>
				<h1><?php echo esc_html( $args['heading'] ); ?></h1>
			</div>
		</header>
		<div class="g25-lock-body">
			<?php call_user_func( $content ); ?>
		</div>
	</main>
		<?php
		if ( $args['scripts'] ) {
			wp_print_scripts( $args['scripts'] );
		}
		?>
</body>
</html>
		<?php
	}
}
