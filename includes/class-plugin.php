<?php
/**
 * Bootstrap: loads modules, cron, activation.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Plugin {

	/** @var NFP_LG_Plugin|null */
	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_action( 'init', array( $this, 'load_textdomain' ), 0 );
		add_action( 'plugins_loaded', array( $this, 'maybe_upgrade_db' ), 5 );
		add_action( 'nfp_lg_daily', array( 'NFP_LG_Logger', 'purge_old' ) );
		add_action( 'nfp_lg_weekly_digest', array( 'NFP_LG_Notifier', 'weekly_digest' ) );

		new NFP_LG_Login_URL();
		new NFP_LG_Limit_Login();
		NFP_LG_Admin_Guard::instance();
		new NFP_LG_Hardening();
		new NFP_LG_File_Monitor();
		new NFP_LG_Activity();
		new NFP_LG_Firewall();
		new NFP_LG_Signatures();

		if ( is_admin() ) {
			new NFP_LG_Admin_Page();
		}
	}

	public function load_textdomain() {
		load_plugin_textdomain( 'nfp-login-guard', false, dirname( plugin_basename( NFP_LG_FILE ) ) . '/languages' );
	}

	public function maybe_upgrade_db() {
		if ( get_option( 'nfp_lg_db_version' ) !== NFP_LG_DB_VERSION ) {
			NFP_LG_Logger::install();
		}
		if ( get_option( 'nfp_lg_version' ) !== NFP_LG_VERSION ) {
			self::schedule();
			NFP_LG_Firewall::write_config();
			update_option( 'nfp_lg_version', NFP_LG_VERSION, false );
		}
	}

	public static function schedule() {
		if ( ! wp_next_scheduled( 'nfp_lg_hourly' ) ) {
			wp_schedule_event( time() + 60, 'hourly', 'nfp_lg_hourly' );
		}
		if ( ! wp_next_scheduled( 'nfp_lg_daily' ) ) {
			wp_schedule_event( time() + 120, 'daily', 'nfp_lg_daily' );
		}
		if ( ! wp_next_scheduled( 'nfp_lg_weekly_digest' ) ) {
			wp_schedule_event( strtotime( 'next monday 07:00' ) ?: time() + WEEK_IN_SECONDS, 'weekly', 'nfp_lg_weekly_digest' );
		}
		if ( ! wp_next_scheduled( 'nfp_lg_sig_update' ) ) {
			wp_schedule_event( time() + 180, 'weekly', 'nfp_lg_sig_update' );
		}
	}

	public static function random_slug() {
		$chars = 'abcdefghijkmnpqrstuvwxyz23456789';
		$slug  = '';
		for ( $i = 0; $i < 10; $i++ ) {
			$slug .= $chars[ wp_rand( 0, strlen( $chars ) - 1 ) ];
		}
		return 'gate-' . $slug;
	}

	public static function activate() {
		NFP_LG_Logger::install();

		$settings = NFP_LG_Settings::all();
		if ( '' === (string) $settings['login_slug'] ) {
			NFP_LG_Settings::update( array( 'login_slug' => self::random_slug() ) );
			update_option( 'nfp_lg_show_slug_notice', 1, false );
		}

		NFP_LG_Admin_Guard::bootstrap( get_current_user_id() );

		self::schedule();
		NFP_LG_File_Monitor::schedule();
		NFP_LG_Firewall::write_config();
		update_option( 'nfp_lg_version', NFP_LG_VERSION, false );

		NFP_LG_Logger::log( 'plugin_activated', __( 'NFP Login Guard activated.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );

		// Make sure the owner knows the new login address even if they close the tab.
		if ( NFP_LG_Login_URL::active() ) {
			wp_mail(
				NFP_LG_Settings::notify_email(),
				sprintf( '[%s] %s', wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), __( 'Your new login address', 'nfp-login-guard' ) ),
				sprintf(
					/* translators: 1: login URL */
					__( "NFP Login Guard is active. wp-login.php and wp-admin are now hidden from visitors.\n\nYour new login address is:\n%1\$s\n\nBookmark it. If you ever lose it, add this line to wp-config.php to switch the hidden login off:\ndefine( 'NFP_LG_DISABLE_LOGIN_URL', true );", 'nfp-login-guard' ),
					NFP_LG_Login_URL::login_url()
				)
			);
		}
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( 'nfp_lg_hourly' );
		wp_clear_scheduled_hook( 'nfp_lg_daily' );
		wp_clear_scheduled_hook( NFP_LG_File_Monitor::CRON_HOOK );
		wp_clear_scheduled_hook( 'nfp_lg_sig_update' );
		wp_clear_scheduled_hook( 'nfp_lg_weekly_digest' );
		wp_clear_scheduled_hook( 'nfp_lg_sig_continue' );
		// A deactivated plugin must not keep filtering requests through auto_prepend_file.
		if ( NFP_LG_Settings::get( 'waf_installed' ) ) {
			NFP_LG_Firewall::uninstall();
		}
		@unlink( WP_CONTENT_DIR . '/nfp-lg-data/waf/config.php' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}
}
