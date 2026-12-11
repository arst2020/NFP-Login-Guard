<?php
/**
 * Settings screen: NFP Login Guard.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Admin_Page {

	const SLUG = 'nfp-login-guard';

	public function __construct() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_post_nfp_lg', array( $this, 'handle' ) );
		add_action( 'admin_notices', array( $this, 'notices' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( NFP_LG_FILE ), array( $this, 'action_links' ) );
	}

	/** Only approved administrators may change the guard. */
	public static function can_manage() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		if ( NFP_LG_Admin_Guard::enforcing() ) {
			return NFP_LG_Admin_Guard::is_allowed( get_current_user_id() );
		}
		return true;
	}

	public function menu() {
		if ( ! self::can_manage() ) {
			return;
		}
		$alerts = count( NFP_LG_Notifier::panel_alerts() );
		$badge  = $alerts ? ' <span class="awaiting-mod">' . (int) $alerts . '</span>' : '';
		add_menu_page(
			__( 'NFP Login Guard', 'nfp-login-guard' ),
			__( 'Login Guard', 'nfp-login-guard' ) . $badge,
			'manage_options',
			self::SLUG,
			array( $this, 'render' ),
			'dashicons-shield',
			80
		);
	}

	public function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings', 'nfp-login-guard' ) . '</a>' );
		return $links;
	}

	public static function url( $tab = 'overview', $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::SLUG, 'tab' => $tab ), $args ), admin_url( 'admin.php' ) );
	}

	private static function tabs() {
		return array(
			'overview' => __( 'Overview', 'nfp-login-guard' ),
			'login'    => __( 'Login', 'nfp-login-guard' ),
			'admins'   => __( 'Administrators', 'nfp-login-guard' ),
			'hardening'=> __( 'Hardening', 'nfp-login-guard' ),
			'files'    => __( 'File monitor', 'nfp-login-guard' ),
			'notify'   => __( 'Notifications', 'nfp-login-guard' ),
			'log'      => __( 'Security log', 'nfp-login-guard' ),
		);
	}

	/* ---------------------------------------------------------------------
	 * Notices
	 * ------------------------------------------------------------------- */

	public function notices() {
		if ( ! self::can_manage() ) {
			return;
		}

		if ( get_option( 'nfp_lg_show_slug_notice' ) && NFP_LG_Login_URL::active() ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'NFP Login Guard: your login address has changed.', 'nfp-login-guard' ) . '</strong> ';
			echo esc_html__( 'Bookmark it now (it was also e-mailed to you):', 'nfp-login-guard' ) . ' ';
			echo '<code style="font-size:14px">' . esc_html( NFP_LG_Login_URL::login_url() ) . '</code> ';
			echo '<a class="button button-small" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=nfp_lg&do=dismiss_slug' ), 'nfp_lg_dismiss_slug' ) ) . '">' . esc_html__( 'I saved it', 'nfp-login-guard' ) . '</a></p></div>';
		}

		$pending = NFP_LG_Admin_Guard::pending();
		if ( $pending && NFP_LG_Admin_Guard::enforcing() ) {
			echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'NFP Login Guard:', 'nfp-login-guard' ) . '</strong> ';
			/* translators: %d: count */
			echo esc_html( sprintf( _n( '%d existing administrator is waiting for your review. Approve the ones you know and block the rest.', '%d existing administrators are waiting for your review. Approve the ones you know and block the rest.', count( $pending ), 'nfp-login-guard' ), count( $pending ) ) );
			echo ' <a href="' . esc_url( self::url( 'admins' ) ) . '">' . esc_html__( 'Review now', 'nfp-login-guard' ) . '</a></p></div>';
		}

		if ( NFP_LG_Settings::get( 'guard_enabled' ) && ! NFP_LG_Settings::allowed_admins() ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'NFP Login Guard: the administrator guard is not active because no approved administrator is set.', 'nfp-login-guard' ) . ' <a href="' . esc_url( self::url( 'admins' ) ) . '">' . esc_html__( 'Set up', 'nfp-login-guard' ) . '</a></p></div>';
		}

		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$alerts = NFP_LG_Notifier::panel_alerts();
		if ( $alerts && ( ! $screen || false === strpos( (string) $screen->id, self::SLUG ) ) ) {
			$critical = array_filter(
				$alerts,
				function ( $a ) {
					return in_array( $a['type'], array( 'admin_blocked', 'file_changes', 'critical_option' ), true );
				}
			);
			if ( $critical ) {
				$first = reset( $critical );
				echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Security alert:', 'nfp-login-guard' ) . '</strong> ' . esc_html( $first['subject'] );
				/* translators: %d: count */
				echo ' — ' . esc_html( sprintf( _n( '%d unread alert', '%d unread alerts', count( $alerts ), 'nfp-login-guard' ), count( $alerts ) ) );
				echo ' <a href="' . esc_url( self::url( 'overview' ) ) . '">' . esc_html__( 'View', 'nfp-login-guard' ) . '</a></p></div>';
			}
		}
	}

	/* ---------------------------------------------------------------------
	 * Form handling
	 * ------------------------------------------------------------------- */

	public function handle() {
		if ( ! self::can_manage() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'nfp-login-guard' ), 403 );
		}
		$do = isset( $_REQUEST['do'] ) ? sanitize_key( $_REQUEST['do'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		check_admin_referer( 'nfp_lg_' . $do );

		$tab = 'overview';
		$msg = 'saved';

		switch ( $do ) {
			case 'dismiss_slug':
				delete_option( 'nfp_lg_show_slug_notice' );
				wp_safe_redirect( wp_get_referer() ? wp_get_referer() : self::url() );
				exit;

			case 'save_login':
				$tab  = 'login';
				$slug = sanitize_title_with_dashes( wp_unslash( $_POST['login_slug'] ?? '' ) );
				$err  = self::validate_slug( $slug );
				if ( $err ) {
					wp_safe_redirect( self::url( $tab, array( 'nfp_err' => rawurlencode( $err ) ) ) );
					exit;
				}
				$old_slug = NFP_LG_Settings::get( 'login_slug' );
				NFP_LG_Settings::update(
					array(
						'login_url_enabled'  => empty( $_POST['login_url_enabled'] ) ? 0 : 1,
						'login_slug'         => $slug,
						'blocked_behavior'   => ( isset( $_POST['blocked_behavior'] ) && 'home' === $_POST['blocked_behavior'] ) ? 'home' : '404',
						'limit_enabled'      => empty( $_POST['limit_enabled'] ) ? 0 : 1,
						'max_attempts'       => max( 1, min( 50, absint( $_POST['max_attempts'] ?? 5 ) ) ),
						'attempt_window'     => max( 1, min( 1440, absint( $_POST['attempt_window'] ?? 15 ) ) ),
						'lockout_minutes'    => max( 1, min( 10080, absint( $_POST['lockout_minutes'] ?? 30 ) ) ),
						'max_lockouts'       => max( 1, min( 50, absint( $_POST['max_lockouts'] ?? 3 ) ) ),
						'long_lockout_hours' => max( 1, min( 8760, absint( $_POST['long_lockout_hours'] ?? 24 ) ) ),
						'ip_whitelist'       => implode( "\n", NFP_LG_Utils::parse_ip_list( wp_unslash( $_POST['ip_whitelist'] ?? '' ) ) ),
						'ip_source'          => in_array( $_POST['ip_source'] ?? '', array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ), true ) ? sanitize_text_field( wp_unslash( $_POST['ip_source'] ) ) : 'REMOTE_ADDR',
					)
				);
				if ( $old_slug !== $slug ) {
					NFP_LG_Logger::log( 'settings_changed', __( 'Login address changed.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
					update_option( 'nfp_lg_show_slug_notice', 1, false );
				}
				break;

			case 'unlock':
				$tab = 'login';
				$ip  = sanitize_text_field( wp_unslash( $_REQUEST['ip'] ?? '' ) );
				if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					NFP_LG_Limit_Login::unlock( $ip );
					/* translators: %s: IP */
					NFP_LG_Logger::log( 'unlock', sprintf( __( 'IP %s unlocked manually.', 'nfp-login-guard' ), $ip ), NFP_LG_Logger::INFO );
				}
				break;

			case 'save_admins':
				$tab = 'admins';
				NFP_LG_Settings::update(
					array(
						'guard_enabled'        => empty( $_POST['guard_enabled'] ) ? 0 : 1,
						'guard_reset_password' => empty( $_POST['guard_reset_password'] ) ? 0 : 1,
					)
				);
				break;

			case 'approve':
			case 'revoke':
			case 'block':
				$tab     = 'admins';
				$user_id = absint( $_REQUEST['user'] ?? 0 );
				if ( NFP_LG_Settings::allowed_admins_locked() ) {
					$msg = 'locked';
					break;
				}
				if ( 'approve' === $do ) {
					NFP_LG_Admin_Guard::approve( $user_id );
				} elseif ( get_current_user_id() === $user_id ) {
					$msg = 'self';
				} elseif ( 'revoke' === $do ) {
					NFP_LG_Admin_Guard::revoke( $user_id );
				} else {
					NFP_LG_Admin_Guard::revoke( $user_id );
					NFP_LG_Admin_Guard::instance()->demote( $user_id, 'manual' );
				}
				break;

			case 'save_hardening':
				$tab = 'hardening';
				NFP_LG_Settings::update(
					array(
						'disable_xmlrpc'      => empty( $_POST['disable_xmlrpc'] ) ? 0 : 1,
						'block_enumeration'   => empty( $_POST['block_enumeration'] ) ? 0 : 1,
						'generic_login_error' => empty( $_POST['generic_login_error'] ) ? 0 : 1,
					)
				);
				break;

			case 'save_files':
				$tab  = 'files';
				$freq = sanitize_key( $_POST['files_frequency'] ?? 'twicedaily' );
				NFP_LG_Settings::update(
					array(
						'files_enabled'   => empty( $_POST['files_enabled'] ) ? 0 : 1,
						'files_frequency' => in_array( $freq, array( 'hourly', 'twicedaily', 'daily' ), true ) ? $freq : 'twicedaily',
						'files_exclude'   => sanitize_textarea_field( wp_unslash( $_POST['files_exclude'] ?? '' ) ),
					)
				);
				NFP_LG_File_Monitor::schedule();
				break;

			case 'scan_now':
				$tab = 'files';
				NFP_LG_File_Monitor::run_scan();
				$msg = 'scanned';
				break;

			case 'accept_baseline':
				$tab = 'files';
				NFP_LG_File_Monitor::build_baseline();
				NFP_LG_Logger::log( 'baseline', __( 'File baseline rebuilt: current files accepted as trusted.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
				NFP_LG_File_Monitor::run_scan();
				$msg = 'baseline';
				break;

			case 'save_notify':
				$tab    = 'notify';
				$events = array_intersect( array_map( 'sanitize_key', (array) wp_unslash( $_POST['notify_events'] ?? array() ) ), array_keys( NFP_LG_Notifier::event_labels() ) );
				$email  = sanitize_email( wp_unslash( $_POST['notify_email'] ?? '' ) );
				NFP_LG_Settings::update(
					array(
						'notify_email'       => is_email( $email ) ? $email : '',
						'notify_events'      => array_values( $events ),
						'log_retention_days' => max( 1, min( 3650, absint( $_POST['log_retention_days'] ?? 90 ) ) ),
					)
				);
				break;

			case 'test_mail':
				$tab = 'notify';
				$ok  = wp_mail(
					NFP_LG_Settings::notify_email(),
					sprintf( '[%s] %s', wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), __( 'Test alert', 'nfp-login-guard' ) ),
					__( 'This is a test e-mail from NFP Login Guard. Alerts will arrive like this.', 'nfp-login-guard' )
				);
				$msg = $ok ? 'mail_ok' : 'mail_fail';
				break;

			case 'clear_alerts':
				NFP_LG_Notifier::clear_panel_alerts();
				break;

			case 'clear_log':
				$tab = 'log';
				NFP_LG_Logger::clear();
				NFP_LG_Logger::log( 'log_cleared', __( 'Security log cleared.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
				break;

			case 'export_log':
				$this->export_csv();
				exit;
		}

		if ( 0 === strpos( $do, 'save_' ) ) {
			NFP_LG_Logger::log(
				'settings_changed',
				/* translators: %s: settings section */
				sprintf( __( 'Login Guard settings saved (%s).', 'nfp-login-guard' ), $tab ),
				NFP_LG_Logger::INFO
			);
		}
		wp_safe_redirect( self::url( $tab, array( 'nfp_msg' => $msg ) ) );
		exit;
	}

	public static function validate_slug( $slug ) {
		if ( strlen( $slug ) < 4 ) {
			return __( 'The login address must be at least 4 characters (letters, numbers, dashes).', 'nfp-login-guard' );
		}
		if ( in_array( $slug, NFP_LG_Login_URL::reserved_slugs(), true ) ) {
			return __( 'This login address is reserved or too easy to guess. Choose another one.', 'nfp-login-guard' );
		}
		if ( get_page_by_path( $slug, OBJECT, array( 'page', 'post', 'product' ) ) || term_exists( $slug ) ) {
			return __( 'A page, post or category already uses this address. Choose another one.', 'nfp-login-guard' );
		}
		return '';
	}

	private function export_csv() {
		$data = NFP_LG_Logger::query( array( 'per_page' => 50000 ) );
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=nfp-login-guard-log-' . gmdate( 'Ymd-His' ) . '.csv' );
		$out = fopen( 'php://output', 'w' );
		fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		fputcsv( $out, array( 'id', 'time_utc', 'event', 'severity', 'user_id', 'username', 'ip', 'message', 'context' ) );
		foreach ( $data['rows'] as $r ) {
			fputcsv( $out, array( $r->id, $r->created_gmt, $r->event, $r->severity, $r->user_id, $r->username, $r->ip, $r->message, $r->context ) );
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	}

	/* ---------------------------------------------------------------------
	 * Rendering helpers
	 * ------------------------------------------------------------------- */

	private static function form_open( $do ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		wp_nonce_field( 'nfp_lg_' . $do );
	}

	private static function action_url( $do, $args = array() ) {
		return wp_nonce_url( add_query_arg( array_merge( array( 'action' => 'nfp_lg', 'do' => $do ), $args ), admin_url( 'admin-post.php' ) ), 'nfp_lg_' . $do );
	}

	private static function checkbox( $name, $label, $desc = '' ) {
		$on = NFP_LG_Settings::get( $name );
		echo '<label><input type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( (bool) $on, true, false ) . '> ' . esc_html( $label ) . '</label>';
		if ( $desc ) {
			echo '<p class="description">' . esc_html( $desc ) . '</p>';
		}
	}

	private static function number( $name, $min, $max ) {
		echo '<input type="number" class="small-text" name="' . esc_attr( $name ) . '" min="' . (int) $min . '" max="' . (int) $max . '" value="' . esc_attr( NFP_LG_Settings::get( $name ) ) . '">';
	}

	private static function status( $ok, $text_ok, $text_bad ) {
		$color = $ok ? '#00a32a' : '#d63638';
		$icon  = $ok ? 'yes-alt' : 'warning';
		echo '<span style="color:' . esc_attr( $color ) . '"><span class="dashicons dashicons-' . esc_attr( $icon ) . '"></span> ' . esc_html( $ok ? $text_ok : $text_bad ) . '</span>';
	}

	private static function time_ago( $ts ) {
		/* translators: %s: human time diff */
		return $ts ? sprintf( __( '%s ago', 'nfp-login-guard' ), human_time_diff( (int) $ts ) ) : '—';
	}

	/* ---------------------------------------------------------------------
	 * Page
	 * ------------------------------------------------------------------- */

	public function render() {
		if ( ! self::can_manage() ) {
			wp_die( esc_html__( 'Only approved administrators can open this page.', 'nfp-login-guard' ) );
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification
		if ( ! isset( self::tabs()[ $tab ] ) ) {
			$tab = 'overview';
		}

		echo '<div class="wrap nfp-lg">';
		echo '<h1><span class="dashicons dashicons-shield" style="font-size:28px;width:28px;height:28px;margin-inline-end:6px"></span>' . esc_html__( 'NFP Login Guard', 'nfp-login-guard' ) . '</h1>';
		echo '<style>.nfp-lg .card{max-width:none}.nfp-lg table.widefat td,.nfp-lg table.widefat th{vertical-align:middle}.nfp-lg code{direction:ltr;unicode-bidi:embed}.nfp-lg .nfp-sev-critical{color:#d63638;font-weight:600}.nfp-lg .nfp-sev-warning{color:#996800}.nfp-lg .nfp-list{max-height:260px;overflow:auto;direction:ltr;text-align:left;background:#f6f7f7;padding:8px;font-family:monospace;font-size:12px}</style>';

		$this->render_message();

		echo '<nav class="nav-tab-wrapper">';
		foreach ( self::tabs() as $key => $label ) {
			echo '<a class="nav-tab' . ( $key === $tab ? ' nav-tab-active' : '' ) . '" href="' . esc_url( self::url( $key ) ) . '">' . esc_html( $label ) . '</a>';
		}
		echo '</nav><div style="margin-top:16px">';

		call_user_func( array( $this, 'tab_' . $tab ) );

		echo '</div></div>';
	}

	private function render_message() {
		// phpcs:disable WordPress.Security.NonceVerification
		if ( ! empty( $_GET['nfp_err'] ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html( sanitize_text_field( wp_unslash( $_GET['nfp_err'] ) ) ) . '</p></div>';
			return;
		}
		$msg = isset( $_GET['nfp_msg'] ) ? sanitize_key( $_GET['nfp_msg'] ) : '';
		// phpcs:enable
		$map = array(
			'saved'     => array( 'success', __( 'Saved.', 'nfp-login-guard' ) ),
			'scanned'   => array( 'success', __( 'File scan finished.', 'nfp-login-guard' ) ),
			'baseline'  => array( 'success', __( 'Current files accepted as the new trusted baseline.', 'nfp-login-guard' ) ),
			'mail_ok'   => array( 'success', __( 'Test e-mail sent. Check your inbox (and spam folder).', 'nfp-login-guard' ) ),
			'mail_fail' => array( 'error', __( 'WordPress could not send the e-mail. Configure SMTP on this site.', 'nfp-login-guard' ) ),
			'locked'    => array( 'error', __( 'The approved administrator list is fixed in wp-config.php (NFP_LG_ALLOWED_ADMINS). Change it there.', 'nfp-login-guard' ) ),
			'self'      => array( 'error', __( 'You cannot remove your own approval.', 'nfp-login-guard' ) ),
		);
		if ( isset( $map[ $msg ] ) ) {
			echo '<div class="notice notice-' . esc_attr( $map[ $msg ][0] ) . ' is-dismissible"><p>' . esc_html( $map[ $msg ][1] ) . '</p></div>';
		}
	}

	/* Overview ------------------------------------------------------------ */

	private function tab_overview() {
		$report   = NFP_LG_File_Monitor::report();
		$issues   = $report ? NFP_LG_File_Monitor::issue_lines( $report ) : array();
		$lockouts = NFP_LG_Limit_Login::lockouts();
		$pending  = NFP_LG_Admin_Guard::pending();

		echo '<div class="card"><h2>' . esc_html__( 'Status', 'nfp-login-guard' ) . '</h2><table class="form-table" role="presentation">';

		echo '<tr><th>' . esc_html__( 'Login address', 'nfp-login-guard' ) . '</th><td>';
		if ( NFP_LG_Login_URL::active() ) {
			self::status( true, __( 'Hidden', 'nfp-login-guard' ), '' );
			echo ' &nbsp; <code>' . esc_html( NFP_LG_Login_URL::login_url() ) . '</code>';
		} else {
			self::status( false, '', defined( 'NFP_LG_DISABLE_LOGIN_URL' ) && NFP_LG_DISABLE_LOGIN_URL ? __( 'Switched off in wp-config.php', 'nfp-login-guard' ) : __( 'Not hidden (wp-login.php is public)', 'nfp-login-guard' ) );
		}
		echo '</td></tr>';

		echo '<tr><th>' . esc_html__( 'Failed-login limit', 'nfp-login-guard' ) . '</th><td>';
		/* translators: %d: count */
		self::status( (bool) NFP_LG_Settings::get( 'limit_enabled' ), sprintf( __( 'On — %d IP(s) locked out right now', 'nfp-login-guard' ), count( $lockouts ) ), __( 'Off', 'nfp-login-guard' ) );
		echo '</td></tr>';

		echo '<tr><th>' . esc_html__( 'Administrator guard', 'nfp-login-guard' ) . '</th><td>';
		if ( NFP_LG_Admin_Guard::enforcing() ) {
			/* translators: 1: approved count, 2: pending count */
			self::status( ! $pending, sprintf( __( 'On — %d approved administrator(s)', 'nfp-login-guard' ), count( NFP_LG_Settings::allowed_admins() ) ), sprintf( __( 'On — %d administrator(s) waiting for review', 'nfp-login-guard' ), count( $pending ) ) );
		} else {
			self::status( false, '', __( 'Off', 'nfp-login-guard' ) );
		}
		echo '</td></tr>';

		echo '<tr><th>' . esc_html__( 'XML-RPC', 'nfp-login-guard' ) . '</th><td>';
		self::status( (bool) NFP_LG_Settings::get( 'disable_xmlrpc' ), __( 'Blocked', 'nfp-login-guard' ), __( 'Open', 'nfp-login-guard' ) );
		echo '</td></tr>';

		echo '<tr><th>' . esc_html__( 'User enumeration', 'nfp-login-guard' ) . '</th><td>';
		self::status( (bool) NFP_LG_Settings::get( 'block_enumeration' ), __( 'Blocked', 'nfp-login-guard' ), __( 'Open', 'nfp-login-guard' ) );
		echo '</td></tr>';

		echo '<tr><th>' . esc_html__( 'Last file scan', 'nfp-login-guard' ) . '</th><td>';
		if ( $report ) {
			/* translators: 1: time ago, 2: issues count */
			self::status( ! $issues, sprintf( __( 'Clean (%s)', 'nfp-login-guard' ), self::time_ago( $report['time'] ) ), sprintf( __( '%2$d issue(s) found (%1$s)', 'nfp-login-guard' ), self::time_ago( $report['time'] ), count( $issues ) ) );
			echo ' <a href="' . esc_url( self::url( 'files' ) ) . '">' . esc_html__( 'Details', 'nfp-login-guard' ) . '</a>';
		} else {
			echo esc_html__( 'Not run yet.', 'nfp-login-guard' ) . ' <a href="' . esc_url( self::url( 'files' ) ) . '">' . esc_html__( 'Run a scan', 'nfp-login-guard' ) . '</a>';
		}
		echo '</td></tr></table></div>';

		// Alerts.
		$alerts = NFP_LG_Notifier::panel_alerts();
		echo '<div class="card"><h2>' . esc_html__( 'Recent alerts', 'nfp-login-guard' ) . '</h2>';
		if ( $alerts ) {
			echo '<table class="widefat striped"><tbody>';
			foreach ( $alerts as $a ) {
				echo '<tr><td style="width:140px">' . esc_html( self::time_ago( $a['time'] ) ) . '</td><td>' . esc_html( $a['subject'] ) . '</td></tr>';
			}
			echo '</tbody></table><p><a class="button" href="' . esc_url( self::action_url( 'clear_alerts' ) ) . '">' . esc_html__( 'Mark all as read', 'nfp-login-guard' ) . '</a> <a class="button" href="' . esc_url( self::url( 'log' ) ) . '">' . esc_html__( 'Open the security log', 'nfp-login-guard' ) . '</a></p>';
		} else {
			echo '<p>' . esc_html__( 'No alerts.', 'nfp-login-guard' ) . '</p>';
		}
		echo '</div>';

		// Recommendations.
		$recs = array();
		if ( ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ) {
			$recs[] = __( "Turn off the built-in theme/plugin code editor: add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php. Attackers with an admin account use it to plant backdoors.", 'nfp-login-guard' );
		}
		if ( get_option( 'users_can_register' ) ) {
			$recs[] = __( 'Anyone can register on this site (Settings > General > Membership). Turn it off unless you need it.', 'nfp-login-guard' );
		}
		if ( ! in_array( get_option( 'default_role' ), array( 'subscriber', 'customer' ), true ) ) {
			/* translators: %s: role */
			$recs[] = sprintf( __( 'The default role for new users is "%s". It should normally be Subscriber.', 'nfp-login-guard' ), get_option( 'default_role' ) );
		}
		if ( ! NFP_LG_Settings::allowed_admins_locked() ) {
			/* translators: %s: list of IDs */
			$recs[] = sprintf( __( "For the strongest protection, fix the approved administrators in wp-config.php so a database attack cannot change them: define( 'NFP_LG_ALLOWED_ADMINS', '%s' );", 'nfp-login-guard' ), implode( ',', NFP_LG_Settings::allowed_admins() ) );
		}
		if ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			$recs[] = __( 'WP_DEBUG is on and errors are shown to visitors. Turn it off on a live site.', 'nfp-login-guard' );
		}
		if ( $recs ) {
			echo '<div class="card"><h2>' . esc_html__( 'Recommendations', 'nfp-login-guard' ) . '</h2><ul style="list-style:disc;padding-inline-start:20px">';
			foreach ( $recs as $r ) {
				echo '<li>' . esc_html( $r ) . '</li>';
			}
			echo '</ul></div>';
		}

		echo '<div class="card"><h2>' . esc_html__( 'Emergency switches (wp-config.php)', 'nfp-login-guard' ) . '</h2>';
		echo '<p>' . esc_html__( 'If you are ever locked out, add one of these lines to wp-config.php via FTP or the hosting file manager, or rename the plugin folder:', 'nfp-login-guard' ) . '</p>';
		echo '<div class="nfp-list">define( \'NFP_LG_DISABLE_LOGIN_URL\', true );   // ' . esc_html__( 'login at wp-login.php again', 'nfp-login-guard' ) . '<br>define( \'NFP_LG_DISABLE_ADMIN_GUARD\', true ); // ' . esc_html__( 'stop the administrator guard', 'nfp-login-guard' ) . '</div></div>';
	}

	/* Login ---------------------------------------------------------------- */

	private function tab_login() {
		self::form_open( 'save_login' );
		echo '<h2>' . esc_html__( 'Login address', 'nfp-login-guard' ) . '</h2><table class="form-table" role="presentation">';

		echo '<tr><th>' . esc_html__( 'Hide wp-login.php', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'login_url_enabled', __( 'Move the login page to a secret address and hide wp-admin from visitors', 'nfp-login-guard' ) );
		if ( is_multisite() ) {
			echo '<p class="description" style="color:#d63638">' . esc_html__( 'Not available on multisite.', 'nfp-login-guard' ) . '</p>';
		}
		echo '</td></tr>';

		$base = home_url( '/' ) . ( get_option( 'permalink_structure' ) ? '' : '?' );
		echo '<tr><th><label for="login_slug">' . esc_html__( 'New login address', 'nfp-login-guard' ) . '</label></th><td>';
		echo '<code>' . esc_html( $base ) . '</code><input type="text" id="login_slug" name="login_slug" class="regular-text" style="direction:ltr" value="' . esc_attr( NFP_LG_Settings::get( 'login_slug' ) ) . '">';
		echo '<p class="description">' . esc_html__( 'Letters, numbers and dashes. Avoid easy words like login, admin or your site name.', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th>' . esc_html__( 'Visitors to wp-login.php / wp-admin get', 'nfp-login-guard' ) . '</th><td>';
		$b = NFP_LG_Settings::get( 'blocked_behavior' );
		echo '<label><input type="radio" name="blocked_behavior" value="404" ' . checked( $b, '404', false ) . '> ' . esc_html__( 'A plain "404 Not Found" page', 'nfp-login-guard' ) . '</label><br>';
		echo '<label><input type="radio" name="blocked_behavior" value="home" ' . checked( $b, 'home', false ) . '> ' . esc_html__( 'A redirect to the home page', 'nfp-login-guard' ) . '</label></td></tr>';
		echo '</table>';

		echo '<h2>' . esc_html__( 'Failed-login limit', 'nfp-login-guard' ) . '</h2><table class="form-table" role="presentation">';
		echo '<tr><th>' . esc_html__( 'Enable', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'limit_enabled', __( 'Lock out IP addresses after repeated failed logins', 'nfp-login-guard' ), __( 'Applies to every login route: login page, XML-RPC, REST application passwords, WooCommerce login form.', 'nfp-login-guard' ) );
		echo '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Rule', 'nfp-login-guard' ) . '</th><td>';
		/* translators: placeholders are number inputs */
		echo esc_html__( 'Lock out after', 'nfp-login-guard' ) . ' ';
		self::number( 'max_attempts', 1, 50 );
		echo ' ' . esc_html__( 'failures within', 'nfp-login-guard' ) . ' ';
		self::number( 'attempt_window', 1, 1440 );
		echo ' ' . esc_html__( 'minutes, for', 'nfp-login-guard' ) . ' ';
		self::number( 'lockout_minutes', 1, 10080 );
		echo ' ' . esc_html__( 'minutes.', 'nfp-login-guard' ) . '<br><br>';
		echo esc_html__( 'After', 'nfp-login-guard' ) . ' ';
		self::number( 'max_lockouts', 1, 50 );
		echo ' ' . esc_html__( 'lockouts in 24 hours, lock out for', 'nfp-login-guard' ) . ' ';
		self::number( 'long_lockout_hours', 1, 8760 );
		echo ' ' . esc_html__( 'hours.', 'nfp-login-guard' );
		echo '</td></tr>';

		echo '<tr><th><label for="ip_whitelist">' . esc_html__( 'Never lock out these IPs', 'nfp-login-guard' ) . '</label></th><td>';
		echo '<textarea id="ip_whitelist" name="ip_whitelist" rows="4" class="large-text code" style="direction:ltr">' . esc_textarea( NFP_LG_Settings::get( 'ip_whitelist' ) ) . '</textarea>';
		/* translators: %s: IP */
		echo '<p class="description">' . esc_html( sprintf( __( 'One IP or CIDR range per line (e.g. 203.0.113.5 or 10.0.0.0/8). Your current IP: %s', 'nfp-login-guard' ), NFP_LG_Utils::client_ip() ) ) . '</p></td></tr>';

		echo '<tr><th><label for="ip_source">' . esc_html__( 'Read the visitor IP from', 'nfp-login-guard' ) . '</label></th><td><select id="ip_source" name="ip_source">';
		$sources = array(
			'REMOTE_ADDR'           => __( 'REMOTE_ADDR (direct connection — default, safest)', 'nfp-login-guard' ),
			'HTTP_CF_CONNECTING_IP' => __( 'CF-Connecting-IP (site behind Cloudflare)', 'nfp-login-guard' ),
			'HTTP_X_FORWARDED_FOR'  => __( 'X-Forwarded-For (behind a reverse proxy / load balancer)', 'nfp-login-guard' ),
			'HTTP_X_REAL_IP'        => __( 'X-Real-IP (behind nginx proxy)', 'nfp-login-guard' ),
		);
		foreach ( $sources as $k => $label ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_Settings::get( 'ip_source' ), $k, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'Only change this if the site really is behind that proxy. Otherwise attackers can fake their IP with the header and dodge the lockout.', 'nfp-login-guard' ) . '</p></td></tr>';
		echo '</table>';
		submit_button();
		echo '</form>';

		$lockouts = NFP_LG_Limit_Login::lockouts();
		echo '<h2>' . esc_html__( 'Locked out right now', 'nfp-login-guard' ) . '</h2>';
		if ( ! $lockouts ) {
			echo '<p>' . esc_html__( 'Nobody.', 'nfp-login-guard' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped"><thead><tr><th>IP</th><th>' . esc_html__( 'Last username tried', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Until', 'nfp-login-guard' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $lockouts as $ip => $row ) {
			echo '<tr><td><code>' . esc_html( $ip ) . '</code></td><td>' . esc_html( $row['username'] ) . '</td><td>' . esc_html( wp_date( 'Y-m-d H:i', $row['until'] ) ) . ( ! empty( $row['long'] ) ? ' <strong>(' . esc_html__( 'long', 'nfp-login-guard' ) . ')</strong>' : '' ) . '</td>';
			echo '<td><a class="button button-small" href="' . esc_url( self::action_url( 'unlock', array( 'ip' => $ip ) ) ) . '">' . esc_html__( 'Unlock', 'nfp-login-guard' ) . '</a></td></tr>';
		}
		echo '</tbody></table>';
	}

	/* Administrators -------------------------------------------------------- */

	private function tab_admins() {
		self::form_open( 'save_admins' );
		echo '<table class="form-table" role="presentation"><tr><th>' . esc_html__( 'Administrator guard', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'guard_enabled', __( 'Only approved users may be administrators', 'nfp-login-guard' ), __( 'Any other account that gets the administrator role — or any role that can install plugins, edit code, change settings or promote users — loses those rights at once and is demoted to Subscriber. This also catches accounts inserted straight into the database.', 'nfp-login-guard' ) );
		echo '</td></tr><tr><th>' . esc_html__( 'When blocking', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'guard_reset_password', __( 'Also reset the account password to a random one and log it out everywhere', 'nfp-login-guard' ) );
		echo '</td></tr></table>';
		submit_button();
		echo '</form>';

		if ( NFP_LG_Settings::allowed_admins_locked() ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'The approved list is fixed in wp-config.php (NFP_LG_ALLOWED_ADMINS) and cannot be changed here.', 'nfp-login-guard' ) . '</p></div>';
		}

		$allowed = NFP_LG_Settings::allowed_admins();
		$pending = NFP_LG_Admin_Guard::pending();

		// Everyone privileged now + everyone the guard demoted.
		$users = array();
		foreach ( NFP_LG_Admin_Guard::privileged_users() as $u ) {
			$users[ $u->ID ] = $u;
		}
		foreach ( get_users( array( 'meta_key' => NFP_LG_Admin_Guard::DEMOTED_META ) ) as $u ) { // phpcs:ignore WordPress.DB.SlowDBQuery
			$users[ $u->ID ] = $u;
		}
		foreach ( $allowed as $id ) {
			if ( ! isset( $users[ $id ] ) ) {
				$u = get_userdata( $id );
				if ( $u ) {
					$users[ $id ] = $u;
				}
			}
		}
		ksort( $users );

		echo '<h2>' . esc_html__( 'Administrator accounts', 'nfp-login-guard' ) . '</h2>';
		echo '<table class="widefat striped"><thead><tr><th>ID</th><th>' . esc_html__( 'Username', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'E-mail', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Registered', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Role', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Status', 'nfp-login-guard' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $users as $id => $u ) {
			$demoted = get_user_meta( $id, NFP_LG_Admin_Guard::DEMOTED_META, true );
			if ( in_array( $id, $allowed, true ) ) {
				$status = '<span style="color:#00a32a">● ' . esc_html__( 'Approved', 'nfp-login-guard' ) . '</span>';
			} elseif ( in_array( $id, $pending, true ) ) {
				$status = '<span style="color:#996800">● ' . esc_html__( 'Waiting for review', 'nfp-login-guard' ) . '</span>';
			} elseif ( is_array( $demoted ) ) {
				/* translators: 1: time ago, 2: previous roles */
				$status = '<span style="color:#d63638">● ' . esc_html( sprintf( __( 'Blocked %1$s (was: %2$s)', 'nfp-login-guard' ), self::time_ago( $demoted['time'] ), implode( ', ', (array) $demoted['roles'] ) ) ) . '</span>';
			} else {
				$status = '<span style="color:#d63638">● ' . esc_html__( 'Not approved', 'nfp-login-guard' ) . '</span>';
			}

			$buttons = '';
			if ( ! NFP_LG_Settings::allowed_admins_locked() ) {
				if ( ! in_array( $id, $allowed, true ) ) {
					$buttons .= '<a class="button button-small button-primary" href="' . esc_url( self::action_url( 'approve', array( 'user' => $id ) ) ) . '">' . esc_html( is_array( $demoted ) ? __( 'Approve & restore role', 'nfp-login-guard' ) : __( 'Approve', 'nfp-login-guard' ) ) . '</a> ';
				}
				if ( get_current_user_id() !== $id && ( in_array( $id, $allowed, true ) || in_array( $id, $pending, true ) ) ) {
					$buttons .= '<a class="button button-small" style="color:#d63638" href="' . esc_url( self::action_url( 'block', array( 'user' => $id ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Block this administrator? It will be demoted to Subscriber now.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Block', 'nfp-login-guard' ) . '</a>';
				}
			}

			echo '<tr><td>' . (int) $id . '</td><td><a href="' . esc_url( get_edit_user_link( $id ) ) . '">' . esc_html( $u->user_login ) . '</a></td><td>' . esc_html( $u->user_email ) . '</td><td>' . esc_html( $u->user_registered ) . '</td><td>' . esc_html( implode( ', ', (array) $u->roles ) ) . '</td><td>' . $status . '</td><td>' . $buttons . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</tbody></table>';
		echo '<p class="description">' . esc_html__( 'To add a new administrator: create the user as Administrator (it will be blocked automatically), then click "Approve & restore role" here.', 'nfp-login-guard' ) . '</p>';
	}

	/* Hardening ------------------------------------------------------------- */

	private function tab_hardening() {
		self::form_open( 'save_hardening' );
		echo '<table class="form-table" role="presentation">';
		echo '<tr><th>XML-RPC</th><td>';
		self::checkbox( 'disable_xmlrpc', __( 'Block xmlrpc.php completely', 'nfp-login-guard' ), __( 'XML-RPC lets attackers try hundreds of passwords in one request. Leave it blocked unless you use the old WordPress mobile app or Jetpack.', 'nfp-login-guard' ) );
		echo '</td></tr><tr><th>' . esc_html__( 'User enumeration', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'block_enumeration', __( 'Hide usernames from visitors', 'nfp-login-guard' ), __( 'Blocks ?author=N scans, the /wp-json/wp/v2/users REST endpoint, author names in oEmbed and the users sitemap. Author archive pages are sent to the home page for visitors.', 'nfp-login-guard' ) );
		echo '</td></tr><tr><th>' . esc_html__( 'Login error message', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'generic_login_error', __( 'Show one generic message for wrong username and wrong password', 'nfp-login-guard' ), __( 'Otherwise WordPress tells attackers which usernames exist.', 'nfp-login-guard' ) );
		echo '</td></tr></table>';
		submit_button();
		echo '</form>';

		$stats = NFP_LG_Hardening::stats();
		echo '<h2>' . esc_html__( 'Blocked requests (last 30 days)', 'nfp-login-guard' ) . '</h2>';
		if ( ! $stats ) {
			echo '<p>' . esc_html__( 'Nothing blocked yet.', 'nfp-login-guard' ) . '</p>';
			return;
		}
		$labels = array(
			'login_php'   => 'wp-login.php',
			'wp_admin'    => 'wp-admin',
			'xmlrpc'      => 'xmlrpc.php',
			'author_scan' => '?author=',
		);
		echo '<table class="widefat striped" style="max-width:700px"><thead><tr><th>' . esc_html__( 'Day', 'nfp-login-guard' ) . '</th>';
		foreach ( $labels as $l ) {
			echo '<th>' . esc_html( $l ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		krsort( $stats );
		foreach ( $stats as $day => $row ) {
			echo '<tr><td>' . esc_html( $day ) . '</td>';
			foreach ( array_keys( $labels ) as $k ) {
				echo '<td>' . (int) ( $row[ $k ] ?? 0 ) . '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table>';
	}

	/* Files ---------------------------------------------------------------- */

	private function tab_files() {
		self::form_open( 'save_files' );
		echo '<table class="form-table" role="presentation"><tr><th>' . esc_html__( 'Automatic scan', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'files_enabled', __( 'Scan files automatically', 'nfp-login-guard' ) );
		echo ' &nbsp; <select name="files_frequency">';
		foreach ( array( 'hourly' => __( 'Hourly', 'nfp-login-guard' ), 'twicedaily' => __( 'Twice a day', 'nfp-login-guard' ), 'daily' => __( 'Daily', 'nfp-login-guard' ) ) as $k => $l ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_Settings::get( 'files_frequency' ), $k, false ) . '>' . esc_html( $l ) . '</option>';
		}
		echo '</select></td></tr>';
		echo '<tr><th><label for="files_exclude">' . esc_html__( 'Skip these folders', 'nfp-login-guard' ) . '</label></th><td><textarea id="files_exclude" name="files_exclude" rows="4" class="large-text code" style="direction:ltr">' . esc_textarea( NFP_LG_Settings::get( 'files_exclude' ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Paths relative to the WordPress folder, one per line (cache folders, backups).', 'nfp-login-guard' ) . '</p></td></tr></table>';
		submit_button();
		echo '</form>';

		echo '<p><a class="button button-primary" href="' . esc_url( self::action_url( 'scan_now' ) ) . '">' . esc_html__( 'Scan now', 'nfp-login-guard' ) . '</a> ';
		echo '<a class="button" href="' . esc_url( self::action_url( 'accept_baseline' ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Accept all current files as trusted? Only do this after you have checked every change listed below.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Accept current files as trusted', 'nfp-login-guard' ) . '</a></p>';

		$base = NFP_LG_File_Monitor::baseline_info();
		if ( $base ) {
			/* translators: 1: number of files, 2: date */
			echo '<p class="description">' . esc_html( sprintf( __( 'Trusted baseline: %1$d files, created %2$s.', 'nfp-login-guard' ), $base['count'], wp_date( 'Y-m-d H:i', $base['time'] ) ) ) . ' ' . esc_html__( 'If the site was ever hacked, the baseline may already contain backdoors. The official-checksum results below do not depend on the baseline, so check them too.', 'nfp-login-guard' ) . '</p>';
		}

		$r = NFP_LG_File_Monitor::report();
		if ( ! $r ) {
			echo '<p>' . esc_html__( 'No scan yet.', 'nfp-login-guard' ) . '</p>';
			return;
		}

		/* translators: 1: date, 2: files, 3: seconds, 4: auto-accepted */
		echo '<h2>' . esc_html( sprintf( __( 'Last scan: %1$s — %2$d files, %3$s s', 'nfp-login-guard' ), wp_date( 'Y-m-d H:i', $r['time'] ), $r['files_total'], $r['duration'] ) ) . '</h2>';
		if ( ! empty( $r['accepted'] ) ) {
			/* translators: %d: count */
			echo '<p>' . esc_html( sprintf( __( '%d change(s) from WordPress plugin/theme updates were accepted automatically.', 'nfp-login-guard' ), $r['accepted'] ) ) . '</p>';
		}

		$sections = array(
			array( __( 'Code files inside uploads (should be none)', 'nfp-login-guard' ), $r['uploads_code'] ),
			array( __( 'WordPress core: modified files', 'nfp-login-guard' ), $r['core']['modified'] ?? array() ),
			array( __( 'WordPress core: unknown extra files', 'nfp-login-guard' ), $r['core']['unknown'] ?? array() ),
			array( __( 'WordPress core: missing files', 'nfp-login-guard' ), $r['core']['missing'] ?? array() ),
			array( __( 'Since baseline: new files', 'nfp-login-guard' ), $r['changes']['added'] ),
			array( __( 'Since baseline: modified files', 'nfp-login-guard' ), $r['changes']['modified'] ),
			array( __( 'Since baseline: deleted files', 'nfp-login-guard' ), $r['changes']['deleted'] ),
		);
		if ( empty( $r['core']['checked'] ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Core checksums could not be downloaded from api.wordpress.org, so core files were not verified.', 'nfp-login-guard' ) . '</p></div>';
		}
		foreach ( $sections as $s ) {
			$count = count( (array) $s[1] );
			echo '<h3>' . esc_html( $s[0] ) . ' <span style="color:' . ( $count ? '#d63638' : '#00a32a' ) . '">(' . (int) $count . ')</span></h3>';
			if ( $count ) {
				echo '<div class="nfp-list">' . implode( '<br>', array_map( 'esc_html', array_slice( (array) $s[1], 0, 500 ) ) ) . ( $count > 500 ? '<br>…' : '' ) . '</div>';
			}
		}

		echo '<h3>' . esc_html__( 'Plugins checked against wordpress.org', 'nfp-login-guard' ) . '</h3>';
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th>' . esc_html__( 'Plugin', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Result', 'nfp-login-guard' ) . '</th></tr></thead><tbody>';
		foreach ( (array) $r['plugins'] as $slug => $p ) {
			echo '<tr><td><code>' . esc_html( $slug ) . '</code></td><td>';
			if ( 'ok' === $p['status'] ) {
				self::status( true, __( 'Matches the official files', 'nfp-login-guard' ), '' );
			} elseif ( 'unverifiable' === $p['status'] ) {
				echo '<span style="color:#787c82">' . esc_html__( 'Not on wordpress.org (premium or custom) — covered by the baseline only', 'nfp-login-guard' ) . '</span>';
			} else {
				self::status( false, '', __( 'Differs from the official files', 'nfp-login-guard' ) );
				$list = array_merge(
					array_map( function ( $f ) { return 'modified: ' . $f; }, (array) $p['modified'] ),
					array_map( function ( $f ) { return 'extra: ' . $f; }, (array) $p['extra'] )
				);
				echo '<div class="nfp-list" style="margin-top:6px">' . implode( '<br>', array_map( 'esc_html', array_slice( $list, 0, 200 ) ) ) . '</div>';
				echo '<p class="description">' . esc_html__( 'Fix: delete this plugin folder and reinstall it fresh from wordpress.org.', 'nfp-login-guard' ) . '</p>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/* Notifications --------------------------------------------------------- */

	private function tab_notify() {
		self::form_open( 'save_notify' );
		echo '<table class="form-table" role="presentation">';
		echo '<tr><th><label for="notify_email">' . esc_html__( 'Send alerts to', 'nfp-login-guard' ) . '</label></th><td><input type="email" id="notify_email" name="notify_email" class="regular-text" style="direction:ltr" value="' . esc_attr( NFP_LG_Settings::get( 'notify_email' ) ) . '" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '">';
		echo '<p class="description">' . esc_html__( 'Empty = site admin e-mail. Better to set it here: an attacker who changes the site admin e-mail does not change this one.', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th>' . esc_html__( 'E-mail me when', 'nfp-login-guard' ) . '</th><td>';
		$events = (array) NFP_LG_Settings::get( 'notify_events' );
		foreach ( NFP_LG_Notifier::event_labels() as $k => $label ) {
			echo '<label><input type="checkbox" name="notify_events[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( $k, $events, true ), true, false ) . '> ' . esc_html( $label ) . '</label><br>';
		}
		echo '<p class="description">' . esc_html__( 'All alerts also appear inside WordPress (Overview tab and a notice on admin pages).', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th>' . esc_html__( 'Keep log entries for', 'nfp-login-guard' ) . '</th><td>';
		self::number( 'log_retention_days', 1, 3650 );
		echo ' ' . esc_html__( 'days', 'nfp-login-guard' ) . '</td></tr></table>';
		submit_button();
		echo '</form>';
		echo '<p><a class="button" href="' . esc_url( self::action_url( 'test_mail' ) ) . '">' . esc_html__( 'Send a test e-mail', 'nfp-login-guard' ) . '</a></p>';
	}

	/* Log ------------------------------------------------------------------ */

	private function tab_log() {
		NFP_LG_Notifier::clear_panel_alerts();

		// phpcs:disable WordPress.Security.NonceVerification
		$event    = isset( $_GET['event'] ) ? sanitize_key( $_GET['event'] ) : '';
		$severity = isset( $_GET['severity'] ) ? sanitize_key( $_GET['severity'] ) : '';
		$search   = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
		$paged    = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
		// phpcs:enable
		$data = NFP_LG_Logger::query( compact( 'event', 'severity', 'search' ) + array( 'page' => $paged, 'per_page' => 50 ) );

		echo '<form method="get" style="margin-bottom:10px"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '"><input type="hidden" name="tab" value="log">';
		echo '<select name="event"><option value="">' . esc_html__( 'All events', 'nfp-login-guard' ) . '</option>';
		foreach ( NFP_LG_Logger::events() as $e ) {
			echo '<option value="' . esc_attr( $e ) . '" ' . selected( $event, $e, false ) . '>' . esc_html( $e ) . '</option>';
		}
		echo '</select> <select name="severity"><option value="">' . esc_html__( 'All levels', 'nfp-login-guard' ) . '</option>';
		foreach ( array( 'info', 'warning', 'critical' ) as $s ) {
			echo '<option value="' . esc_attr( $s ) . '" ' . selected( $severity, $s, false ) . '>' . esc_html( $s ) . '</option>';
		}
		echo '</select> <input type="search" name="s" value="' . esc_attr( $search ) . '" placeholder="' . esc_attr__( 'Username, IP or text', 'nfp-login-guard' ) . '"> ';
		submit_button( __( 'Filter', 'nfp-login-guard' ), 'secondary', '', false );
		echo ' <a class="button" href="' . esc_url( self::action_url( 'export_log' ) ) . '">' . esc_html__( 'Export CSV', 'nfp-login-guard' ) . '</a> ';
		echo '<a class="button" style="color:#d63638" href="' . esc_url( self::action_url( 'clear_log' ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Delete all log entries?', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Clear log', 'nfp-login-guard' ) . '</a></form>';

		echo '<table class="widefat striped"><thead><tr><th style="width:140px">' . esc_html__( 'Time', 'nfp-login-guard' ) . '</th><th style="width:130px">' . esc_html__( 'Event', 'nfp-login-guard' ) . '</th><th style="width:120px">' . esc_html__( 'User', 'nfp-login-guard' ) . '</th><th style="width:120px">IP</th><th>' . esc_html__( 'Details', 'nfp-login-guard' ) . '</th></tr></thead><tbody>';
		if ( ! $data['rows'] ) {
			echo '<tr><td colspan="5">' . esc_html__( 'No entries.', 'nfp-login-guard' ) . '</td></tr>';
		}
		foreach ( $data['rows'] as $row ) {
			$ts = strtotime( $row->created_gmt . ' UTC' );
			echo '<tr><td title="' . esc_attr( $row->created_gmt ) . ' UTC">' . esc_html( wp_date( 'Y-m-d H:i:s', $ts ) ) . '</td>';
			echo '<td class="nfp-sev-' . esc_attr( $row->severity ) . '">' . esc_html( $row->event ) . '</td>';
			echo '<td>' . esc_html( $row->username ) . '</td><td><code>' . esc_html( $row->ip ) . '</code></td>';
			echo '<td>' . esc_html( $row->message );
			$ctx = json_decode( (string) $row->context, true );
			if ( ! empty( $ctx['issues'] ) ) {
				echo '<details><summary>' . esc_html__( 'Files', 'nfp-login-guard' ) . '</summary><div class="nfp-list">' . implode( '<br>', array_map( 'esc_html', (array) $ctx['issues'] ) ) . '</div></details>';
			}
			if ( ! empty( $ctx['ua'] ) ) {
				echo '<br><small style="color:#787c82">' . esc_html( $ctx['ua'] ) . '</small>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';

		$pages = (int) ceil( $data['total'] / 50 );
		if ( $pages > 1 ) {
			echo '<div class="tablenav"><div class="tablenav-pages">';
			echo paginate_links( // phpcs:ignore WordPress.Security.EscapeOutput
				array(
					'base'    => add_query_arg( 'paged', '%#%' ),
					'format'  => '',
					'current' => $paged,
					'total'   => $pages,
				)
			);
			echo '</div></div>';
		}
	}
}
