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
			'firewall' => __( 'Firewall', 'nfp-login-guard' ),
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
						'files_deep'      => empty( $_POST['files_deep'] ) ? 0 : 1,
						'sig_enabled'     => empty( $_POST['sig_enabled'] ) ? 0 : 1,
						'sig_auto_update' => empty( $_POST['sig_auto_update'] ) ? 0 : 1,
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

			case 'quarantine':
				$tab = 'files';
				$res = NFP_LG_Quarantine::quarantine( wp_unslash( $_REQUEST['file'] ?? '' ), 'manual' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'quarantined';
				break;

			case 'restore_core':
				$tab = 'files';
				$res = NFP_LG_Quarantine::restore_core_file( wp_unslash( $_REQUEST['file'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'core_restored';
				break;

			case 'q_restore':
				$tab = 'files';
				$res = NFP_LG_Quarantine::restore( sanitize_file_name( wp_unslash( $_REQUEST['id'] ?? '' ) ) );
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'q_restored';
				break;

			case 'q_delete':
				$tab = 'files';
				NFP_LG_Quarantine::delete( sanitize_file_name( wp_unslash( $_REQUEST['id'] ?? '' ) ) );
				$msg = 'q_deleted';
				break;

			case 'ai_file':
				$tab  = 'files';
				$file = wp_unslash( $_REQUEST['file'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$res  = NFP_LG_AI::analyze( $file, self::ai_context( $file ) );
				$msg  = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'ai_done';
				if ( ! is_wp_error( $res ) && isset( $_REQUEST['back'] ) && 'view' === $_REQUEST['back'] ) {
					wp_safe_redirect( self::url( 'view', array( 'file' => $res['path'] ) ) );
					exit;
				}
				break;

			case 'ai_all':
				$tab = 'files';
				if ( function_exists( 'set_time_limit' ) ) {
					@set_time_limit( 900 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				}
				$report = NFP_LG_File_Monitor::report();
				$done   = 0;
				$errors = array();
				foreach ( array_keys( NFP_LG_File_Monitor::suspect_files( $report ) ) as $file ) {
					if ( $done >= 10 ) {
						break;
					}
					$abs_file = NFP_LG_Utils::abs_path( $file );
					if ( ! $abs_file || NFP_LG_Utils::is_protected_file( $abs_file ) || NFP_LG_AI::result_for( $file ) ) {
						continue;
					}
					$res = NFP_LG_AI::analyze( $file, self::ai_context( $file ) );
					if ( is_wp_error( $res ) ) {
						$errors[] = $res->get_error_message();
						if ( count( $errors ) >= 2 ) {
							break; // Key or model problem: stop instead of burning requests.
						}
					}
					$done++;
				}
				$msg = $errors ? 'err:' . $errors[0] : 'ai_done';
				break;

			case 'save_ai':
				$tab      = 'files';
				$provider = sanitize_key( $_POST['ai_provider'] ?? 'anthropic' );
				$values   = array(
					'ai_enabled'  => empty( $_POST['ai_enabled'] ) ? 0 : 1,
					'ai_consent'  => empty( $_POST['ai_consent'] ) ? 0 : 1,
					'ai_provider' => isset( NFP_LG_AI::providers()[ $provider ] ) ? $provider : 'anthropic',
					'ai_model'    => sanitize_text_field( wp_unslash( $_POST['ai_model'] ?? '' ) ),
					'ai_endpoint' => esc_url_raw( wp_unslash( $_POST['ai_endpoint'] ?? '' ), array( 'http', 'https' ) ),
				);
				$new_key = trim( (string) wp_unslash( $_POST['ai_key'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				if ( '' !== $new_key ) {
					$values['ai_key'] = NFP_LG_AI::encrypt( $new_key );
				} elseif ( ! empty( $_POST['ai_key_clear'] ) ) {
					$values['ai_key'] = '';
				}
				NFP_LG_Settings::update( $values );
				break;

			case 'ai_test':
				$tab = 'files';
				$res = NFP_LG_AI::test();
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'ai_ok';
				break;

			case 'sig_update':
				$tab = 'files';
				if ( function_exists( 'set_time_limit' ) ) {
					@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				}
				$res = NFP_LG_Signatures::update( true );
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'sig_updated';
				break;

			case 'sig_upload':
				$tab = 'files';
				if ( empty( $_FILES['sigpack']['tmp_name'] ) || ! is_uploaded_file( $_FILES['sigpack']['tmp_name'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
					$msg = 'err:' . __( 'No file uploaded.', 'nfp-login-guard' );
					break;
				}
				$res = NFP_LG_Signatures::import_pack( $_FILES['sigpack']['tmp_name'], '', 'upload' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'sig_updated';
				break;

			case 'save_waf':
				$tab    = 'firewall';
				$mode   = sanitize_key( $_POST['waf_mode'] ?? 'learning' );
				$groups = array_intersect( array_map( 'sanitize_key', (array) wp_unslash( $_POST['waf_groups'] ?? array() ) ), array( 'sqli', 'xss', 'lfi', 'rce', 'upload', 'paths', 'bots' ) );
				NFP_LG_Settings::update(
					array(
						'waf_mode'            => in_array( $mode, array( 'off', 'learning', 'protect' ), true ) ? $mode : 'learning',
						'waf_groups'          => array_values( $groups ),
						'waf_generic_clients' => empty( $_POST['waf_generic_clients'] ) ? 0 : 1,
						'waf_rate_limit'      => min( 100000, absint( $_POST['waf_rate_limit'] ?? 240 ) ),
						'waf_rate_block_min'  => max( 1, min( 10080, absint( $_POST['waf_rate_block_min'] ?? 10 ) ) ),
						'waf_autoblock_hits'  => min( 1000, absint( $_POST['waf_autoblock_hits'] ?? 5 ) ),
						'waf_autoblock_min'   => max( 1, min( 43200, absint( $_POST['waf_autoblock_min'] ?? 60 ) ) ),
						'waf_404_limit'       => min( 10000, absint( $_POST['waf_404_limit'] ?? 30 ) ),
						'waf_blacklist'       => implode( "\n", NFP_LG_Utils::parse_ip_list( wp_unslash( $_POST['waf_blacklist'] ?? '' ) ) ),
						'waf_countries'       => strtoupper( implode( "\n", array_filter( array_map( 'trim', preg_split( '/[\s,]+/', sanitize_text_field( wp_unslash( $_POST['waf_countries'] ?? '' ) ) ) ), function ( $c ) {
							return (bool) preg_match( '/^[A-Za-z]{2}$/', $c );
						} ) ) ),
					)
				);
				break;

			case 'waf_install':
				$tab = 'firewall';
				$res = NFP_LG_Firewall::install();
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'waf_installed';
				break;

			case 'waf_uninstall':
				$tab = 'firewall';
				NFP_LG_Firewall::uninstall();
				$msg = 'waf_removed';
				break;

			case 'waf_unblock':
				$tab = 'firewall';
				NFP_LG_Firewall::unblock( sanitize_text_field( wp_unslash( $_REQUEST['ip'] ?? '' ) ) );
				break;

			case 'waf_allow':
				$tab = 'firewall';
				NFP_LG_Firewall::add_exception( sanitize_key( wp_unslash( $_REQUEST['rule'] ?? '' ) ), esc_url_raw( wp_unslash( $_REQUEST['path'] ?? '/' ) ), sanitize_text_field( wp_unslash( $_REQUEST['param'] ?? '' ) ) );
				$msg = 'waf_allowed';
				break;

			case 'waf_exception_remove':
				$tab  = 'firewall';
				$i    = absint( $_REQUEST['i'] ?? 0 );
				$list = (array) NFP_LG_Settings::get( 'waf_exceptions' );
				unset( $list[ $i ] );
				NFP_LG_Settings::update( array( 'waf_exceptions' => array_values( $list ) ) );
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
		if ( 0 === strpos( $msg, 'err:' ) ) {
			wp_safe_redirect( self::url( $tab, array( 'nfp_err' => rawurlencode( substr( $msg, 4, 400 ) ) ) ) );
			exit;
		}
		wp_safe_redirect( self::url( $tab, array( 'nfp_msg' => $msg ) ) );
		exit;
	}

	/** What we already know about a file, given to the AI as context. */
	private static function ai_context( $file ) {
		$report = NFP_LG_File_Monitor::report();
		$sus    = NFP_LG_File_Monitor::suspect_files( $report );
		$labels = self::reason_labels();
		$ctx    = array(
			'flagged_because'   => isset( $sus[ $file ] ) ? ( $labels[ $sus[ $file ] ] ?? $sus[ $file ] ) : '',
			'patterns_matched'  => (array) ( $report['heuristics'][ $file ] ?? array() ),
		);
		if ( preg_match( '#^wp-content/plugins/([^/]+)/#', $file, $m ) ) {
			$ctx['plugin_folder'] = $m[1];
			$p                    = $report['plugins'][ $m[1] ] ?? null;
			if ( $p && ! empty( $p['version'] ) ) {
				$ctx['plugin_version'] = $p['version'] . ( 'modified' === $p['status'] ? ' (differs from the official wordpress.org copy)' : '' );
			}
		}
		if ( preg_match( '#^wp-content/themes/([^/]+)/#', $file, $m ) ) {
			$ctx['theme_folder'] = $m[1];
		}
		return $ctx;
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
		if ( ! isset( self::tabs()[ $tab ] ) && 'view' !== $tab ) {
			$tab = 'overview';
		}

		echo '<div class="wrap nfp-lg">';
		echo '<h1><span class="dashicons dashicons-shield" style="font-size:28px;width:28px;height:28px;margin-inline-end:6px"></span>' . esc_html__( 'NFP Login Guard', 'nfp-login-guard' ) . '</h1>';
		echo '<style>.nfp-lg .card{max-width:none}.nfp-lg table.widefat td,.nfp-lg table.widefat th{vertical-align:middle}.nfp-lg code{direction:ltr;unicode-bidi:embed}.nfp-lg .nfp-sev-critical{color:#d63638;font-weight:600}.nfp-lg .nfp-sev-warning{color:#996800}.nfp-lg .nfp-list{max-height:260px;overflow:auto;direction:ltr;text-align:left;background:#f6f7f7;padding:8px;font-family:monospace;font-size:12px}</style>';

		$this->render_message();

		echo '<nav class="nav-tab-wrapper">';
		foreach ( self::tabs() as $key => $label ) {
			echo '<a class="nav-tab' . ( $key === $tab || ( 'view' === $tab && 'files' === $key ) ? ' nav-tab-active' : '' ) . '" href="' . esc_url( self::url( $key ) ) . '">' . esc_html( $label ) . '</a>';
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
			'quarantined'   => array( 'success', __( 'File moved to quarantine.', 'nfp-login-guard' ) ),
			'core_restored' => array( 'success', __( 'Core file replaced with the official copy (the old one is in quarantine).', 'nfp-login-guard' ) ),
			'q_restored'    => array( 'success', __( 'File restored to its original location.', 'nfp-login-guard' ) ),
			'q_deleted'     => array( 'success', __( 'File deleted permanently.', 'nfp-login-guard' ) ),
			'ai_done'       => array( 'success', __( 'AI analysis finished.', 'nfp-login-guard' ) ),
			'ai_ok'         => array( 'success', __( 'Connection to the AI service works.', 'nfp-login-guard' ) ),
			'sig_updated'   => array( 'success', __( 'Malware signatures installed. Run a scan to use them.', 'nfp-login-guard' ) ),
			'waf_installed' => array( 'success', __( 'Firewall loader installed. PHP may take up to 5 minutes to pick up the change.', 'nfp-login-guard' ) ),
			'waf_removed'   => array( 'success', __( 'Firewall loader removed. The firewall still runs inside the plugin unless you switch it off.', 'nfp-login-guard' ) ),
			'waf_allowed'   => array( 'success', __( 'Exception added: this rule no longer fires on that address.', 'nfp-login-guard' ) ),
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

		echo '<tr><th>' . esc_html__( 'Firewall', 'nfp-login-guard' ) . '</th><td>';
		$waf_mode = NFP_LG_Settings::get( 'waf_mode' );
		if ( 'protect' === $waf_mode && NFP_LG_Firewall::prepend_active() ) {
			self::status( true, __( 'Protecting, runs before WordPress', 'nfp-login-guard' ), '' );
		} elseif ( 'protect' === $waf_mode ) {
			self::status( false, '', __( 'Protecting, but only inside the plugin (install the loader)', 'nfp-login-guard' ) );
		} elseif ( 'learning' === $waf_mode ) {
			self::status( false, '', __( 'Learning mode: logs attacks, blocks nothing yet', 'nfp-login-guard' ) );
		} else {
			self::status( false, '', __( 'Off', 'nfp-login-guard' ) );
		}
		echo ' <a href="' . esc_url( self::url( 'firewall' ) ) . '">' . esc_html__( 'Details', 'nfp-login-guard' ) . '</a></td></tr>';

		echo '<tr><th>' . esc_html__( 'Malware signatures', 'nfp-login-guard' ) . '</th><td>';
		$sig_meta = NFP_LG_Signatures::meta();
		/* translators: 1: version, 2: count */
		self::status( ! empty( $sig_meta['version'] ), ! empty( $sig_meta['version'] ) ? sprintf( __( 'Version %1$s (%2$d signatures)', 'nfp-login-guard' ), $sig_meta['version'], (int) $sig_meta['md5'] + (int) $sig_meta['hex'] ) : '', __( 'Not downloaded yet', 'nfp-login-guard' ) );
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
		echo '<tr><th>' . esc_html__( 'Full malware scan', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'files_deep', __( 'Check every PHP file for malware patterns, including files already in the trusted baseline', 'nfp-login-guard' ), __( 'Slower on big sites, but finds backdoors that were already there when the baseline was made.', 'nfp-login-guard' ) );
		echo '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Malware signatures', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'sig_enabled', __( 'Check files against known-malware signatures (Linux Malware Detect)', 'nfp-login-guard' ) );
		echo '<br>';
		self::checkbox( 'sig_auto_update', __( 'Download new signatures every week from cdn.rfxn.com', 'nfp-login-guard' ) );
		echo '</td></tr>';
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

		/* translators: 1: date, 2: files, 3: seconds */
		echo '<h2>' . esc_html( sprintf( __( 'Last scan: %1$s — %2$d files, %3$s s', 'nfp-login-guard' ), wp_date( 'Y-m-d H:i', $r['time'] ), $r['files_total'], $r['duration'] ) ) . '</h2>';
		if ( ! empty( $r['accepted'] ) ) {
			/* translators: %d: count */
			echo '<p>' . esc_html( sprintf( __( '%d change(s) from WordPress plugin/theme updates were accepted automatically.', 'nfp-login-guard' ), $r['accepted'] ) ) . '</p>';
		}
		if ( empty( $r['core']['checked'] ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Core checksums could not be downloaded from api.wordpress.org, so core files were not verified.', 'nfp-login-guard' ) . '</p></div>';
		}

		$this->render_suspects( $r );

		$compact = array(
			array( __( 'WordPress core: missing files', 'nfp-login-guard' ), (array) ( $r['core']['missing'] ?? array() ) ),
			array( __( 'Since baseline: deleted files', 'nfp-login-guard' ), (array) $r['changes']['deleted'] ),
		);
		$removed = array();
		foreach ( (array) ( $r['removed_dirs'] ?? array() ) as $dir => $n ) {
			/* translators: 1: folder, 2: count */
			$removed[] = sprintf( __( '%1$s (%2$d files)', 'nfp-login-guard' ), $dir, $n );
		}
		$compact[] = array( __( 'Plugin/theme folders removed since baseline', 'nfp-login-guard' ), $removed );
		foreach ( $compact as $c ) {
			if ( ! $c[1] ) {
				continue;
			}
			echo '<h3>' . esc_html( $c[0] ) . ' (' . count( $c[1] ) . ')</h3>';
			echo '<div class="nfp-list">' . implode( '<br>', array_map( 'esc_html', array_slice( $c[1], 0, 300 ) ) ) . ( count( $c[1] ) > 300 ? '<br>…' : '' ) . '</div>';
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
				echo '<p class="description">' . esc_html__( 'The changed files are listed under "Suspicious files" above. Fix: delete this plugin folder and reinstall it fresh from wordpress.org.', 'nfp-login-guard' ) . '</p>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';

		$this->render_signatures( $r );
		$this->render_quarantine();
		$this->render_ai_settings();
	}

	private static function reason_labels() {
		return array(
			'uploads_code'    => __( 'Code in uploads', 'nfp-login-guard' ),
			'core_modified'   => __( 'Core file modified', 'nfp-login-guard' ),
			'core_unknown'    => __( 'Unknown file in core folders', 'nfp-login-guard' ),
			'plugin_modified' => __( 'Differs from official plugin', 'nfp-login-guard' ),
			'plugin_extra'    => __( 'Extra file in official plugin', 'nfp-login-guard' ),
			'pattern'         => __( 'Malware pattern (full scan)', 'nfp-login-guard' ),
			'signature'       => __( 'Known malware (signature)', 'nfp-login-guard' ),
			'added'           => __( 'New since baseline', 'nfp-login-guard' ),
			'modified'        => __( 'Changed since baseline', 'nfp-login-guard' ),
		);
	}

	private function render_suspects( array $r ) {
		$suspects = NFP_LG_File_Monitor::suspect_files( $r );
		$heur     = (array) ( $r['heuristics'] ?? array() );
		echo '<h3>' . esc_html__( 'Suspicious files', 'nfp-login-guard' ) . ' <span style="color:' . ( $suspects ? '#d63638' : '#00a32a' ) . '">(' . count( $suspects ) . ')</span></h3>';
		if ( ! $suspects ) {
			echo '<p>' . esc_html__( 'Nothing suspicious.', 'nfp-login-guard' ) . '</p>';
			return;
		}

		// Pattern matches first, then by how serious the reason is.
		$order = array_flip( array_merge( array( 'signature' ), array_keys( self::reason_labels() ) ) );
		uksort(
			$suspects,
			function ( $a, $b ) use ( $suspects, $heur, $order ) {
				$ha = empty( $heur[ $a ] ) ? 1 : 0;
				$hb = empty( $heur[ $b ] ) ? 1 : 0;
				if ( $ha !== $hb ) {
					return $ha - $hb;
				}
				return ( $order[ $suspects[ $a ] ] ?? 99 ) - ( $order[ $suspects[ $b ] ] ?? 99 ) ?: strcmp( $a, $b );
			}
		);

		if ( NFP_LG_AI::enabled() ) {
			echo '<p><a class="button" href="' . esc_url( self::action_url( 'ai_all' ) ) . '">' . esc_html__( 'Analyse the first 10 unanalysed files with AI', 'nfp-login-guard' ) . '</a></p>';
		}

		$labels = self::reason_labels();
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'File', 'nfp-login-guard' ) . '</th><th style="width:150px">' . esc_html__( 'Why', 'nfp-login-guard' ) . '</th><th style="width:170px">' . esc_html__( 'Malware patterns', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'AI verdict', 'nfp-login-guard' ) . '</th><th style="width:250px"></th></tr></thead><tbody>';
		$shown = 0;
		foreach ( $suspects as $rel => $reason ) {
			if ( ++$shown > 300 ) {
				/* translators: %d: count */
				echo '<tr><td colspan="5">' . esc_html( sprintf( __( '… and %d more. Fix the ones above first, then scan again.', 'nfp-login-guard' ), count( $suspects ) - 300 ) ) . '</td></tr>';
				break;
			}
			$exists = (bool) NFP_LG_Utils::abs_path( $rel );
			echo '<tr><td><code style="word-break:break-all">' . esc_html( $rel ) . '</code>' . ( $exists ? '' : ' <em>(' . esc_html__( 'gone', 'nfp-login-guard' ) . ')</em>' ) . '</td>';
			echo '<td>' . esc_html( $labels[ $reason ] ?? $reason ) . '</td><td>';
			foreach ( (array) ( $r['signatures'][ $rel ] ?? array() ) as $sig ) {
				echo '<span style="display:inline-block;background:#d63638;color:#fff;border-radius:3px;padding:0 5px;margin:1px;font-size:11px;direction:ltr">' . esc_html( $sig ) . '</span>';
			}
			foreach ( (array) ( $heur[ $rel ] ?? array() ) as $rule ) {
				echo '<span style="display:inline-block;background:#fcf0f1;color:#8a2424;border-radius:3px;padding:0 5px;margin:1px;font-size:11px;direction:ltr">' . esc_html( $rule ) . '</span>';
			}
			echo '</td><td>';
			$ai = $exists ? NFP_LG_AI::result_for( $rel ) : null;
			if ( $ai ) {
				$colors = array( 'malicious' => '#d63638', 'suspicious' => '#996800', 'clean' => '#00a32a' );
				$names  = array( 'malicious' => __( 'Malicious', 'nfp-login-guard' ), 'suspicious' => __( 'Suspicious', 'nfp-login-guard' ), 'clean' => __( 'Clean', 'nfp-login-guard' ) );
				echo '<strong style="color:' . esc_attr( $colors[ $ai['verdict'] ] ) . '">' . esc_html( $names[ $ai['verdict'] ] ) . '</strong> <small>(' . (int) round( $ai['confidence'] * 100 ) . '%)</small><br><small>' . esc_html( $ai['summary'] ) . '</small>';
				if ( 'clean' === $ai['verdict'] && ! empty( $heur[ $rel ] ) ) {
					echo '<br><small style="color:#d63638">' . esc_html__( 'Warning: the AI says clean but malware patterns matched. Check the code yourself; malware can try to fool AI.', 'nfp-login-guard' ) . '</small>';
				}
			} else {
				echo '—';
			}
			echo '</td><td>';
			if ( $exists && NFP_LG_Utils::is_protected_file( NFP_LG_Utils::abs_path( $rel ) ) ) {
				echo '<small>' . esc_html__( 'This plugin\'s own file: if it changed without an update, reinstall the plugin.', 'nfp-login-guard' ) . '</small>';
			} elseif ( $exists ) {
				echo '<a class="button button-small" href="' . esc_url( self::url( 'view', array( 'file' => $rel ) ) ) . '">' . esc_html__( 'View', 'nfp-login-guard' ) . '</a> ';
				if ( NFP_LG_AI::enabled() && ! NFP_LG_Utils::is_protected_file( NFP_LG_Utils::abs_path( $rel ) ) ) {
					echo '<a class="button button-small" href="' . esc_url( self::action_url( 'ai_file', array( 'file' => $rel ) ) ) . '">' . esc_html__( 'Analyse with AI', 'nfp-login-guard' ) . '</a> ';
				}
				if ( 'core_modified' === $reason ) {
					echo '<a class="button button-small button-primary" href="' . esc_url( self::action_url( 'restore_core', array( 'file' => $rel ) ) ) . '">' . esc_html__( 'Restore official', 'nfp-login-guard' ) . '</a>';
				} else {
					echo '<a class="button button-small" style="color:#d63638" href="' . esc_url( self::action_url( 'quarantine', array( 'file' => $rel ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Move this file to quarantine? You can restore it later.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Quarantine', 'nfp-login-guard' ) . '</a>';
				}
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		echo '<p class="description">' . esc_html__( 'Quarantine moves the file into a locked folder; the site stops loading it. If something breaks, restore it below. After cleaning, scan again; when two scans in a row are clean, accept the current files as trusted.', 'nfp-login-guard' ) . '</p>';
	}

	private function render_signatures( array $r ) {
		$meta = NFP_LG_Signatures::meta();
		echo '<h2 id="signatures">' . esc_html__( 'Malware signatures', 'nfp-login-guard' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Signatures of known malware files and code from Linux Malware Detect by R-fx Networks (GPLv2), downloaded by your site from cdn.rfxn.com and checked against their published SHA-256 checksum.', 'nfp-login-guard' ) . '</p>';
		if ( ! empty( $meta['version'] ) ) {
			/* translators: 1: version, 2: md5 count, 3: hex count, 4: date */
			echo '<p>' . esc_html( sprintf( __( 'Version %1$s: %2$d file hashes, %3$d code patterns (updated %4$s).', 'nfp-login-guard' ), $meta['version'], $meta['md5'], $meta['hex'], wp_date( 'Y-m-d H:i', $meta['time'] ) ) ) . '</p>';
		} else {
			echo '<p><strong>' . esc_html__( 'No signatures downloaded yet.', 'nfp-login-guard' ) . '</strong></p>';
		}
		if ( ! empty( $r['sig_pending'] ) ) {
			/* translators: %d: files */
			echo '<div class="notice notice-info inline"><p>' . esc_html( sprintf( __( 'Signature check in progress: %d files left. It continues in the background every minute, or click "Scan now" to continue.', 'nfp-login-guard' ), $r['sig_pending'] ) ) . '</p></div>';
		}
		echo '<p><a class="button" href="' . esc_url( self::action_url( 'sig_update' ) ) . '">' . esc_html__( 'Update signatures now', 'nfp-login-guard' ) . '</a></p>';
		echo '<form method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="sig_upload">';
		wp_nonce_field( 'nfp_lg_sig_upload' );
		echo '<p>' . esc_html__( 'Host blocks outgoing connections? Download maldet-sigpack.tgz from https://cdn.rfxn.com/downloads/maldet-sigpack.tgz on your computer and upload it here:', 'nfp-login-guard' ) . '<br><input type="file" name="sigpack" accept=".tgz,.gz,application/gzip"> ';
		submit_button( __( 'Upload signature pack', 'nfp-login-guard' ), 'secondary', 'submit', false );
		echo '</p></form>';
	}

	private function render_quarantine() {
		$items = NFP_LG_Quarantine::items();
		echo '<h2>' . esc_html__( 'Quarantine', 'nfp-login-guard' ) . ' (' . count( $items ) . ')</h2>';
		if ( ! $items ) {
			echo '<p>' . esc_html__( 'Empty.', 'nfp-login-guard' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Original location', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Quarantined', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Size', 'nfp-login-guard' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( array_reverse( $items, true ) as $id => $it ) {
			echo '<tr><td><code>' . esc_html( $it['path'] ) . '</code></td><td>' . esc_html( wp_date( 'Y-m-d H:i', $it['time'] ) ) . '</td><td>' . esc_html( size_format( $it['size'] ) ) . '</td><td>';
			echo '<a class="button button-small" href="' . esc_url( self::url( 'view', array( 'q' => $id ) ) ) . '">' . esc_html__( 'View', 'nfp-login-guard' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( self::action_url( 'q_restore', array( 'id' => $id ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Put this file back where it was? If it is malware, the site is infected again.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Restore', 'nfp-login-guard' ) . '</a> ';
			echo '<a class="button button-small" style="color:#d63638" href="' . esc_url( self::action_url( 'q_delete', array( 'id' => $id ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Delete this file permanently?', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Delete permanently', 'nfp-login-guard' ) . '</a>';
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_ai_settings() {
		echo '<h2 id="ai">' . esc_html__( 'AI analysis', 'nfp-login-guard' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Sends the content of a flagged file to an AI service you choose and shows its verdict next to the file. Only files you send (or the first 10 flagged files when you click the bulk button) are sent. wp-config.php is never sent, and values that look like passwords or keys are masked. The AI is a second opinion: it can be wrong, and malware can try to fool it.', 'nfp-login-guard' ) . '</p>';
		self::form_open( 'save_ai' );
		echo '<table class="form-table" role="presentation">';
		echo '<tr><th>' . esc_html__( 'Enable', 'nfp-login-guard' ) . '</th><td>';
		self::checkbox( 'ai_enabled', __( 'Enable AI analysis', 'nfp-login-guard' ) );
		echo '<br>';
		self::checkbox( 'ai_consent', __( 'I agree that the content of files I analyse is sent to the AI provider below, under that provider\'s terms and privacy policy.', 'nfp-login-guard' ) );
		echo '</td></tr>';

		echo '<tr><th><label for="ai_provider">' . esc_html__( 'Provider', 'nfp-login-guard' ) . '</label></th><td><select id="ai_provider" name="ai_provider">';
		foreach ( NFP_LG_AI::providers() as $k => $p ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_AI::provider(), $k, false ) . '>' . esc_html( $p['label'] ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( '"Other" works with any OpenAI-compatible API: OpenRouter, Groq, DeepSeek, Mistral, Google Gemini (OpenAI endpoint), a local Ollama or LM Studio, and others.', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th><label for="ai_endpoint">' . esc_html__( 'API address (only for "Other")', 'nfp-login-guard' ) . '</label></th><td><input type="url" id="ai_endpoint" name="ai_endpoint" class="regular-text" style="direction:ltr" placeholder="https://openrouter.ai/api/v1" value="' . esc_attr( NFP_LG_Settings::get( 'ai_endpoint' ) ) . '"></td></tr>';

		echo '<tr><th><label for="ai_model">' . esc_html__( 'Model', 'nfp-login-guard' ) . '</label></th><td><input type="text" id="ai_model" name="ai_model" class="regular-text" style="direction:ltr" placeholder="' . esc_attr( NFP_LG_AI::providers()[ NFP_LG_AI::provider() ]['model'] ) . '" value="' . esc_attr( NFP_LG_Settings::get( 'ai_model' ) ) . '">';
		echo '<p class="description">' . esc_html__( 'Model ID as the provider writes it. Empty = default (Anthropic: claude-opus-5-5). If a model refuses security analysis, try another one.', 'nfp-login-guard' ) . '</p></td></tr>';

		$hint = NFP_LG_AI::key_hint();
		echo '<tr><th><label for="ai_key">' . esc_html__( 'API key', 'nfp-login-guard' ) . '</label></th><td>';
		if ( defined( 'NFP_LG_AI_KEY' ) && NFP_LG_AI_KEY ) {
			echo '<p>' . esc_html__( 'Set in wp-config.php (NFP_LG_AI_KEY).', 'nfp-login-guard' ) . '</p>';
		} else {
			echo '<input type="password" id="ai_key" name="ai_key" class="regular-text" style="direction:ltr" autocomplete="new-password" placeholder="' . esc_attr( $hint ? $hint : '' ) . '">';
			echo '<p class="description">' . esc_html__( 'Stored encrypted with your site\'s secret keys and never shown again. Leave empty to keep the saved key. Even safer: put define( \'NFP_LG_AI_KEY\', \'...\' ); in wp-config.php.', 'nfp-login-guard' ) . '</p>';
			if ( $hint ) {
				echo '<label><input type="checkbox" name="ai_key_clear" value="1"> ' . esc_html__( 'Remove the saved key', 'nfp-login-guard' ) . '</label>';
			}
		}
		echo '</td></tr></table>';
		submit_button( __( 'Save AI settings', 'nfp-login-guard' ) );
		echo '</form>';
		if ( '' !== NFP_LG_AI::api_key( true ) ) {
			echo '<p><a class="button" href="' . esc_url( self::action_url( 'ai_test' ) ) . '">' . esc_html__( 'Test the connection', 'nfp-login-guard' ) . '</a></p>';
		}
	}

	/* File viewer ------------------------------------------------------------ */

	private function tab_view() {
		// phpcs:disable WordPress.Security.NonceVerification
		$rel = isset( $_GET['file'] ) ? sanitize_text_field( wp_unslash( $_GET['file'] ) ) : '';
		$qid = isset( $_GET['q'] ) ? sanitize_file_name( wp_unslash( $_GET['q'] ) ) : '';
		// phpcs:enable
		echo '<p><a href="' . esc_url( self::url( 'files' ) ) . '">&larr; ' . esc_html__( 'Back to the file monitor', 'nfp-login-guard' ) . '</a></p>';

		if ( $qid ) {
			$items = NFP_LG_Quarantine::items();
			if ( ! isset( $items[ $qid ] ) ) {
				echo '<p>' . esc_html__( 'Quarantine item not found.', 'nfp-login-guard' ) . '</p>';
				return;
			}
			$title = $items[ $qid ]['path'] . ' — ' . __( 'in quarantine', 'nfp-login-guard' );
			$code  = NFP_LG_Quarantine::content( $qid );
			$kind  = NFP_LG_Heuristics::kind( $items[ $qid ]['path'] );
			$abs   = '';
		} else {
			$abs = NFP_LG_Utils::abs_path( $rel );
			if ( ! $abs ) {
				echo '<p>' . esc_html__( 'File not found or outside the WordPress folder.', 'nfp-login-guard' ) . '</p>';
				return;
			}
			if ( NFP_LG_Utils::is_protected_file( $abs ) ) {
				echo '<p>' . esc_html__( 'This file is protected and is not shown here.', 'nfp-login-guard' ) . '</p>';
				return;
			}
			$title = NFP_LG_File_Monitor::rel( $abs );
			$code  = (string) file_get_contents( $abs, false, null, 0, 512000 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			$kind  = NFP_LG_Heuristics::kind( $abs );
		}

		echo '<h2 style="direction:ltr;text-align:left;word-break:break-all">' . esc_html( $title ) . '</h2>';
		if ( $abs ) {
			/* translators: 1: size, 2: date, 3: md5 */
			echo '<p class="description" style="direction:ltr;text-align:left">' . esc_html( sprintf( __( 'Size %1$s · modified %2$s · md5 %3$s', 'nfp-login-guard' ), size_format( filesize( $abs ) ), wp_date( 'Y-m-d H:i', filemtime( $abs ) ), md5_file( $abs ) ) ) . '</p>';
			$hits = NFP_LG_Heuristics::scan_file( $abs );
			if ( $hits ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'Malware patterns found:', 'nfp-login-guard' ) . ' <code>' . esc_html( implode( ', ', $hits ) ) . '</code> ' . esc_html__( '(matching lines are highlighted)', 'nfp-login-guard' ) . '</p></div>';
			}
			$ai = NFP_LG_AI::result_for( $rel );
			if ( $ai ) {
				echo '<div class="notice notice-info inline"><p><strong>' . esc_html__( 'AI verdict:', 'nfp-login-guard' ) . '</strong> ' . esc_html( $ai['verdict'] ) . ' (' . (int) round( $ai['confidence'] * 100 ) . '%) — ' . esc_html( $ai['summary'] ) . '</p>';
				if ( $ai['behaviors'] ) {
					echo '<ul style="list-style:disc;padding-inline-start:20px">';
					foreach ( $ai['behaviors'] as $b ) {
						echo '<li>' . esc_html( $b ) . '</li>';
					}
					echo '</ul>';
				}
				if ( $ai['injected_snippet'] ) {
					echo '<p>' . esc_html__( 'Injected code starts with:', 'nfp-login-guard' ) . ' <code>' . esc_html( $ai['injected_snippet'] ) . '</code></p>';
				}
				echo '<p><small>' . esc_html( $ai['model'] ) . ' · ' . esc_html( wp_date( 'Y-m-d H:i', $ai['time'] ) ) . '</small></p></div>';
			}
			echo '<p>';
			if ( NFP_LG_AI::enabled() ) {
				echo '<a class="button" href="' . esc_url( self::action_url( 'ai_file', array( 'file' => $title, 'back' => 'view' ) ) ) . '">' . esc_html__( 'Analyse with AI', 'nfp-login-guard' ) . '</a> ';
			}
			echo '<a class="button" style="color:#d63638" href="' . esc_url( self::action_url( 'quarantine', array( 'file' => $title ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Move this file to quarantine? You can restore it later.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Quarantine', 'nfp-login-guard' ) . '</a></p>';
		}

		if ( ! seems_utf8( $code ) ) {
			$code = wp_check_invalid_utf8( $code, true );
		}
		$marked = NFP_LG_Heuristics::matching_lines( $code, $kind );
		$lines  = explode( "\n", $code );
		echo '<div style="direction:ltr;text-align:left;background:#1e1e1e;color:#d4d4d4;font:12px/1.5 monospace;overflow:auto;max-height:70vh;padding:8px 0">';
		foreach ( $lines as $i => $line ) {
			$n   = $i + 1;
			$bg  = isset( $marked[ $n ] ) ? 'background:#5a1d1d;' : '';
			$out = strlen( $line ) > 2000 ? substr( $line, 0, 2000 ) . ' … [' . ( strlen( $line ) - 2000 ) . ' more characters]' : $line;
			echo '<div style="white-space:pre;' . esc_attr( $bg ) . 'padding:0 8px"><span style="color:#858585;display:inline-block;width:48px;user-select:none">' . (int) $n . '</span>' . esc_html( $out ) . '</div>';
		}
		echo '</div>';
		if ( strlen( $code ) >= 512000 ) {
			echo '<p class="description">' . esc_html__( 'Only the first 500 KB are shown.', 'nfp-login-guard' ) . '</p>';
		}
	}

	/* Firewall ---------------------------------------------------------------- */

	private static function waf_group_labels() {
		return array(
			'sqli'   => __( 'SQL injection', 'nfp-login-guard' ),
			'xss'    => __( 'Cross-site scripting (XSS)', 'nfp-login-guard' ),
			'lfi'    => __( 'Path traversal and file inclusion', 'nfp-login-guard' ),
			'rce'    => __( 'Code and command injection', 'nfp-login-guard' ),
			'upload' => __( 'Dangerous uploads and PHP in uploads', 'nfp-login-guard' ),
			'paths'  => __( 'Scans for secret files and known shells', 'nfp-login-guard' ),
			'bots'   => __( 'Known attack tools', 'nfp-login-guard' ),
		);
	}

	private function tab_firewall() {
		NFP_LG_Firewall::import_log();
		$mode    = NFP_LG_Settings::get( 'waf_mode' );
		$running = NFP_LG_Firewall::running_mode();
		$kind    = NFP_LG_Firewall::server_kind();

		echo '<div class="card"><h2>' . esc_html__( 'Status', 'nfp-login-guard' ) . '</h2><table class="form-table" role="presentation">';
		echo '<tr><th>' . esc_html__( 'Mode', 'nfp-login-guard' ) . '</th><td>';
		$names = array(
			'off'      => __( 'Off', 'nfp-login-guard' ),
			'learning' => __( 'Learning (log only, nothing is blocked)', 'nfp-login-guard' ),
			'protect'  => __( 'Protect (attacks are blocked)', 'nfp-login-guard' ),
		);
		self::status( 'protect' === $mode, $names['protect'], $names[ $mode ] ?? $mode );
		echo '</td></tr><tr><th>' . esc_html__( 'Runs', 'nfp-login-guard' ) . '</th><td>';
		if ( 'prepend' === $running ) {
			self::status( true, __( 'Before WordPress (auto_prepend_file) — full protection', 'nfp-login-guard' ), '' );
		} elseif ( 'plugin' === $running ) {
			self::status( false, '', __( 'Inside the plugin only — attacks that go straight to a vulnerable plugin file are not seen. Install the loader below.', 'nfp-login-guard' ) );
			if ( NFP_LG_Settings::get( 'waf_installed' ) && time() - (int) NFP_LG_Settings::get( 'waf_installed' ) < 600 ) {
				echo '<p class="description">' . esc_html__( 'The loader was installed a moment ago. PHP caches .user.ini for up to 5 minutes; reload this page later.', 'nfp-login-guard' ) . '</p>';
			}
		} else {
			self::status( false, '', __( 'Not running', 'nfp-login-guard' ) );
		}
		echo '</td></tr>';
		$chain = NFP_LG_Firewall::previous_prepend();
		echo '<tr><th>' . esc_html__( 'Server', 'nfp-login-guard' ) . '</th><td><code>' . esc_html( PHP_SAPI ) . '</code> → ' . esc_html( 'apache' === $kind || 'litespeed' === $kind ? '.htaccess' . ( 'litespeed' === $kind ? ' + .user.ini' : '' ) : '.user.ini' );
		if ( $chain ) {
			/* translators: %s: file */
			echo '<p class="description">' . esc_html( sprintf( __( 'Another firewall is loaded the same way (%s). It is kept working: our loader runs first, then calls it.', 'nfp-login-guard' ), $chain ) ) . '</p>';
		}
		echo '</td></tr></table><p>';
		if ( 'prepend' !== $running ) {
			echo '<a class="button button-primary" href="' . esc_url( self::action_url( 'waf_install' ) ) . '">' . esc_html__( 'Install the firewall loader', 'nfp-login-guard' ) . '</a> ';
		}
		if ( NFP_LG_Settings::get( 'waf_installed' ) || 'prepend' === $running ) {
			echo '<a class="button" href="' . esc_url( self::action_url( 'waf_uninstall' ) ) . '">' . esc_html__( 'Remove the loader', 'nfp-login-guard' ) . '</a>';
		}
		echo '</p><p class="description">' . esc_html__( 'If automatic setup does not work on your host (e.g. nginx without .user.ini), add this line to php.ini or your host\'s PHP settings:', 'nfp-login-guard' ) . ' <code>' . esc_html( NFP_LG_Firewall::manual_line() ) . '</code></p></div>';

		if ( 'learning' === $mode ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Learning mode: run the site normally for a few days (orders, forms, page builder), then check the list below. Add an exception for anything legitimate, then switch to Protect.', 'nfp-login-guard' ) . '</p></div>';
		}

		self::form_open( 'save_waf' );
		echo '<h2>' . esc_html__( 'Settings', 'nfp-login-guard' ) . '</h2><table class="form-table" role="presentation">';
		echo '<tr><th>' . esc_html__( 'Mode', 'nfp-login-guard' ) . '</th><td>';
		foreach ( $names as $k => $l ) {
			echo '<label><input type="radio" name="waf_mode" value="' . esc_attr( $k ) . '" ' . checked( $mode, $k, false ) . '> ' . esc_html( $l ) . '</label><br>';
		}
		echo '</td></tr><tr><th>' . esc_html__( 'Rules', 'nfp-login-guard' ) . '</th><td>';
		$groups = (array) NFP_LG_Settings::get( 'waf_groups' );
		foreach ( self::waf_group_labels() as $k => $l ) {
			echo '<label><input type="checkbox" name="waf_groups[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( $k, $groups, true ), true, false ) . '> ' . esc_html( $l ) . '</label><br>';
		}
		echo '<label><input type="checkbox" name="waf_generic_clients" value="1" ' . checked( (bool) NFP_LG_Settings::get( 'waf_generic_clients' ), true, false ) . '> ' . esc_html__( 'Also block script clients (curl, wget, python-requests) and empty User-Agents', 'nfp-login-guard' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'Administrators are never blocked by the rules; editors and others who may post HTML skip only the XSS rules.', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th>' . esc_html__( 'Rate limit', 'nfp-login-guard' ) . '</th><td>';
		self::number( 'waf_rate_limit', 0, 100000 );
		echo ' ' . esc_html__( 'requests per minute per IP, then block for', 'nfp-login-guard' ) . ' ';
		self::number( 'waf_rate_block_min', 1, 10080 );
		echo ' ' . esc_html__( 'minutes (0 = off). Only requests that reach PHP count; images and CSS do not.', 'nfp-login-guard' ) . '</td></tr>';

		echo '<tr><th>' . esc_html__( 'Automatic blocking', 'nfp-login-guard' ) . '</th><td>' . esc_html__( 'Block an IP for', 'nfp-login-guard' ) . ' ';
		self::number( 'waf_autoblock_min', 1, 43200 );
		echo ' ' . esc_html__( 'minutes after', 'nfp-login-guard' ) . ' ';
		self::number( 'waf_autoblock_hits', 0, 1000 );
		echo ' ' . esc_html__( 'blocked attacks in 10 minutes, or after', 'nfp-login-guard' ) . ' ';
		self::number( 'waf_404_limit', 0, 10000 );
		echo ' ' . esc_html__( '"not found" pages in one minute (0 = off).', 'nfp-login-guard' ) . '</td></tr>';

		echo '<tr><th><label for="waf_blacklist">' . esc_html__( 'Always block these IPs', 'nfp-login-guard' ) . '</label></th><td><textarea id="waf_blacklist" name="waf_blacklist" rows="3" class="large-text code" style="direction:ltr">' . esc_textarea( NFP_LG_Settings::get( 'waf_blacklist' ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'One IP or CIDR range per line. IPs on the "Never lock out" list (Login tab) are never blocked by the firewall either.', 'nfp-login-guard' ) . '</p></td></tr>';

		echo '<tr><th><label for="waf_countries">' . esc_html__( 'Block countries', 'nfp-login-guard' ) . '</label></th><td><input type="text" id="waf_countries" name="waf_countries" class="regular-text" style="direction:ltr" placeholder="CN, RU" value="' . esc_attr( str_replace( "\n", ', ', (string) NFP_LG_Settings::get( 'waf_countries' ) ) ) . '">';
		echo '<p class="description">' . esc_html__( 'Two-letter country codes. Works only when the site is behind Cloudflare (it uses the CF-IPCountry header).', 'nfp-login-guard' ) . '</p></td></tr>';
		echo '</table>';
		submit_button();
		echo '</form>';

		// Blocked IPs.
		$blocks = NFP_LG_Firewall::blocks();
		echo '<h2>' . esc_html__( 'Blocked IPs', 'nfp-login-guard' ) . ' (' . count( $blocks ) . ')</h2>';
		if ( $blocks ) {
			echo '<table class="widefat striped" style="max-width:800px"><thead><tr><th>IP</th><th>' . esc_html__( 'Reason', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Until', 'nfp-login-guard' ) . '</th><th></th></tr></thead><tbody>';
			foreach ( $blocks as $ip => $b ) {
				echo '<tr><td><code>' . esc_html( $ip ) . '</code></td><td>' . esc_html( $b['reason'] ) . '</td><td>' . esc_html( wp_date( 'Y-m-d H:i', $b['until'] ) ) . '</td><td><a class="button button-small" href="' . esc_url( self::action_url( 'waf_unblock', array( 'ip' => $ip ) ) ) . '">' . esc_html__( 'Unblock', 'nfp-login-guard' ) . '</a></td></tr>';
			}
			echo '</tbody></table>';
		}

		// Recent events.
		$data = NFP_LG_Logger::query( array( 'search' => '', 'per_page' => 60, 'event' => '' === $mode || 'learning' === $mode ? 'waf_logged' : 'waf_blocked' ) );
		$other = NFP_LG_Logger::query( array( 'per_page' => 60, 'event' => 'learning' === $mode ? 'waf_blocked' : 'waf_logged' ) );
		$rows  = array_merge( $data['rows'], $other['rows'] );
		usort(
			$rows,
			function ( $a, $b ) {
				return $b->id <=> $a->id;
			}
		);
		$rows = array_slice( $rows, 0, 60 );
		echo '<h2>' . esc_html__( 'Recent firewall events', 'nfp-login-guard' ) . '</h2>';
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'Nothing yet.', 'nfp-login-guard' ) . '</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr><th style="width:130px">' . esc_html__( 'Time', 'nfp-login-guard' ) . '</th><th style="width:110px">IP</th><th>' . esc_html__( 'Rule', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Request', 'nfp-login-guard' ) . '</th><th style="width:120px"></th></tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$e    = json_decode( (string) $row->context, true );
				$e    = is_array( $e ) ? $e : array();
				$path = (string) wp_parse_url( (string) ( $e['uri'] ?? '/' ), PHP_URL_PATH );
				echo '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', strtotime( $row->created_gmt . ' UTC' ) ) ) . '<br><small>' . esc_html( 'waf_blocked' === $row->event ? __( 'blocked', 'nfp-login-guard' ) : __( 'would block', 'nfp-login-guard' ) ) . '</small></td>';
				echo '<td><code>' . esc_html( $row->ip ) . '</code></td>';
				echo '<td><strong>' . esc_html( $e['label'] ?? '' ) . '</strong><br><code style="direction:ltr">' . esc_html( $e['rule'] ?? '' ) . '</code> · ' . esc_html( $e['param'] ?? '' ) . '</td>';
				echo '<td style="direction:ltr;text-align:left;word-break:break-all"><code>' . esc_html( ( $e['method'] ?? '' ) . ' ' . ( $e['uri'] ?? '' ) ) . '</code><br><small>' . esc_html( $e['match'] ?? '' ) . '</small></td><td>';
				if ( ! empty( $e['rule'] ) && ! in_array( $e['rule'], array( 'ip_blocked', 'ip_blacklist', 'rate_limit', 'country' ), true ) ) {
					echo '<a class="button button-small" href="' . esc_url( self::action_url( 'waf_allow', array( 'rule' => $e['rule'], 'path' => $path, 'param' => $e['param'] ?? '' ) ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Allow this rule on this address (for this field only)? Only do this for requests you recognise as your own.', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Allow', 'nfp-login-guard' ) . '</a>';
				}
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}

		$ex = (array) NFP_LG_Settings::get( 'waf_exceptions' );
		echo '<h2>' . esc_html__( 'Exceptions', 'nfp-login-guard' ) . ' (' . count( $ex ) . ')</h2>';
		if ( $ex ) {
			echo '<table class="widefat striped" style="max-width:800px"><thead><tr><th>' . esc_html__( 'Rule', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Address starts with', 'nfp-login-guard' ) . '</th><th>' . esc_html__( 'Field', 'nfp-login-guard' ) . '</th><th></th></tr></thead><tbody>';
			foreach ( $ex as $i => $x ) {
				echo '<tr><td><code>' . esc_html( $x['rule'] ) . '</code></td><td><code>' . esc_html( $x['path'] ) . '</code></td><td><code>' . esc_html( $x['param'] ?: '*' ) . '</code></td><td><a class="button button-small" href="' . esc_url( self::action_url( 'waf_exception_remove', array( 'i' => $i ) ) ) . '">' . esc_html__( 'Remove', 'nfp-login-guard' ) . '</a></td></tr>';
			}
			echo '</tbody></table>';
		}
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
