<?php
/**
 * Admin screens: NFP Login Guard.
 *
 * Pages: Dashboard, Scan & malware, Firewall, Users & login, Logs, Settings (all settings in one form).
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Admin_Page {

	const SLUG = 'nfp-login-guard';

	/** Settings keys that are never exported or imported (site-specific or secret). */
	const NO_EXPORT = array( 'waf_secret', 'ai_key', 'waf_chain', 'waf_installed', 'allowed_admins', 'pending_admins', 'login_slug' );

	public function __construct() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_post_nfp_lg', array( $this, 'handle' ) );
		add_action( 'admin_notices', array( $this, 'notices' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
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

	public function assets( $hook ) {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) {
			return;
		}
		wp_enqueue_style( 'nfp-lg-admin', NFP_LG_URL . 'assets/admin.css', array(), NFP_LG_VERSION );
	}

	public function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url( 'settings' ) ) . '">' . esc_html__( 'Settings', 'nfp-login-guard' ) . '</a>' );
		return $links;
	}

	public static function url( $tab = 'dashboard', $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::SLUG, 'tab' => $tab ), $args ), admin_url( 'admin.php' ) );
	}

	private static function tabs() {
		return array(
			'dashboard' => __( 'Dashboard', 'nfp-login-guard' ),
			'scan'      => __( 'Scan & malware', 'nfp-login-guard' ),
			'firewall'  => __( 'Firewall', 'nfp-login-guard' ),
			'users'     => __( 'Users & login', 'nfp-login-guard' ),
			'log'       => __( 'Logs', 'nfp-login-guard' ),
			'settings'  => __( 'Settings', 'nfp-login-guard' ),
		);
	}

	/* ---------------------------------------------------------------------
	 * Notices on other admin pages
	 * ------------------------------------------------------------------- */

	public function notices() {
		if ( ! self::can_manage() ) {
			return;
		}
		$screen  = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$on_page = $screen && false !== strpos( (string) $screen->id, self::SLUG );

		if ( get_option( 'nfp_lg_show_slug_notice' ) && NFP_LG_Login_URL::active() ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'NFP Login Guard: your login address has changed.', 'nfp-login-guard' ) . '</strong> ';
			echo esc_html__( 'Bookmark it now (it was also e-mailed to you):', 'nfp-login-guard' ) . ' ';
			echo '<code style="font-size:14px">' . esc_html( NFP_LG_Login_URL::login_url() ) . '</code> ';
			echo '<a class="button button-small" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=nfp_lg&do=dismiss_slug' ), 'nfp_lg_dismiss_slug' ) ) . '">' . esc_html__( 'I saved it', 'nfp-login-guard' ) . '</a></p></div>';
		}
		if ( $on_page ) {
			return; // Our own pages show these things in their cards.
		}

		$pending = NFP_LG_Admin_Guard::pending();
		if ( $pending && NFP_LG_Admin_Guard::enforcing() ) {
			echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'NFP Login Guard:', 'nfp-login-guard' ) . '</strong> ';
			/* translators: %d: count */
			echo esc_html( sprintf( _n( '%d existing administrator is waiting for your review. Approve the ones you know and block the rest.', '%d existing administrators are waiting for your review. Approve the ones you know and block the rest.', count( $pending ), 'nfp-login-guard' ), count( $pending ) ) );
			echo ' <a href="' . esc_url( self::url( 'users' ) ) . '">' . esc_html__( 'Review now', 'nfp-login-guard' ) . '</a></p></div>';
		}

		$alerts   = NFP_LG_Notifier::panel_alerts();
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
			echo ' <a href="' . esc_url( self::url( 'dashboard' ) ) . '">' . esc_html__( 'View', 'nfp-login-guard' ) . '</a></p></div>';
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

		$tab   = 'dashboard';
		$msg   = 'saved';
		$hash  = '';
		$extra = array();

		switch ( $do ) {
			case 'dismiss_slug':
				delete_option( 'nfp_lg_show_slug_notice' );
				wp_safe_redirect( wp_get_referer() ? wp_get_referer() : self::url() );
				exit;

			case 'save_all':
				$tab = 'settings';
				$res = $this->save_all();
				if ( is_wp_error( $res ) ) {
					$msg  = 'err:' . $res->get_error_message();
					$hash = (string) $res->get_error_data();
				}
				break;

			case 'export_settings':
				$this->export_settings();
				exit;

			case 'import_settings':
				$tab = 'settings';
				$res = $this->import_settings();
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'imported';
				break;

			case 'unlock':
				$tab = 'users';
				$ip  = sanitize_text_field( wp_unslash( $_REQUEST['ip'] ?? '' ) );
				if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					NFP_LG_Limit_Login::unlock( $ip );
					/* translators: %s: IP */
					NFP_LG_Logger::log( 'unlock', sprintf( __( 'IP %s unlocked manually.', 'nfp-login-guard' ), $ip ), NFP_LG_Logger::INFO );
				}
				break;

			case 'approve':
			case 'revoke':
			case 'block':
				$tab     = 'users';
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

			case 'scan_now':
				$tab = 'scan';
				NFP_LG_File_Monitor::run_scan();
				$msg = 'scanned';
				break;

			case 'accept_baseline':
				$tab = 'scan';
				NFP_LG_File_Monitor::build_baseline();
				NFP_LG_Logger::log( 'baseline', __( 'File baseline rebuilt: current files accepted as trusted.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
				NFP_LG_File_Monitor::run_scan();
				$msg = 'baseline';
				break;

			case 'bulk':
				$tab   = 'scan';
				$files = array_slice( array_map( 'strval', (array) wp_unslash( $_POST['files'] ?? array() ) ), 0, 300 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$op    = sanitize_key( $_POST['bulk_op'] ?? '' );
				$res   = $this->bulk( $op, $files );
				if ( is_wp_error( $res ) ) {
					$msg = 'err:' . $res->get_error_message();
				} else {
					$msg   = 'bulk_' . $op;
					$extra = array( 'nfp_n' => $res[0], 'nfp_s' => $res[1] );
				}
				if ( isset( $_POST['grp'] ) ) {
					$extra['grp'] = sanitize_key( $_POST['grp'] );
				}
				break;

			case 'trust_ai':
				$tab = 'scan';
				$res = NFP_LG_File_Monitor::trust_files( NFP_LG_File_Monitor::ai_trust_candidates( (array) get_option( NFP_LG_File_Monitor::REPORT_OPTION, array() ) ), true );
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'trusted_ai';
				break;

			case 'trust_file':
				$tab = 'scan';
				$res = NFP_LG_File_Monitor::trust_file( wp_unslash( $_REQUEST['file'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'trusted';
				break;

			case 'quarantine':
				$tab = 'scan';
				$res = NFP_LG_Quarantine::quarantine( wp_unslash( $_REQUEST['file'] ?? '' ), 'manual' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'quarantined';
				break;

			case 'restore_core':
				$tab = 'scan';
				$res = NFP_LG_Quarantine::restore_core_file( wp_unslash( $_REQUEST['file'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'core_restored';
				break;

			case 'q_restore':
				$tab = 'scan';
				$res = NFP_LG_Quarantine::restore( sanitize_file_name( wp_unslash( $_REQUEST['id'] ?? '' ) ) );
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'q_restored';
				break;

			case 'q_delete':
				$tab = 'scan';
				NFP_LG_Quarantine::delete( sanitize_file_name( wp_unslash( $_REQUEST['id'] ?? '' ) ) );
				$msg = 'q_deleted';
				break;

			case 'ai_file':
				$tab  = 'scan';
				$file = wp_unslash( $_REQUEST['file'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$res  = NFP_LG_AI::analyze( $file, self::ai_context( $file ) );
				$msg  = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'ai_done';
				if ( ! is_wp_error( $res ) && isset( $_REQUEST['back'] ) && 'view' === $_REQUEST['back'] ) {
					wp_safe_redirect( self::url( 'view', array( 'file' => $res['path'] ) ) );
					exit;
				}
				break;

			case 'ai_all':
				$tab = 'scan';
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

			case 'ai_test':
				$tab  = 'settings';
				$hash = 'ai';
				$res  = NFP_LG_AI::test();
				$msg  = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'ai_ok';
				break;

			case 'sig_update':
				$tab = 'scan';
				if ( function_exists( 'set_time_limit' ) ) {
					@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				}
				$res = NFP_LG_Signatures::update( true );
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'sig_updated';
				break;

			case 'sig_upload':
				$tab = 'scan';
				if ( empty( $_FILES['sigpack']['tmp_name'] ) || ! is_uploaded_file( $_FILES['sigpack']['tmp_name'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
					$msg = 'err:' . __( 'No file uploaded.', 'nfp-login-guard' );
					break;
				}
				$res = NFP_LG_Signatures::import_pack( $_FILES['sigpack']['tmp_name'], '', 'upload' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				$msg = is_wp_error( $res ) ? 'err:' . $res->get_error_message() : 'sig_updated';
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

			case 'waf_mode':
				$tab  = 'firewall';
				$mode = sanitize_key( $_REQUEST['mode'] ?? '' );
				if ( in_array( $mode, array( 'off', 'learning', 'protect' ), true ) ) {
					NFP_LG_Settings::update( array( 'waf_mode' => $mode ) );
					/* translators: %s: mode */
					NFP_LG_Logger::log( 'settings_changed', sprintf( __( 'Firewall mode set to %s.', 'nfp-login-guard' ), $mode ), NFP_LG_Logger::WARNING );
				}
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

			case 'test_mail':
				$tab  = 'settings';
				$hash = 'notify';
				$ok   = wp_mail(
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

		$args = 0 === strpos( $msg, 'err:' ) ? array( 'nfp_err' => rawurlencode( substr( $msg, 4, 400 ) ) ) : array( 'nfp_msg' => $msg );
		$args = array_merge( $extra, $args );
		wp_safe_redirect( self::url( $tab, $args ) . ( $hash ? '#' . $hash : '' ) );
		exit;
	}

	/**
	 * Apply one action to several files from the scan table.
	 *
	 * @return array|WP_Error [done, skipped]
	 */
	private function bulk( $op, array $files ) {
		if ( ! $files ) {
			return new WP_Error( 'nfp_lg_bulk', __( 'Select at least one file.', 'nfp-login-guard' ) );
		}
		$suspects = NFP_LG_File_Monitor::suspect_files( NFP_LG_File_Monitor::report() );
		$heur     = (array) ( NFP_LG_File_Monitor::report()['heuristics'] ?? array() );
		$done     = 0;
		$skipped  = 0;
		switch ( $op ) {
			case 'trust':
				$ok = array();
				foreach ( $files as $f ) {
					// Trust only applies to the baseline; malware hits and official-file mismatches need a real fix.
					if ( in_array( $suspects[ $f ] ?? '', array( 'added', 'modified' ), true ) && empty( $heur[ $f ] ) ) {
						$ok[] = $f;
					} else {
						$skipped++;
					}
				}
				$res = NFP_LG_File_Monitor::trust_files( $ok );
				if ( is_wp_error( $res ) ) {
					return $res;
				}
				$done = $res;
				break;

			case 'quarantine':
				foreach ( $files as $f ) {
					if ( ! isset( $suspects[ $f ] ) || 'core_modified' === $suspects[ $f ] ) {
						$skipped++;
						continue;
					}
					$res = NFP_LG_Quarantine::quarantine( $f, 'manual' );
					is_wp_error( $res ) ? $skipped++ : $done++;
				}
				break;

			case 'ai':
				if ( ! NFP_LG_AI::enabled() ) {
					return new WP_Error( 'nfp_lg_bulk', __( 'AI analysis is not enabled.', 'nfp-login-guard' ) );
				}
				if ( function_exists( 'set_time_limit' ) ) {
					@set_time_limit( 900 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				}
				$errors = 0;
				foreach ( $files as $f ) {
					$abs = NFP_LG_Utils::abs_path( $f );
					if ( $done >= 20 || ! $abs || NFP_LG_Utils::is_protected_file( $abs ) || NFP_LG_AI::result_for( $f ) ) {
						$skipped++;
						continue;
					}
					$res = NFP_LG_AI::analyze( $f, self::ai_context( $f ) );
					if ( is_wp_error( $res ) ) {
						if ( ++$errors >= 2 ) {
							return $res;
						}
						$skipped++;
						continue;
					}
					$done++;
				}
				break;

			default:
				return new WP_Error( 'nfp_lg_bulk', __( 'Choose an action.', 'nfp-login-guard' ) );
		}
		return array( $done, $skipped );
	}

	/**
	 * Save the one big settings form.
	 *
	 * @return true|WP_Error
	 */
	private function save_all() {
		// phpcs:disable WordPress.Security.NonceVerification -- checked in handle().
		$p    = wp_unslash( $_POST );
		$slug = sanitize_title_with_dashes( (string) ( $p['login_slug'] ?? '' ) );
		$err  = self::validate_slug( $slug );
		if ( $err ) {
			return new WP_Error( 'nfp_lg_slug', $err, 'login' );
		}
		$on   = function ( $k ) use ( $p ) {
			return empty( $p[ $k ] ) ? 0 : 1;
		};
		$int  = function ( $k, $min, $max, $def ) use ( $p ) {
			return max( $min, min( $max, isset( $p[ $k ] ) ? absint( $p[ $k ] ) : $def ) );
		};
		$freq     = sanitize_key( (string) ( $p['files_frequency'] ?? 'twicedaily' ) );
		$mode     = sanitize_key( (string) ( $p['waf_mode'] ?? 'learning' ) );
		$provider = sanitize_key( (string) ( $p['ai_provider'] ?? 'anthropic' ) );
		$groups   = array_intersect( array_map( 'sanitize_key', (array) ( $p['waf_groups'] ?? array() ) ), array( 'sqli', 'xss', 'lfi', 'rce', 'upload', 'paths', 'bots' ) );
		$events   = array_intersect( array_map( 'sanitize_key', (array) ( $p['notify_events'] ?? array() ) ), array_keys( NFP_LG_Notifier::event_labels() ) );
		$email    = sanitize_email( (string) ( $p['notify_email'] ?? '' ) );
		$ip_src   = (string) ( $p['ip_source'] ?? '' );
		$old_slug = NFP_LG_Settings::get( 'login_slug' );
		$old_freq = NFP_LG_Settings::get( 'files_frequency' ) . '|' . NFP_LG_Settings::get( 'files_enabled' );

		$values = array(
			// Login.
			'login_url_enabled'    => $on( 'login_url_enabled' ),
			'login_slug'           => $slug,
			'blocked_behavior'     => 'home' === ( $p['blocked_behavior'] ?? '' ) ? 'home' : '404',
			'limit_enabled'        => $on( 'limit_enabled' ),
			'max_attempts'         => $int( 'max_attempts', 1, 50, 5 ),
			'attempt_window'       => $int( 'attempt_window', 1, 1440, 15 ),
			'lockout_minutes'      => $int( 'lockout_minutes', 1, 10080, 30 ),
			'max_lockouts'         => $int( 'max_lockouts', 1, 50, 3 ),
			'long_lockout_hours'   => $int( 'long_lockout_hours', 1, 8760, 24 ),
			'ip_whitelist'         => implode( "\n", NFP_LG_Utils::parse_ip_list( (string) ( $p['ip_whitelist'] ?? '' ) ) ),
			'ip_source'            => in_array( $ip_src, array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ), true ) ? $ip_src : 'REMOTE_ADDR',
			// Admins.
			'guard_enabled'        => $on( 'guard_enabled' ),
			'guard_reset_password' => $on( 'guard_reset_password' ),
			// Firewall.
			'waf_mode'             => in_array( $mode, array( 'off', 'learning', 'protect' ), true ) ? $mode : 'learning',
			'waf_groups'           => array_values( $groups ),
			'waf_generic_clients'  => $on( 'waf_generic_clients' ),
			'waf_rate_limit'       => $int( 'waf_rate_limit', 0, 100000, 240 ),
			'waf_rate_block_min'   => $int( 'waf_rate_block_min', 1, 10080, 10 ),
			'waf_autoblock_hits'   => $int( 'waf_autoblock_hits', 0, 1000, 5 ),
			'waf_autoblock_min'    => $int( 'waf_autoblock_min', 1, 43200, 60 ),
			'waf_404_limit'        => $int( 'waf_404_limit', 0, 10000, 30 ),
			'waf_blacklist'        => implode( "\n", NFP_LG_Utils::parse_ip_list( (string) ( $p['waf_blacklist'] ?? '' ) ) ),
			'waf_countries'        => self::clean_countries( (string) ( $p['waf_countries'] ?? '' ) ),
			// Scan.
			'files_enabled'        => $on( 'files_enabled' ),
			'files_frequency'      => in_array( $freq, array( 'hourly', 'twicedaily', 'daily' ), true ) ? $freq : 'twicedaily',
			'files_deep'           => $on( 'files_deep' ),
			'sig_enabled'          => $on( 'sig_enabled' ),
			'sig_auto_update'      => $on( 'sig_auto_update' ),
			'files_exclude'        => sanitize_textarea_field( (string) ( $p['files_exclude'] ?? '' ) ),
			// AI.
			'ai_enabled'           => $on( 'ai_enabled' ),
			'ai_consent'           => $on( 'ai_consent' ),
			'ai_provider'          => isset( NFP_LG_AI::providers()[ $provider ] ) ? $provider : 'anthropic',
			'ai_model'             => sanitize_text_field( (string) ( $p['ai_model'] ?? '' ) ),
			'ai_endpoint'          => esc_url_raw( (string) ( $p['ai_endpoint'] ?? '' ), array( 'http', 'https' ) ),
			// Hardening.
			'disable_xmlrpc'       => $on( 'disable_xmlrpc' ),
			'block_enumeration'    => $on( 'block_enumeration' ),
			'generic_login_error'  => $on( 'generic_login_error' ),
			'disable_file_edit'    => $on( 'disable_file_edit' ),
			// Notifications.
			'notify_email'         => is_email( $email ) ? $email : '',
			'notify_events'        => array_values( $events ),
			'weekly_digest'        => $on( 'weekly_digest' ),
			'log_retention_days'   => $int( 'log_retention_days', 1, 3650, 90 ),
		);
		$new_key = trim( (string) ( $p['ai_key'] ?? '' ) );
		if ( '' !== $new_key ) {
			$values['ai_key'] = NFP_LG_AI::encrypt( $new_key );
		} elseif ( ! empty( $p['ai_key_clear'] ) ) {
			$values['ai_key'] = '';
		}
		// phpcs:enable

		NFP_LG_Settings::update( $values );
		if ( $old_slug !== $slug ) {
			NFP_LG_Logger::log( 'settings_changed', __( 'Login address changed.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
			update_option( 'nfp_lg_show_slug_notice', 1, false );
		}
		if ( $old_freq !== $values['files_frequency'] . '|' . $values['files_enabled'] ) {
			NFP_LG_File_Monitor::schedule();
		}
		NFP_LG_Plugin::schedule();
		NFP_LG_Logger::log( 'settings_changed', __( 'Login Guard settings saved.', 'nfp-login-guard' ), NFP_LG_Logger::INFO );
		return true;
	}

	private static function clean_countries( $text ) {
		$codes = array_filter(
			array_map( 'trim', preg_split( '/[\s,]+/', sanitize_text_field( $text ) ) ),
			function ( $c ) {
				return (bool) preg_match( '/^[A-Za-z]{2}$/', $c );
			}
		);
		return strtoupper( implode( "\n", $codes ) );
	}

	private function export_settings() {
		$all = NFP_LG_Settings::all();
		foreach ( self::NO_EXPORT as $k ) {
			unset( $all[ $k ] );
		}
		$data = array(
			'plugin'   => 'nfp-login-guard',
			'version'  => NFP_LG_VERSION,
			'exported' => gmdate( 'c' ),
			'settings' => $all,
		);
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=nfp-login-guard-settings-' . sanitize_file_name( wp_parse_url( home_url(), PHP_URL_HOST ) ) . '.json' );
		echo wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/**
	 * @return true|WP_Error
	 */
	private function import_settings() {
		if ( empty( $_FILES['settings_file']['tmp_name'] ) || ! is_uploaded_file( $_FILES['settings_file']['tmp_name'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
			return new WP_Error( 'nfp_lg_import', __( 'No file uploaded.', 'nfp-login-guard' ) );
		}
		$data = json_decode( (string) file_get_contents( $_FILES['settings_file']['tmp_name'], false, null, 0, 262144 ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification, WordPress.WP.AlternativeFunctions
		if ( ! is_array( $data ) || 'nfp-login-guard' !== ( $data['plugin'] ?? '' ) || ! is_array( $data['settings'] ?? null ) ) {
			return new WP_Error( 'nfp_lg_import', __( 'This is not an NFP Login Guard settings file.', 'nfp-login-guard' ) );
		}
		$defaults = NFP_LG_Settings::defaults();
		$clean    = array();
		foreach ( $data['settings'] as $k => $v ) {
			if ( ! array_key_exists( $k, $defaults ) || in_array( $k, self::NO_EXPORT, true ) ) {
				continue;
			}
			// Keep the type of the default; anything else is dropped.
			if ( is_array( $defaults[ $k ] ) ) {
				if ( is_array( $v ) ) {
					$clean[ $k ] = 'waf_exceptions' === $k ? array_values( array_filter( $v, 'is_array' ) ) : array_values( array_map( 'sanitize_text_field', array_filter( $v, 'is_scalar' ) ) );
				}
			} elseif ( is_int( $defaults[ $k ] ) ) {
				$clean[ $k ] = (int) $v;
			} elseif ( is_scalar( $v ) ) {
				$clean[ $k ] = in_array( $k, array( 'ip_whitelist', 'waf_blacklist', 'waf_countries', 'files_exclude' ), true ) ? sanitize_textarea_field( (string) $v ) : sanitize_text_field( (string) $v );
			}
		}
		NFP_LG_Settings::update( $clean );
		NFP_LG_File_Monitor::schedule();
		/* translators: %d: count */
		NFP_LG_Logger::log( 'settings_imported', sprintf( __( 'Settings imported from a file (%d values).', 'nfp-login-guard' ), count( $clean ) ), NFP_LG_Logger::WARNING );
		return true;
	}

	/** What we already know about a file, given to the AI as context. */
	private static function ai_context( $file ) {
		$report = NFP_LG_File_Monitor::report();
		$sus    = NFP_LG_File_Monitor::suspect_files( $report );
		$labels = self::reason_labels();
		$ctx    = array(
			'flagged_because'  => isset( $sus[ $file ] ) ? ( $labels[ $sus[ $file ] ] ?? $sus[ $file ] ) : '',
			'patterns_matched' => (array) ( $report['heuristics'][ $file ] ?? array() ),
			'known_malware'    => (array) ( $report['signatures'][ $file ] ?? array() ),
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
	 * Small rendering helpers
	 * ------------------------------------------------------------------- */

	private static function action_url( $do, $args = array() ) {
		return wp_nonce_url( add_query_arg( array_merge( array( 'action' => 'nfp_lg', 'do' => $do ), $args ), admin_url( 'admin-post.php' ) ), 'nfp_lg_' . $do );
	}

	private static function btn( $label, $url, $class = '', $confirm = '' ) {
		$js = $confirm ? ' onclick="return confirm(\'' . esc_js( $confirm ) . '\')"' : '';
		return '<a class="nfp-btn ' . esc_attr( $class ) . '" href="' . esc_url( $url ) . '"' . $js . '>' . esc_html( $label ) . '</a>';
	}

	private static function time_ago( $ts ) {
		/* translators: %s: human time diff */
		return $ts ? sprintf( __( '%s ago', 'nfp-login-guard' ), human_time_diff( (int) $ts ) ) : '—';
	}

	private static function pct() {
		return is_rtl() ? '٪' : '%';
	}

	private static function num( $n ) {
		return number_format_i18n( (int) $n );
	}

	/** A switch row: real checkbox, styled. */
	private static function sw( $name, $title, $desc = '', $is_new = false ) {
		echo '<label class="nfp-sw-row"><span class="txt"><strong>' . esc_html( $title );
		if ( $is_new ) {
			echo ' <span class="nfp-tag new">' . esc_html__( 'New', 'nfp-login-guard' ) . '</span>';
		}
		echo '</strong>';
		if ( $desc ) {
			echo '<span class="muted small">' . esc_html( $desc ) . '</span>';
		}
		echo '</span><input type="checkbox" class="nfp-sw" name="' . esc_attr( $name ) . '" value="1" ' . checked( (bool) NFP_LG_Settings::get( $name ), true, false ) . '></label>';
	}

	private static function numin( $name, $min, $max ) {
		return '<input type="number" class="nfp-in n" name="' . esc_attr( $name ) . '" min="' . (int) $min . '" max="' . (int) $max . '" value="' . esc_attr( NFP_LG_Settings::get( $name ) ) . '" aria-label="' . esc_attr( $name ) . '">';
	}

	private static function textarea( $name, $label, $hint = '', $rows = 3 ) {
		echo '<label class="nfp-field">' . esc_html( $label ) . '<textarea name="' . esc_attr( $name ) . '" rows="' . (int) $rows . '">' . esc_textarea( (string) NFP_LG_Settings::get( $name ) ) . '</textarea>';
		if ( $hint ) {
			echo '<span class="hint">' . esc_html( $hint ) . '</span>';
		}
		echo '</label>';
	}

	private static function card_head( $title, $desc = '', $right = '' ) {
		echo '<div class="nfp-card-head"><div><h2>' . esc_html( $title ) . '</h2>';
		if ( $desc ) {
			echo '<p class="muted">' . esc_html( $desc ) . '</p>';
		}
		echo '</div>' . $right . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput -- $right is built from escaped parts.
	}

	private static function shield_svg( $extra = '<path d="M9 12l2 2 4-4"></path>' ) {
		return '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"></path>' . $extra . '</svg>';
	}

	/* ---------------------------------------------------------------------
	 * Security score and to-do list (shared by dashboard and header)
	 * ------------------------------------------------------------------- */

	/**
	 * @return array{score:int, items:array}
	 */
	public static function health() {
		$items  = array();
		$report = NFP_LG_File_Monitor::report();
		$sus    = $report ? NFP_LG_File_Monitor::suspect_files( $report ) : array();
		$sigs   = (array) ( $report['signatures'] ?? array() );
		$mode   = NFP_LG_Settings::get( 'waf_mode' );

		if ( $sigs ) {
			$first   = array_key_first( $sigs );
			$items[] = array( 'bad', sprintf( /* translators: %d: count */ _n( '%d file matches a known-malware signature', '%d files match known-malware signatures', count( $sigs ), 'nfp-login-guard' ), count( $sigs ) ), $first, __( 'Review', 'nfp-login-guard' ), self::url( 'scan' ) );
		} elseif ( $sus ) {
			$items[] = array( 'bad', sprintf( /* translators: %d: count */ _n( '%d suspicious file is waiting for your decision', '%d suspicious files are waiting for your decision', count( $sus ), 'nfp-login-guard' ), count( $sus ) ), array_key_first( $sus ), __( 'Review', 'nfp-login-guard' ), self::url( 'scan' ) );
		}
		if ( NFP_LG_Admin_Guard::pending() && NFP_LG_Admin_Guard::enforcing() ) {
			$items[] = array( 'bad', __( 'Existing administrators are waiting for review', 'nfp-login-guard' ), __( 'Approve the ones you know and block the rest.', 'nfp-login-guard' ), __( 'Review', 'nfp-login-guard' ), self::url( 'users' ) );
		}
		if ( ! in_array( get_option( 'default_role' ), array( 'subscriber', 'customer' ), true ) ) {
			/* translators: %s: role */
			$items[] = array( 'bad', sprintf( __( 'New users get the role "%s"', 'nfp-login-guard' ), get_option( 'default_role' ) ), __( 'It should normally be Subscriber (Settings > General).', 'nfp-login-guard' ), __( 'Open', 'nfp-login-guard' ), admin_url( 'options-general.php' ) );
		}
		if ( 'off' === $mode ) {
			$items[] = array( 'bad', __( 'The firewall is off', 'nfp-login-guard' ), __( 'Switch it to Learning, then Protect.', 'nfp-login-guard' ), __( 'Settings', 'nfp-login-guard' ), self::url( 'settings' ) . '#firewall' );
		} elseif ( 'learning' === $mode ) {
			$items[] = array( 'warn', __( 'The firewall is in learning mode', 'nfp-login-guard' ), __( 'Review its events, then switch to Protect.', 'nfp-login-guard' ), __( 'Review events', 'nfp-login-guard' ), self::url( 'firewall' ) );
		}
		if ( 'off' !== $mode && NFP_LG_Firewall::engine_mode() !== $mode ) {
			NFP_LG_Firewall::write_config();
			if ( NFP_LG_Firewall::engine_mode() !== $mode ) {
				$items[] = array( 'bad', __( 'The firewall cannot save its settings file', 'nfp-login-guard' ), __( 'The engine still runs with old settings. Make wp-content/nfp-lg-data/waf/ writable.', 'nfp-login-guard' ), __( 'Firewall', 'nfp-login-guard' ), self::url( 'firewall' ) );
			}
		}
		if ( 'off' !== $mode && ! NFP_LG_Firewall::prepend_active() ) {
			$items[] = array( 'warn', __( 'The firewall runs only inside the plugin', 'nfp-login-guard' ), __( 'Install the loader so it runs before WordPress.', 'nfp-login-guard' ), __( 'Install', 'nfp-login-guard' ), self::url( 'firewall' ) );
		}
		if ( ! NFP_LG_Signatures::available() ) {
			$items[] = array( 'warn', __( 'Malware signatures are not downloaded yet', 'nfp-login-guard' ), __( 'Without them the scan cannot recognise known malware.', 'nfp-login-guard' ), __( 'Update', 'nfp-login-guard' ), self::action_url( 'sig_update' ) );
		}
		if ( ! $report || ( time() - (int) $report['time'] ) > 3 * DAY_IN_SECONDS ) {
			$items[] = array( 'warn', __( 'No file scan in the last 3 days', 'nfp-login-guard' ), __( 'Check that WP-Cron runs on this site.', 'nfp-login-guard' ), __( 'Scan now', 'nfp-login-guard' ), self::action_url( 'scan_now' ) );
		}
		if ( ! NFP_LG_Login_URL::active() ) {
			$items[] = array( 'warn', __( 'wp-login.php is public', 'nfp-login-guard' ), __( 'Hide the login address.', 'nfp-login-guard' ), __( 'Settings', 'nfp-login-guard' ), self::url( 'settings' ) . '#login' );
		}
		if ( get_option( 'users_can_register' ) ) {
			$items[] = array( 'warn', __( 'Anyone can register on this site', 'nfp-login-guard' ), __( 'Turn it off unless you need it (Settings > General).', 'nfp-login-guard' ), __( 'Open', 'nfp-login-guard' ), admin_url( 'options-general.php' ) );
		}
		if ( ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ) {
			$items[] = array( 'info', __( 'The WordPress code editor is on', 'nfp-login-guard' ), __( 'Attackers with an admin account use it to plant backdoors.', 'nfp-login-guard' ), __( 'Turn off', 'nfp-login-guard' ), self::url( 'settings' ) . '#hardening' );
		}
		if ( ! NFP_LG_Settings::get( 'disable_xmlrpc' ) ) {
			$items[] = array( 'info', __( 'XML-RPC is open', 'nfp-login-guard' ), __( 'It allows hundreds of password guesses per request.', 'nfp-login-guard' ), __( 'Settings', 'nfp-login-guard' ), self::url( 'settings' ) . '#hardening' );
		}

		$weights = array( 'bad' => 15, 'warn' => 7, 'info' => 3 );
		$score   = 100;
		foreach ( $items as $it ) {
			$score -= $weights[ $it[0] ];
		}
		return array(
			'score' => max( 0, $score ),
			'items' => $items,
		);
	}

	/* ---------------------------------------------------------------------
	 * Page frame
	 * ------------------------------------------------------------------- */

	public function render() {
		if ( ! self::can_manage() ) {
			wp_die( esc_html__( 'Only approved administrators can open this page.', 'nfp-login-guard' ) );
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification
		$old = array( 'overview' => 'dashboard', 'files' => 'scan', 'login' => 'settings', 'admins' => 'users', 'hardening' => 'settings', 'notify' => 'settings' );
		$tab = $old[ $tab ] ?? $tab;
		if ( ! isset( self::tabs()[ $tab ] ) && 'view' !== $tab ) {
			$tab = 'dashboard';
		}

		$titles = array(
			'dashboard' => array( __( 'NFP Login Guard', 'nfp-login-guard' ), (string) wp_parse_url( home_url(), PHP_URL_HOST ) ),
			'scan'      => array( __( 'Scan & malware', 'nfp-login-guard' ), '' ),
			'firewall'  => array( __( 'Firewall', 'nfp-login-guard' ), '' ),
			'users'     => array( __( 'Users & login', 'nfp-login-guard' ), __( 'Administrators, lockouts and the login address', 'nfp-login-guard' ) ),
			'log'       => array( __( 'Logs', 'nfp-login-guard' ), __( 'Everything the plugin saw and did', 'nfp-login-guard' ) ),
			'settings'  => array( __( 'Settings', 'nfp-login-guard' ), __( 'All plugin settings on one page', 'nfp-login-guard' ) ),
			'view'      => array( __( 'File viewer', 'nfp-login-guard' ), '' ),
		);
		$report = NFP_LG_File_Monitor::report();
		if ( 'scan' === $tab ) {
			/* translators: 1: time ago, 2: seconds */
			$titles['scan'][1] = $report ? sprintf( __( 'Last scan: %1$s · %2$s s', 'nfp-login-guard' ), self::time_ago( $report['time'] ), number_format_i18n( (float) $report['duration'], 1 ) ) : __( 'No scan yet', 'nfp-login-guard' );
		}
		if ( 'firewall' === $tab ) {
			$titles['firewall'][1] = NFP_LG_Firewall::prepend_active() ? __( 'Runs before WordPress', 'nfp-login-guard' ) : __( 'Runs inside the plugin', 'nfp-login-guard' );
		}
		if ( 'dashboard' === $tab ) {
			/* translators: %s: version */
			$titles['dashboard'][1] = sprintf( __( 'Version %s', 'nfp-login-guard' ), NFP_LG_VERSION ) . ' · ' . $titles['dashboard'][1];
		}

		echo '<div class="wrap nfp-ui" dir="' . ( is_rtl() ? 'rtl' : 'ltr' ) . '">';
		echo '<h1 class="screen-reader-text">' . esc_html__( 'NFP Login Guard', 'nfp-login-guard' ) . '</h1>';

		// Header.
		echo '<header class="nfp-head"><div class="nfp-brand"><div class="nfp-logo">' . self::shield_svg() . '</div><div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<h2 style="font-size:22px">' . esc_html( $titles[ $tab ][0] ) . '</h2><div class="muted">' . esc_html( $titles[ $tab ][1] ) . '</div></div></div><div class="nfp-head-actions">';
		$this->header_actions( $tab );
		echo '</div></header>';

		// Nav.
		$alerts = count( NFP_LG_Notifier::panel_alerts() );
		$sus    = $report ? count( NFP_LG_File_Monitor::suspect_files( $report ) ) : 0;
		echo '<nav class="nfp-nav" aria-label="' . esc_attr__( 'Sections', 'nfp-login-guard' ) . '">';
		foreach ( self::tabs() as $key => $label ) {
			$active = $key === $tab || ( 'view' === $tab && 'scan' === $key );
			$count  = ( 'scan' === $key && $sus ) ? $sus : ( ( 'dashboard' === $key && $alerts ) ? $alerts : 0 );
			echo '<a class="' . ( $active ? 'on' : '' ) . '" href="' . esc_url( self::url( $key ) ) . '"' . ( $active ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . ( $count ? ' <span class="count">' . esc_html( self::num( $count ) ) . '</span>' : '' ) . '</a>';
		}
		echo '</nav><hr class="wp-header-end" style="display:none">';

		$this->render_message();
		call_user_func( array( $this, 'tab_' . $tab ) );
		echo '</div>';
	}

	private function header_actions( $tab ) {
		switch ( $tab ) {
			case 'dashboard':
				$mode = NFP_LG_Settings::get( 'waf_mode' );
				if ( 'protect' === $mode && NFP_LG_Firewall::prepend_active() ) {
					echo '<span class="nfp-pill ok"><span class="dot"></span>' . esc_html__( 'Protection active', 'nfp-login-guard' ) . '</span>';
				} elseif ( 'off' === $mode ) {
					echo '<span class="nfp-pill bad"><span class="dot"></span>' . esc_html__( 'Firewall off', 'nfp-login-guard' ) . '</span>';
				} else {
					echo '<span class="nfp-pill warn"><span class="dot"></span>' . esc_html__( 'Partly protected', 'nfp-login-guard' ) . '</span>';
				}
				echo self::btn( __( 'Scan now', 'nfp-login-guard' ), self::action_url( 'scan_now' ), 'p' ); // phpcs:ignore WordPress.Security.EscapeOutput
				break;
			case 'scan':
				echo self::btn( __( 'Update signatures', 'nfp-login-guard' ), self::action_url( 'sig_update' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				echo self::btn( __( 'Scan now', 'nfp-login-guard' ), self::action_url( 'scan_now' ), 'p' ); // phpcs:ignore WordPress.Security.EscapeOutput
				break;
			case 'firewall':
			case 'users':
				echo self::btn( __( 'Settings', 'nfp-login-guard' ), self::url( 'settings' ) . ( 'firewall' === $tab ? '#firewall' : '#login' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				break;
			case 'log':
				echo self::btn( __( 'Export CSV', 'nfp-login-guard' ), self::action_url( 'export_log' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				break;
			case 'settings':
				echo '<button type="submit" form="nfp-settings-form" class="nfp-btn p">' . esc_html__( 'Save all', 'nfp-login-guard' ) . '</button>';
				break;
		}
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
			'saved'         => array( 'success', __( 'Saved.', 'nfp-login-guard' ) ),
			'imported'      => array( 'success', __( 'Settings imported. Check them below and save once more if you change anything.', 'nfp-login-guard' ) ),
			'scanned'       => array( 'success', __( 'File scan finished.', 'nfp-login-guard' ) ),
			'baseline'      => array( 'success', __( 'Current files accepted as the new trusted baseline.', 'nfp-login-guard' ) ),
			'mail_ok'       => array( 'success', __( 'Test e-mail sent. Check your inbox (and spam folder).', 'nfp-login-guard' ) ),
			'mail_fail'     => array( 'error', __( 'WordPress could not send the e-mail. Configure SMTP on this site.', 'nfp-login-guard' ) ),
			'locked'        => array( 'error', __( 'The approved administrator list is fixed in wp-config.php (NFP_LG_ALLOWED_ADMINS). Change it there.', 'nfp-login-guard' ) ),
			'self'          => array( 'error', __( 'You cannot remove your own approval.', 'nfp-login-guard' ) ),
			'quarantined'   => array( 'success', __( 'File moved to quarantine.', 'nfp-login-guard' ) ),
			'trusted'       => array( 'success', __( 'File marked as trusted.', 'nfp-login-guard' ) ),
			'trusted_ai'    => array( 'success', __( 'Files marked as trusted. Each one is recorded in the security log.', 'nfp-login-guard' ) ),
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
		if ( 0 === strpos( $msg, 'bulk_' ) ) {
			$n    = absint( $_GET['nfp_n'] ?? 0 ); // phpcs:ignore WordPress.Security.NonceVerification
			$skip = absint( $_GET['nfp_s'] ?? 0 ); // phpcs:ignore WordPress.Security.NonceVerification
			$what = array(
				/* translators: %s: count */
				'bulk_trust'      => __( '%s files marked as trusted.', 'nfp-login-guard' ),
				/* translators: %s: count */
				'bulk_quarantine' => __( '%s files moved to quarantine.', 'nfp-login-guard' ),
				/* translators: %s: count */
				'bulk_ai'         => __( '%s files analysed by AI.', 'nfp-login-guard' ),
			);
			if ( isset( $what[ $msg ] ) ) {
				$text = sprintf( $what[ $msg ], self::num( $n ) );
				if ( $skip ) {
					/* translators: %s: count */
					$text .= ' ' . sprintf( __( '%s skipped (not applicable to these files, already analysed, or over the limit of 20 per run).', 'nfp-login-guard' ), self::num( $skip ) );
				}
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $text ) . '</p></div>';
			}
			return;
		}
		if ( isset( $map[ $msg ] ) ) {
			echo '<div class="notice notice-' . esc_attr( $map[ $msg ][0] ) . ' is-dismissible"><p>' . esc_html( $map[ $msg ][1] ) . '</p></div>';
		}
	}

	/* ---------------------------------------------------------------------
	 * Dashboard
	 * ------------------------------------------------------------------- */

	private function tab_dashboard() {
		NFP_LG_Firewall::import_log();
		$health   = self::health();
		$report   = NFP_LG_File_Monitor::report();
		$sus      = $report ? NFP_LG_File_Monitor::suspect_files( $report ) : array();
		$mode     = NFP_LG_Settings::get( 'waf_mode' );
		$lockouts = NFP_LG_Limit_Login::lockouts();
		$score    = $health['score'];
		$bad      = count( array_filter( $health['items'], function ( $i ) { return 'bad' === $i[0]; } ) );
		$todo     = count( $health['items'] );

		// Score + status cards.
		echo '<section class="nfp-row">';
		$dash = (int) round( 314 * $score / 100 );
		$ring = $score >= 80 ? '#5EEAB4' : ( $score >= 55 ? '#F5B85A' : '#F28B82' );
		echo '<div class="nfp-score" style="flex:1 1 300px"><svg width="120" height="120" viewBox="0 0 120 120" role="img" aria-label="' . esc_attr( sprintf( /* translators: %d: score */ __( 'Security score %d of 100', 'nfp-login-guard' ), $score ) ) . '"><circle cx="60" cy="60" r="50" fill="none" stroke="#2E3852" stroke-width="12"></circle><circle cx="60" cy="60" r="50" fill="none" stroke="' . esc_attr( $ring ) . '" stroke-width="12" stroke-linecap="round" stroke-dasharray="' . (int) $dash . ' 314" transform="rotate(-90 60 60)"></circle><text x="60" y="70" text-anchor="middle" fill="#fff" font-size="32" font-weight="800" font-family="NFP Vazirmatn, sans-serif">' . esc_html( self::num( $score ) ) . '</text></svg>';
		echo '<div style="display:flex;flex-direction:column;gap:6px"><div class="t1">' . esc_html__( 'Site security score', 'nfp-login-guard' ) . '</div><div class="t2">';
		if ( ! $todo ) {
			esc_html_e( 'Excellent, nothing to do', 'nfp-login-guard' );
		} elseif ( $bad ) {
			/* translators: %d: count */
			echo esc_html( sprintf( _n( '%d urgent item', '%d urgent items', $bad, 'nfp-login-guard' ), $bad ) );
		} else {
			/* translators: %d: count */
			echo esc_html( sprintf( _n( 'Good, %d item left', 'Good, %d items left', $todo, 'nfp-login-guard' ), $todo ) );
		}
		echo '</div><div class="t1">' . esc_html__( 'Each item below raises the score.', 'nfp-login-guard' ) . '</div></div></div>';

		echo '<div class="nfp-grid" style="flex:3 1 640px">';
		// Firewall.
		$fw_state = 'protect' === $mode ? ( NFP_LG_Firewall::prepend_active() ? 'ok' : 'warn' ) : ( 'learning' === $mode ? 'warn' : 'bad' );
		$fw_name  = array( 'off' => __( 'Off', 'nfp-login-guard' ), 'learning' => __( 'Learning mode', 'nfp-login-guard' ), 'protect' => __( 'Protecting', 'nfp-login-guard' ) );
		$stats    = get_option( NFP_LG_Firewall::STATS, array() );
		$week     = 0;
		for ( $i = 0; $i < 7; $i++ ) {
			$week += array_sum( (array) ( $stats[ gmdate( 'Y-m-d', time() - $i * DAY_IN_SECONDS ) ] ?? array() ) );
		}
		/* translators: %s: count */
		$this->stat( __( 'Firewall', 'nfp-login-guard' ), $fw_state, $fw_name[ $mode ] ?? $mode, ( NFP_LG_Firewall::prepend_active() ? __( 'Before WordPress', 'nfp-login-guard' ) : __( 'Inside the plugin', 'nfp-login-guard' ) ) . ' · ' . sprintf( __( '%s events this week', 'nfp-login-guard' ), self::num( $week ) ), __( 'Details', 'nfp-login-guard' ), self::url( 'firewall' ) );
		// Scan.
		if ( $report ) {
			/* translators: %s: count */
			$val = $sus ? sprintf( _n( '%s suspicious file', '%s suspicious files', count( $sus ), 'nfp-login-guard' ), self::num( count( $sus ) ) ) : __( 'Clean', 'nfp-login-guard' );
			/* translators: 1: time ago, 2: files */
			$sub = sprintf( __( '%1$s · %2$s files', 'nfp-login-guard' ), self::time_ago( $report['time'] ), self::num( $report['files_total'] ) );
		} else {
			$val = __( 'Not run yet', 'nfp-login-guard' );
			$sub = '';
		}
		$this->stat( __( 'Last scan', 'nfp-login-guard' ), $sus ? 'bad' : ( $report ? 'ok' : 'warn' ), $val, $sub, $sus ? __( 'Review', 'nfp-login-guard' ) : __( 'Open', 'nfp-login-guard' ), self::url( 'scan' ) );
		// Login.
		/* translators: %s: count */
		$this->stat( __( 'Login', 'nfp-login-guard' ), NFP_LG_Login_URL::active() ? 'ok' : 'warn', NFP_LG_Login_URL::active() ? __( 'Hidden address', 'nfp-login-guard' ) : __( 'Public address', 'nfp-login-guard' ), sprintf( __( '%s IPs locked out now', 'nfp-login-guard' ), self::num( count( $lockouts ) ) ), __( 'Details', 'nfp-login-guard' ), self::url( 'users' ) );
		// Admins.
		$pending = NFP_LG_Admin_Guard::pending();
		/* translators: %s: count */
		$this->stat( __( 'Administrators', 'nfp-login-guard' ), $pending ? 'bad' : ( NFP_LG_Admin_Guard::enforcing() ? 'ok' : 'warn' ), sprintf( __( '%s approved', 'nfp-login-guard' ), self::num( count( NFP_LG_Settings::allowed_admins() ) ) ), $pending ? sprintf( /* translators: %s: count */ __( '%s waiting for review', 'nfp-login-guard' ), self::num( count( $pending ) ) ) : ( NFP_LG_Admin_Guard::enforcing() ? __( 'Guard on', 'nfp-login-guard' ) : __( 'Guard off', 'nfp-login-guard' ) ), __( 'Manage', 'nfp-login-guard' ), self::url( 'users' ) );
		echo '</div></section>';

		// To-do + alerts.
		echo '<section class="nfp-row"><div class="nfp-card" style="flex:1 1 520px">';
		self::card_head( __( 'Recommended actions', 'nfp-login-guard' ) );
		if ( ! $health['items'] ) {
			echo '<p class="muted">' . esc_html__( 'Nothing to do. Well done.', 'nfp-login-guard' ) . '</p>';
		}
		foreach ( array_slice( $health['items'], 0, 6 ) as $it ) {
			echo '<div class="nfp-item ' . esc_attr( 'info' === $it[0] ? '' : $it[0] ) . '"><div class="txt"><strong>' . esc_html( $it[1] ) . '</strong><span class="muted small" style="word-break:break-all">' . esc_html( $it[2] ) . '</span></div>';
			echo self::btn( $it[3], $it[4], 'bad' === $it[0] ? 'p' : '' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div>';

		$alerts = NFP_LG_Notifier::panel_alerts();
		echo '<div class="nfp-card" style="flex:1 1 420px">';
		self::card_head( __( 'Recent alerts', 'nfp-login-guard' ), '', $alerts ? self::btn( __( 'Mark all as read', 'nfp-login-guard' ), self::action_url( 'clear_alerts' ), 'sm' ) : '' );
		if ( ! $alerts ) {
			echo '<p class="muted">' . esc_html__( 'No alerts.', 'nfp-login-guard' ) . '</p>';
		}
		$sev = array( 'admin_blocked' => 'bad', 'file_changes' => 'bad', 'critical_option' => 'bad', 'lockout' => 'warn', 'admin_new_ip' => 'warn', 'plugin_change' => 'warn' );
		echo '<div>';
		foreach ( array_slice( $alerts, 0, 6 ) as $a ) {
			echo '<div class="nfp-feed"><span class="nfp-dot ' . esc_attr( $sev[ $a['type'] ] ?? 'info' ) . '"></span><div style="flex:1"><div style="font-weight:600">' . esc_html( $a['subject'] ) . '</div><div class="muted small">' . esc_html( self::time_ago( $a['time'] ) ) . '</div></div></div>';
		}
		echo '</div><a href="' . esc_url( self::url( 'log' ) ) . '" class="small" style="font-weight:700">' . esc_html__( 'Open the security log', 'nfp-login-guard' ) . '</a></div></section>';

		// Chart + top rules.
		$days  = array();
		$rules = array();
		for ( $i = 6; $i >= 0; $i-- ) {
			$ts            = time() - $i * DAY_IN_SECONDS;
			$row           = (array) ( $stats[ gmdate( 'Y-m-d', $ts ) ] ?? array() );
			$days[]        = array( wp_date( 'D', $ts ), array_sum( $row ) );
			foreach ( $row as $rule => $n ) {
				$label           = self::rule_labels()[ $rule ] ?? $rule;
				$rules[ $label ] = ( $rules[ $label ] ?? 0 ) + $n;
			}
		}
		$max = max( 1, max( array_column( $days, 1 ) ) );
		echo '<section class="nfp-row"><div class="nfp-card" style="flex:1 1 520px">';
		/* translators: %s: total */
		self::card_head( __( 'Firewall events · 7 days', 'nfp-login-guard' ), '', '<span class="muted">' . esc_html( sprintf( __( 'Total %s', 'nfp-login-guard' ), self::num( array_sum( array_column( $days, 1 ) ) ) ) ) . '</span>' );
		echo '<div class="nfp-bars" role="img" aria-label="' . esc_attr__( 'Firewall events per day', 'nfp-login-guard' ) . '">';
		foreach ( $days as $d ) {
			$h = (int) round( 140 * $d[1] / $max );
			echo '<div class="b' . ( $d[1] === $max && $d[1] > 0 ? ' max' : '' ) . '"><span>' . esc_html( self::num( $d[1] ) ) . '</span><i style="height:' . (int) $h . 'px"></i></div>';
		}
		echo '</div><div class="nfp-bar-labels">';
		foreach ( $days as $d ) {
			echo '<span>' . esc_html( $d[0] ) . '</span>';
		}
		echo '</div></div>';
		if ( 'aiclean' === $filter && $ai_clean ) {
			echo '<div style="padding:12px 20px;background:var(--okbg,#ecfdf3);display:flex;gap:12px;align-items:center;flex-wrap:wrap"><span class="small" style="flex:1;min-width:260px">' . esc_html__( 'These files are only new or changed since the baseline, match no malware signature or pattern, and the AI judged them clean. AI can be fooled: skim the list before trusting. Each file is logged.', 'nfp-login-guard' ) . '</span>';
			/* translators: %s: count */
			echo self::btn( sprintf( __( 'Trust these %s files', 'nfp-login-guard' ), self::num( count( $ai_clean ) ) ), self::action_url( 'trust_ai' ), 'p sm', sprintf( __( 'Mark %s files as trusted on the AI\'s recommendation?', 'nfp-login-guard' ), self::num( count( $ai_clean ) ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput
			echo '</div>';
		}

		echo '<div class="nfp-card" style="flex:1 1 420px">';
		self::card_head( __( 'Most common attacks', 'nfp-login-guard' ) );
		arsort( $rules );
		$total = max( 1, array_sum( $rules ) );
		if ( ! $rules ) {
			echo '<p class="muted">' . esc_html__( 'Nothing yet.', 'nfp-login-guard' ) . '</p>';
		} else {
			echo '<table class="nfp-table"><thead><tr><th scope="col" style="width:60%">' . esc_html__( 'Rule', 'nfp-login-guard' ) . '</th><th scope="col" style="width:20%">' . esc_html__( 'Count', 'nfp-login-guard' ) . '</th><th scope="col" style="width:20%">' . esc_html__( 'Share', 'nfp-login-guard' ) . '</th></tr></thead><tbody>';
			foreach ( array_slice( $rules, 0, 6, true ) as $label => $n ) {
				echo '<tr><td>' . esc_html( $label ) . '</td><td style="font-weight:700">' . esc_html( self::num( $n ) ) . '</td><td class="muted">' . esc_html( self::num( round( 100 * $n / $total ) ) ) . self::pct() . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		echo '</div></section>';
	}

	private function stat( $label, $state, $value, $sub, $link_label, $link ) {
		echo '<div class="nfp-stat"><div class="lbl"><span>' . esc_html( $label ) . '</span><span class="nfp-dot ' . esc_attr( $state ) . '"></span></div><div class="val">' . esc_html( $value ) . '</div>';
		echo '<div class="muted small">' . esc_html( $sub ) . '</div><a href="' . esc_url( $link ) . '" class="small" style="font-weight:700;margin-top:auto">' . esc_html( $link_label ) . ' ' . ( is_rtl() ? '←' : '→' ) . '</a></div>';
	}

	private static function rule_labels() {
		static $cache = null;
		if ( null !== $cache ) {
			return $cache;
		}
		if ( ! class_exists( 'NFP_LG_WAF' ) ) {
			require_once NFP_LG_DIR . 'waf/engine.php';
		}
		$out = array(
			'ip_blocked'      => __( 'Blocked IP tried again', 'nfp-login-guard' ),
			'ip_blacklist'    => __( 'IP on the blocklist', 'nfp-login-guard' ),
			'rate_limit'      => __( 'Too many requests', 'nfp-login-guard' ),
			'country'         => __( 'Blocked country', 'nfp-login-guard' ),
			'upload_exec_php' => __( 'PHP run inside uploads', 'nfp-login-guard' ),
			'upload_exec'     => __( 'Upload of an executable file', 'nfp-login-guard' ),
			'upload_php_content' => __( 'Uploaded file contains PHP code', 'nfp-login-guard' ),
			'bot_generic'     => __( 'Script client', 'nfp-login-guard' ),
		);
		$groups = self::waf_group_labels();
		foreach ( NFP_LG_WAF::rules() as $id => $r ) {
			$out[ $id ] = $groups[ $r[0] ] ?? $r[3];
		}
		$cache = $out;
		return $out;
	}

	/* ---------------------------------------------------------------------
	 * Scan & malware
	 * ------------------------------------------------------------------- */

	private static function reason_labels() {
		return array(
			'signature'       => __( 'Known malware (signature)', 'nfp-login-guard' ),
			'uploads_code'    => __( 'Code in uploads', 'nfp-login-guard' ),
			'core_modified'   => __( 'Core file modified', 'nfp-login-guard' ),
			'core_unknown'    => __( 'Unknown file in core folders', 'nfp-login-guard' ),
			'plugin_modified' => __( 'Differs from official plugin', 'nfp-login-guard' ),
			'plugin_extra'    => __( 'Extra file in official plugin', 'nfp-login-guard' ),
			'pattern'         => __( 'Malware pattern (full scan)', 'nfp-login-guard' ),
			'added'           => __( 'New since baseline', 'nfp-login-guard' ),
			'modified'        => __( 'Changed since baseline', 'nfp-login-guard' ),
			'own_modified'    => __( 'Differs from this release', 'nfp-login-guard' ),
		);
	}

	private function tab_scan() {
		$r = NFP_LG_File_Monitor::report();
		if ( ! $r ) {
			echo '<div class="nfp-card"><h2>' . esc_html__( 'No scan yet', 'nfp-login-guard' ) . '</h2><p class="muted">' . esc_html__( 'Run the first scan now. On a big site it can take a minute.', 'nfp-login-guard' ) . '</p><div>' . self::btn( __( 'Scan now', 'nfp-login-guard' ), self::action_url( 'scan_now' ), 'p' ) . '</div></div>'; // phpcs:ignore WordPress.Security.EscapeOutput
			$this->render_quarantine();
			return;
		}
		$sus     = NFP_LG_File_Monitor::suspect_files( $r );
		$sigs    = (array) ( $r['signatures'] ?? array() );
		// Only files that still exist: quarantined or deleted ones are no longer a problem.
		$alive    = function ( $list ) {
			return array_values( array_filter( (array) $list, function ( $f ) { return (bool) NFP_LG_Utils::abs_path( $f ); } ) );
		};
		$core_mod = $alive( $r['core']['modified'] ?? array() );
		$core_unk = $alive( $r['core']['unknown'] ?? array() );
		$core_ok  = ! empty( $r['core']['checked'] ) && ! $core_mod && ! $core_unk && empty( $r['core']['missing'] );

		echo '<section class="nfp-grid">';
		echo '<div class="nfp-stat ' . ( $sigs ? 'bad' : '' ) . '"><div class="lbl">' . esc_html__( 'Known malware', 'nfp-login-guard' ) . '</div><div class="big" style="color:' . ( $sigs ? 'var(--bad)' : 'var(--ok)' ) . '">' . esc_html( self::num( count( $sigs ) ) ) . '</div></div>';
		echo '<div class="nfp-stat ' . ( count( $sus ) > count( $sigs ) ? 'warn' : '' ) . '"><div class="lbl">' . esc_html__( 'Suspicious', 'nfp-login-guard' ) . '</div><div class="big" style="color:' . ( count( $sus ) > count( $sigs ) ? 'var(--warn)' : 'var(--ok)' ) . '">' . esc_html( self::num( count( $sus ) - count( $sigs ) ) ) . '</div></div>';
		echo '<div class="nfp-stat"><div class="lbl">' . esc_html__( 'WordPress core', 'nfp-login-guard' ) . '</div><div class="big" style="color:' . ( $core_ok ? 'var(--ok)' : ( empty( $r['core']['checked'] ) ? 'var(--muted)' : 'var(--bad)' ) ) . '">' . esc_html( empty( $r['core']['checked'] ) ? __( 'Not checked', 'nfp-login-guard' ) : ( $core_ok ? __( 'Clean', 'nfp-login-guard' ) : __( 'Changed', 'nfp-login-guard' ) ) ) . '</div></div>';
		echo '<div class="nfp-stat"><div class="lbl">' . esc_html__( 'Files checked', 'nfp-login-guard' ) . '</div><div class="big">' . esc_html( self::num( $r['files_total'] ) ) . '</div></div>';
		echo '</section>';

		if ( ! empty( $r['sig_pending'] ) ) {
			/* translators: %d: files */
			echo '<div class="notice notice-info"><p>' . esc_html( sprintf( __( 'Signature check in progress: %d files left. It continues in the background every minute, or click "Scan now" to continue.', 'nfp-login-guard' ), $r['sig_pending'] ) ) . '</p></div>';
		}

		$this->render_suspects( $r );

		echo '<section class="nfp-row">';
		$this->render_quarantine();

		// Checks summary.
		echo '<div class="nfp-card">';
		self::card_head( __( 'Checks', 'nfp-login-guard' ) );
		$plugins  = (array) $r['plugins'];
		$verified = count( array_filter( $plugins, function ( $p ) { return 'ok' === $p['status']; } ) );
		$modified = array_keys( array_filter( $plugins, function ( $p ) { return 'modified' === $p['status']; } ) );
		$unver    = count( $plugins ) - $verified - count( $modified );
		$meta     = NFP_LG_Signatures::meta();
		$rows     = array(
			array( __( 'WordPress core vs. official checksums', 'nfp-login-guard' ), empty( $r['core']['checked'] ) ? array( 'muted', __( 'Not checked', 'nfp-login-guard' ) ) : ( $core_ok ? array( 'ok', __( 'Clean', 'nfp-login-guard' ) ) : array( 'bad', ( $core_mod || $core_unk ) ? self::num( count( $core_mod ) + count( $core_unk ) ) : sprintf( /* translators: %s: count */ __( '%s missing', 'nfp-login-guard' ), self::num( count( (array) $r['core']['missing'] ) ) ) ) ) ),
			/* translators: %d: count */
			array( sprintf( __( '%d plugins vs. wordpress.org', 'nfp-login-guard' ), $verified + count( $modified ) ), $modified ? array( 'bad', implode( ', ', $modified ) ) : array( 'ok', __( 'Clean', 'nfp-login-guard' ) ) ),
			/* translators: %d: count */
			array( sprintf( __( '%d premium or custom plugins', 'nfp-login-guard' ), $unver ), array( 'muted', __( 'Baseline only', 'nfp-login-guard' ) ) ),
			array( __( 'Code inside uploads', 'nfp-login-guard' ), $r['uploads_code'] ? array( 'bad', self::num( count( $r['uploads_code'] ) ) ) : array( 'ok', __( 'None', 'nfp-login-guard' ) ) ),
			/* translators: %s: count */
			array( ! empty( $meta['version'] ) ? sprintf( __( 'Malware signatures (%s)', 'nfp-login-guard' ), self::num( (int) $meta['md5'] + (int) $meta['hex'] ) ) : __( 'Malware signatures', 'nfp-login-guard' ), empty( $meta['version'] ) ? array( 'warn', __( 'Not downloaded', 'nfp-login-guard' ) ) : ( $sigs ? array( 'bad', self::num( count( $sigs ) ) ) : array( 'ok', __( 'Clean', 'nfp-login-guard' ) ) ) ),
		);
		$removed = (array) ( $r['removed_dirs'] ?? array() );
		$colors = array( 'ok' => 'var(--ok)', 'bad' => 'var(--bad)', 'warn' => 'var(--warn)', 'muted' => 'var(--muted)' );
		echo '<div>';
		foreach ( $rows as $row ) {
			echo '<div class="nfp-kv"><span>' . esc_html( $row[0] ) . '</span><strong style="color:' . esc_attr( $colors[ $row[1][0] ] ) . ';text-align:end">' . esc_html( $row[1][1] ) . '</strong></div>';
		}
		$core_missing = (array) ( $r['core']['missing'] ?? array() );
		$core_missing = array_values( array_filter( $core_missing, function ( $f ) { return ! file_exists( ABSPATH . $f ); } ) );
		if ( $core_missing ) {
			echo '<details class="nfp-kv" style="display:block"><summary style="cursor:pointer;display:flex;justify-content:space-between;gap:12px"><span>' . esc_html__( 'Core files missing', 'nfp-login-guard' ) . '</span><strong style="color:var(--bad)">' . esc_html( self::num( count( $core_missing ) ) ) . '</strong></summary><div style="padding-top:8px">';
			foreach ( array_slice( $core_missing, 0, 50 ) as $f ) {
				echo '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:3px 0"><code class="small">' . esc_html( $f ) . '</code>' . self::btn( __( 'Restore official', 'nfp-login-guard' ), self::action_url( 'restore_core', array( 'file' => $f ) ), 'sm' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
			}
			echo '</div></details>';
		}
		if ( $removed ) {
			/* translators: 1: folders, 2: files */
			echo '<details class="nfp-kv" style="display:block"><summary style="cursor:pointer;display:flex;justify-content:space-between;gap:12px"><span>' . esc_html__( 'Plugin/theme folders removed since baseline', 'nfp-login-guard' ) . '</span><strong style="color:var(--muted)">' . esc_html( sprintf( __( '%1$s folders · %2$s files', 'nfp-login-guard' ), self::num( count( $removed ) ), self::num( array_sum( $removed ) ) ) ) . '</strong></summary><div style="padding-top:8px">';
			foreach ( $removed as $dir => $cnt ) {
				/* translators: 1: folder, 2: count */
				echo '<div class="muted small ltr">' . esc_html( sprintf( __( '%1$s (%2$s files)', 'nfp-login-guard' ), $dir, self::num( $cnt ) ) ) . '</div>';
			}
			echo '<p class="muted small" style="margin-top:6px">' . esc_html__( 'If you removed them yourself, accept the current files as trusted to clear this list.', 'nfp-login-guard' ) . '</p></div></details>';
		}
		echo '</div>';
		$base = NFP_LG_File_Monitor::baseline_info();
		if ( $base ) {
			/* translators: 1: number of files, 2: date */
			echo '<p class="muted small">' . esc_html( sprintf( __( 'Trusted baseline: %1$s files, created %2$s.', 'nfp-login-guard' ), self::num( $base['count'] ), wp_date( 'Y-m-d H:i', $base['time'] ) ) ) . '</p>';
		}
		echo '<div class="nfp-actions">' . self::btn( __( 'Accept current files as trusted', 'nfp-login-guard' ), self::action_url( 'accept_baseline' ), 'sm', __( 'Accept all current files as trusted? Only do this after you have checked every change listed above.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
		echo '</div>';
		echo '<form method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="nfp-actions" style="align-items:center"><input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="sig_upload">';
		wp_nonce_field( 'nfp_lg_sig_upload' );
		echo '<span class="muted small">' . esc_html__( 'Host blocks outgoing connections? Upload maldet-sigpack.tgz:', 'nfp-login-guard' ) . '</span><input type="file" name="sigpack" accept=".tgz,.gz,application/gzip" style="max-width:220px"><button type="submit" class="nfp-btn sm">' . esc_html__( 'Upload', 'nfp-login-guard' ) . '</button></form>';
		echo '</div></section>';
	}

	private function render_suspects( array $r ) {
		$suspects = NFP_LG_File_Monitor::suspect_files( $r );
		$heur     = (array) ( $r['heuristics'] ?? array() );
		$sigs     = (array) ( $r['signatures'] ?? array() );
		$filter   = isset( $_GET['grp'] ) ? sanitize_key( $_GET['grp'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$groups   = array(
			''        => array( __( 'All', 'nfp-login-guard' ), array_keys( $suspects ) ),
			'malware' => array( __( 'Malware', 'nfp-login-guard' ), array_keys( array_filter( $suspects, function ( $v, $k ) use ( $sigs, $heur ) { return isset( $sigs[ $k ] ) || ! empty( $heur[ $k ] ); }, ARRAY_FILTER_USE_BOTH ) ) ),
			'official' => array( __( 'Core & plugins', 'nfp-login-guard' ), array_keys( array_filter( $suspects, function ( $v ) { return in_array( $v, array( 'core_modified', 'core_unknown', 'plugin_modified', 'plugin_extra' ), true ); } ) ) ),
			'changed' => array( __( 'Changed', 'nfp-login-guard' ), array_keys( array_filter( $suspects, function ( $v ) { return in_array( $v, array( 'added', 'modified' ), true ); } ) ) ),
		);
		$ai_clean = NFP_LG_File_Monitor::ai_trust_candidates( $r );
		if ( $ai_clean ) {
			/* translators: %s: percent */
			$groups['aiclean'] = array( sprintf( __( 'AI: clean ≥%s', 'nfp-login-guard' ), self::num( (int) round( NFP_LG_File_Monitor::AI_TRUST_MIN * 100 ) ) . self::pct() ), $ai_clean );
		}
		if ( ! isset( $groups[ $filter ] ) ) {
			$filter = '';
		}
		$show = array_intersect_key( $suspects, array_flip( $groups[ $filter ][1] ) );

		echo '<section class="nfp-card flush"><div class="nfp-card-head"><h2>' . esc_html__( 'Needs your decision', 'nfp-login-guard' ) . '</h2><div class="nfp-filters">';
		foreach ( $groups as $key => $g ) {
			echo '<a class="nfp-pill' . ( $key === $filter ? '" style="background:var(--ink);color:#fff' : '' ) . '" href="' . esc_url( self::url( 'scan', $key ? array( 'grp' => $key ) : array() ) ) . '">' . esc_html( $g[0] ) . ' (' . esc_html( self::num( count( $g[1] ) ) ) . ')</a>';
		}
		if ( NFP_LG_AI::enabled() && $suspects ) {
			echo self::btn( __( 'Analyse with AI (10)', 'nfp-login-guard' ), self::action_url( 'ai_all' ), 'sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div></div>';

		if ( ! $show ) {
			echo '<p class="muted" style="padding:0 20px 20px">' . esc_html__( 'Nothing suspicious.', 'nfp-login-guard' ) . '</p></section>';
			return;
		}

		$order = array_flip( array_keys( self::reason_labels() ) );
		uksort(
			$show,
			function ( $a, $b ) use ( $show, $heur, $sigs, $order ) {
				$wa = isset( $sigs[ $a ] ) ? 0 : ( empty( $heur[ $a ] ) ? 2 : 1 );
				$wb = isset( $sigs[ $b ] ) ? 0 : ( empty( $heur[ $b ] ) ? 2 : 1 );
				if ( $wa !== $wb ) {
					return $wa - $wb;
				}
				return ( ( $order[ $show[ $a ] ] ?? 99 ) - ( $order[ $show[ $b ] ] ?? 99 ) ) ?: strcmp( $a, $b );
			}
		);

		$labels = self::reason_labels();
		$vnames = array( 'malicious' => __( 'Malicious', 'nfp-login-guard' ), 'suspicious' => __( 'Suspicious', 'nfp-login-guard' ), 'clean' => __( 'Clean', 'nfp-login-guard' ) );
		$vcols  = array( 'malicious' => 'var(--bad)', 'suspicious' => 'var(--warn)', 'clean' => 'var(--ok)' );
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="nfp-bulk"><input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="bulk"><input type="hidden" name="grp" value="' . esc_attr( $filter ) . '">';
		wp_nonce_field( 'nfp_lg_bulk' );
		echo '<div class="nfp-bulkbar" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:10px 20px;border-bottom:1px solid var(--line)">';
		echo '<label class="small" style="display:flex;gap:6px;align-items:center;font-weight:700"><input type="checkbox" id="nfp-bulk-all"> ' . esc_html__( 'Select all', 'nfp-login-guard' ) . '</label>';
		echo '<span class="muted small" id="nfp-bulk-count"></span><span style="flex:1"></span>';
		echo '<select name="bulk_op" required><option value="">' . esc_html__( 'Bulk action…', 'nfp-login-guard' ) . '</option><option value="trust">' . esc_html__( 'Trust', 'nfp-login-guard' ) . '</option>';
		if ( NFP_LG_AI::enabled() ) {
			echo '<option value="ai">' . esc_html__( 'Analyse with AI', 'nfp-login-guard' ) . '</option>';
		}
		echo '<option value="quarantine">' . esc_html__( 'Quarantine', 'nfp-login-guard' ) . '</option></select>';
		echo '<button type="submit" class="nfp-btn sm p" data-confirm="' . esc_attr__( 'Apply this action to the selected files?', 'nfp-login-guard' ) . '">' . esc_html__( 'Apply', 'nfp-login-guard' ) . '</button></div>';
		echo '<div class="nfp-scroll"><table class="nfp-table"><thead><tr><th scope="col" style="width:32px"><span class="screen-reader-text">' . esc_html__( 'Select', 'nfp-login-guard' ) . '</span></th><th scope="col" style="width:36%">' . esc_html__( 'File', 'nfp-login-guard' ) . '</th><th scope="col" style="width:22%">' . esc_html__( 'Why', 'nfp-login-guard' ) . '</th><th scope="col" style="width:24%">' . esc_html__( 'AI verdict', 'nfp-login-guard' ) . '</th><th scope="col" style="width:18%">' . esc_html__( 'Action', 'nfp-login-guard' ) . '</th></tr></thead><tbody>';
		$n = 0;
		foreach ( $show as $rel => $reason ) {
			if ( ++$n > 300 ) {
				/* translators: %d: count */
				echo '<tr><td colspan="5">' . esc_html( sprintf( __( '… and %d more. Fix the ones above first, then scan again.', 'nfp-login-guard' ), count( $show ) - 300 ) ) . '</td></tr>';
				break;
			}
			$abs       = NFP_LG_Utils::abs_path( $rel );
			$protected = $abs && NFP_LG_Utils::is_protected_file( $abs );
			echo '<tr><td>' . ( $protected ? '' : '<input type="checkbox" class="nfp-bulk-cb" name="files[]" value="' . esc_attr( $rel ) . '" aria-label="' . esc_attr( $rel ) . '">' ) . '</td><td><div style="display:flex;flex-direction:column;gap:3px"><code>' . esc_html( $rel ) . '</code><span class="muted small">';
			if ( $abs ) {
				echo esc_html( size_format( filesize( $abs ) ) . ' · ' . wp_date( 'Y-m-d H:i', filemtime( $abs ) ) );
			} else {
				esc_html_e( 'gone', 'nfp-login-guard' );
			}
			echo '</span></div></td><td>';
			foreach ( (array) ( $sigs[ $rel ] ?? array() ) as $s ) {
				echo '<span class="nfp-tag solid ltr">' . esc_html( $s ) . '</span>';
			}
			foreach ( (array) ( $heur[ $rel ] ?? array() ) as $h ) {
				echo '<span class="nfp-tag bad ltr">' . esc_html( $h ) . '</span>';
			}
			if ( ! isset( $sigs[ $rel ] ) ) {
				echo '<span class="nfp-tag warn">' . esc_html( $labels[ $reason ] ?? $reason ) . '</span>';
			}
			echo '</td><td>';
			$ai = $abs ? NFP_LG_AI::result_for( $rel ) : null;
			if ( $ai ) {
				echo '<div style="display:flex;flex-direction:column;gap:3px"><strong style="color:' . esc_attr( $vcols[ $ai['verdict'] ] ) . '">' . esc_html( $vnames[ $ai['verdict'] ] . ' · ' . self::num( round( $ai['confidence'] * 100 ) ) . self::pct() ) . '</strong><span class="small">' . esc_html( $ai['summary'] ) . '</span>';
				if ( 'clean' === $ai['verdict'] && ( ! empty( $heur[ $rel ] ) || isset( $sigs[ $rel ] ) ) ) {
					echo '<span class="small" style="color:var(--bad)">' . esc_html__( 'Warning: the AI says clean but malware patterns matched. Check the code yourself; malware can try to fool AI.', 'nfp-login-guard' ) . '</span>';
				}
				echo '</div>';
			} else {
				echo '<span class="muted">' . esc_html__( 'Not analysed', 'nfp-login-guard' ) . '</span>';
			}
			echo '</td><td><div class="nfp-actions">';
			if ( $protected ) {
				echo '<span class="muted small">' . esc_html__( 'This plugin\'s own file: if it changed without an update, reinstall the plugin.', 'nfp-login-guard' ) . '</span>';
			} elseif ( $abs ) {
				if ( 'core_modified' === $reason ) {
					echo self::btn( __( 'Restore official', 'nfp-login-guard' ), self::action_url( 'restore_core', array( 'file' => $rel ) ), 'p sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
				} else {
					echo self::btn( __( 'Quarantine', 'nfp-login-guard' ), self::action_url( 'quarantine', array( 'file' => $rel ) ), 'd sm', __( 'Move this file to quarantine? You can restore it later.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
				echo self::btn( __( 'View', 'nfp-login-guard' ), self::url( 'view', array( 'file' => $rel ) ), 'sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
				if ( in_array( $reason, array( 'added', 'modified' ), true ) && empty( $heur[ $rel ] ) ) {
					echo self::btn( __( 'Trust', 'nfp-login-guard' ), self::action_url( 'trust_file', array( 'file' => $rel ) ), 'sm', __( 'Mark this file as trusted? It will not be reported again unless it changes.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
				if ( NFP_LG_AI::enabled() && ! $ai ) {
					echo self::btn( __( 'Analyse', 'nfp-login-guard' ), self::action_url( 'ai_file', array( 'file' => $rel ) ), 'sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
			}
			echo '</div></td></tr>';
		}
		echo '</tbody></table></div></form>';
		?>
		<script>
		(function(){
			var f=document.getElementById('nfp-bulk'); if(!f){return;}
			var all=document.getElementById('nfp-bulk-all'), cnt=document.getElementById('nfp-bulk-count');
			var boxes=function(){return f.querySelectorAll('.nfp-bulk-cb');};
			var upd=function(){var n=f.querySelectorAll('.nfp-bulk-cb:checked').length; cnt.textContent=n?(<?php echo wp_json_encode( __( '%s selected', 'nfp-login-guard' ) ); ?>).replace('%s',n.toLocaleString(document.documentElement.lang||undefined)):'';};
			all.addEventListener('change',function(){boxes().forEach(function(b){b.checked=all.checked;});upd();});
			f.addEventListener('change',function(e){if(e.target.classList.contains('nfp-bulk-cb')){upd();}});
			f.addEventListener('submit',function(e){
				if(!f.querySelectorAll('.nfp-bulk-cb:checked').length){e.preventDefault();return;}
				var b=f.querySelector('[data-confirm]'); if(b&&!window.confirm(b.getAttribute('data-confirm'))){e.preventDefault();}
			});
		})();
		</script>
		<?php
		echo '</section>';
	}

	private function render_quarantine() {
		$items = NFP_LG_Quarantine::items();
		echo '<div class="nfp-card">';
		/* translators: %s: count */
		self::card_head( __( 'Quarantine', 'nfp-login-guard' ), '', '<span class="muted">' . esc_html( sprintf( __( '%s files', 'nfp-login-guard' ), self::num( count( $items ) ) ) ) . '</span>' );
		if ( ! $items ) {
			echo '<p class="muted">' . esc_html__( 'Empty.', 'nfp-login-guard' ) . '</p>';
		}
		foreach ( array_reverse( $items, true ) as $id => $it ) {
			echo '<div class="nfp-item"><div class="txt"><code>' . esc_html( $it['path'] ) . '</code><span class="muted small">' . esc_html( self::time_ago( $it['time'] ) . ' · ' . size_format( $it['size'] ) ) . '</span></div><div class="nfp-actions">';
			echo self::btn( __( 'View', 'nfp-login-guard' ), self::url( 'view', array( 'q' => $id ) ), 'sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
			echo self::btn( __( 'Restore', 'nfp-login-guard' ), self::action_url( 'q_restore', array( 'id' => $id ) ), 'sm', __( 'Put this file back where it was? If it is malware, the site is infected again.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
			echo self::btn( __( 'Delete', 'nfp-login-guard' ), self::action_url( 'q_delete', array( 'id' => $id ) ), 'd sm', __( 'Delete this file permanently?', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
			echo '</div></div>';
		}
		echo '</div>';
	}

	/* File viewer ------------------------------------------------------------ */

	private function tab_view() {
		// phpcs:disable WordPress.Security.NonceVerification
		$rel = isset( $_GET['file'] ) ? sanitize_text_field( wp_unslash( $_GET['file'] ) ) : '';
		$qid = isset( $_GET['q'] ) ? sanitize_file_name( wp_unslash( $_GET['q'] ) ) : '';
		// phpcs:enable
		echo '<div><a class="nfp-btn sm" href="' . esc_url( self::url( 'scan' ) ) . '">' . esc_html__( 'Back to the scan', 'nfp-login-guard' ) . '</a></div>';
		echo '<div class="nfp-card">';

		if ( $qid ) {
			$items = NFP_LG_Quarantine::items();
			if ( ! isset( $items[ $qid ] ) ) {
				echo '<p>' . esc_html__( 'Quarantine item not found.', 'nfp-login-guard' ) . '</p></div>';
				return;
			}
			$title = $items[ $qid ]['path'];
			$code  = NFP_LG_Quarantine::content( $qid );
			$kind  = NFP_LG_Heuristics::kind( $title );
			$abs   = '';
			echo '<div class="nfp-card-head"><code style="font-size:15px;font-weight:700">' . esc_html( $title ) . '</code><span class="nfp-pill warn">' . esc_html__( 'in quarantine', 'nfp-login-guard' ) . '</span></div>';
		} else {
			$abs = NFP_LG_Utils::abs_path( $rel );
			if ( ! $abs ) {
				echo '<p>' . esc_html__( 'File not found or outside the WordPress folder.', 'nfp-login-guard' ) . '</p></div>';
				return;
			}
			if ( NFP_LG_Utils::is_protected_file( $abs ) ) {
				echo '<p>' . esc_html__( 'This file is protected and is not shown here.', 'nfp-login-guard' ) . '</p></div>';
				return;
			}
			$title = NFP_LG_File_Monitor::rel( $abs );
			$code  = (string) file_get_contents( $abs, false, null, 0, 512000 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			$kind  = NFP_LG_Heuristics::kind( $abs );
			$right = '<div class="nfp-actions">';
			if ( NFP_LG_AI::enabled() ) {
				$right .= self::btn( __( 'Analyse with AI', 'nfp-login-guard' ), self::action_url( 'ai_file', array( 'file' => $title, 'back' => 'view' ) ), 'sm' );
			}
			$right .= self::btn( __( 'Quarantine', 'nfp-login-guard' ), self::action_url( 'quarantine', array( 'file' => $title ) ), 'd sm', __( 'Move this file to quarantine? You can restore it later.', 'nfp-login-guard' ) ) . '</div>';
			echo '<div class="nfp-card-head"><div><code style="font-size:15px;font-weight:700">' . esc_html( $title ) . '</code>';
			/* translators: 1: size, 2: date, 3: md5 */
			echo '<div class="muted small ltr">' . esc_html( sprintf( __( 'Size %1$s · modified %2$s · md5 %3$s', 'nfp-login-guard' ), size_format( filesize( $abs ) ), wp_date( 'Y-m-d H:i', filemtime( $abs ) ), md5_file( $abs ) ) ) . '</div></div>' . $right . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput

			$report = NFP_LG_File_Monitor::report();
			$sigs   = (array) ( $report['signatures'][ $title ] ?? array() );
			$hits   = NFP_LG_Heuristics::scan_file( $abs );
			if ( $sigs || $hits ) {
				echo '<div class="nfp-item bad"><div class="txt"><strong>' . esc_html__( 'Malware patterns found:', 'nfp-login-guard' ) . '</strong><span class="ltr small">' . esc_html( implode( ', ', array_merge( $sigs, $hits ) ) ) . '</span><span class="muted small">' . esc_html__( '(matching lines are highlighted)', 'nfp-login-guard' ) . '</span></div></div>';
			}
			$ai = NFP_LG_AI::result_for( $rel );
			if ( $ai ) {
				echo '<div class="nfp-item"><div class="txt"><strong>' . esc_html__( 'AI verdict:', 'nfp-login-guard' ) . ' ' . esc_html( $ai['verdict'] ) . ' · ' . esc_html( self::num( round( $ai['confidence'] * 100 ) ) . self::pct() ) . '</strong><span>' . esc_html( $ai['summary'] ) . '</span>';
				foreach ( (array) $ai['behaviors'] as $b ) {
					echo '<span class="small">• ' . esc_html( $b ) . '</span>';
				}
				if ( $ai['injected_snippet'] ) {
					echo '<span class="small">' . esc_html__( 'Injected code starts with:', 'nfp-login-guard' ) . ' <code>' . esc_html( $ai['injected_snippet'] ) . '</code></span>';
				}
				echo '<span class="muted small">' . esc_html( $ai['model'] . ' · ' . wp_date( 'Y-m-d H:i', $ai['time'] ) ) . '</span></div></div>';
			}
		}

		if ( ! seems_utf8( $code ) ) {
			$code = wp_check_invalid_utf8( $code, true );
		}
		$marked = NFP_LG_Heuristics::matching_lines( $code, $kind );
		echo '<div class="nfp-viewer">';
		foreach ( explode( "\n", $code ) as $i => $line ) {
			$out = strlen( $line ) > 2000 ? substr( $line, 0, 2000 ) . ' … [' . ( strlen( $line ) - 2000 ) . ']' : $line;
			echo '<div' . ( isset( $marked[ $i + 1 ] ) ? ' class="hit"' : '' ) . '><span>' . (int) ( $i + 1 ) . '</span>' . esc_html( $out ) . '</div>';
		}
		echo '</div>';
		if ( strlen( $code ) >= 512000 ) {
			echo '<p class="muted small">' . esc_html__( 'Only the first 500 KB are shown.', 'nfp-login-guard' ) . '</p>';
		}
		echo '</div>';
	}

	/* ---------------------------------------------------------------------
	 * Firewall (status, events; settings live on the Settings page)
	 * ------------------------------------------------------------------- */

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
		$names   = array(
			'off'      => __( 'Off', 'nfp-login-guard' ),
			'learning' => __( 'Learning · log only', 'nfp-login-guard' ),
			'protect'  => __( 'Protect · block', 'nfp-login-guard' ),
		);

		echo '<section class="nfp-row">';
		// Mode switch.
		echo '<div class="nfp-card">';
		$mode_desc = array(
			'off'      => __( 'The firewall does nothing. Switch to Learning to start.', 'nfp-login-guard' ),
			'learning' => __( 'Run the site normally for a few days, allow anything legitimate below, then switch to Protect.', 'nfp-login-guard' ),
			'protect'  => __( 'Attacks are blocked and repeat attackers are locked out automatically.', 'nfp-login-guard' ),
		);
		self::card_head( __( 'Mode', 'nfp-login-guard' ), $mode_desc[ $mode ] ?? '' );
		echo '<div class="nfp-seg" role="group" aria-label="' . esc_attr__( 'Firewall mode', 'nfp-login-guard' ) . '">';
		foreach ( $names as $k => $l ) {
			if ( $k === $mode ) {
				echo '<span style="flex:1;text-align:center;padding:9px;border-radius:9px;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.08);font-weight:700;color:' . ( 'protect' === $k ? 'var(--ok)' : ( 'learning' === $k ? 'var(--warn)' : 'var(--bad)' ) ) . '">' . esc_html( $l ) . '</span>';
			} else {
				echo '<a style="flex:1;text-align:center;padding:9px;border-radius:9px;color:var(--muted)" href="' . esc_url( self::action_url( 'waf_mode', array( 'mode' => $k ) ) ) . '">' . esc_html( $l ) . '</a>';
			}
		}
		echo '</div></div>';

		// Loader.
		echo '<div class="nfp-card">';
		$pill = 'prepend' === $running ? '<span class="nfp-pill ok"><span class="dot"></span>' . esc_html__( 'Loader active', 'nfp-login-guard' ) . '</span>' : '<span class="nfp-pill warn"><span class="dot"></span>' . esc_html__( 'Inside the plugin only', 'nfp-login-guard' ) . '</span>';
		self::card_head( __( 'Runs', 'nfp-login-guard' ), 'prepend' === $running ? __( 'Before WordPress (auto_prepend_file) — full protection', 'nfp-login-guard' ) : __( 'Inside the plugin only — attacks that go straight to a vulnerable plugin file are not seen. Install the loader below.', 'nfp-login-guard' ), $pill );
		if ( 'prepend' !== $running && NFP_LG_Settings::get( 'waf_installed' ) && time() - (int) NFP_LG_Settings::get( 'waf_installed' ) < 900 ) {
			echo '<p class="muted small">' . esc_html__( 'The loader was installed a moment ago. PHP caches .user.ini for up to 5 minutes; reload this page later.', 'nfp-login-guard' ) . '</p>';
		}
		$chain = NFP_LG_Firewall::previous_prepend();
		echo '<div class="nfp-kv"><span>' . esc_html__( 'Server', 'nfp-login-guard' ) . '</span><code>' . esc_html( PHP_SAPI . ' → ' . ( 'apache' === $kind || 'litespeed' === $kind ? '.htaccess' . ( 'litespeed' === $kind ? ' + .user.ini' : '' ) : '.user.ini' ) ) . '</code></div>';
		if ( $chain ) {
			echo '<div class="nfp-kv"><span>' . esc_html__( 'Chained firewall', 'nfp-login-guard' ) . '</span><code>' . esc_html( basename( $chain ) ) . '</code></div>';
		}
		echo '<div class="nfp-actions">';
		if ( 'prepend' !== $running ) {
			echo self::btn( __( 'Install the firewall loader', 'nfp-login-guard' ), self::action_url( 'waf_install' ), 'p' ); // phpcs:ignore WordPress.Security.EscapeOutput
		}
		if ( NFP_LG_Settings::get( 'waf_installed' ) || 'prepend' === $running ) {
			echo self::btn( __( 'Remove the loader', 'nfp-login-guard' ), self::action_url( 'waf_uninstall' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div><details><summary class="muted small">' . esc_html__( 'Manual setup (nginx, php.ini)', 'nfp-login-guard' ) . '</summary><p class="muted small">' . esc_html__( 'If automatic setup does not work on your host (e.g. nginx without .user.ini), add this line to php.ini or your host\'s PHP settings:', 'nfp-login-guard' ) . '</p><pre class="nfp-code">' . esc_html( NFP_LG_Firewall::manual_line() ) . '</pre></details>';
		echo '</div></section>';

		// Events.
		$a    = NFP_LG_Logger::query( array( 'per_page' => 60, 'event' => 'waf_blocked' ) );
		$b    = NFP_LG_Logger::query( array( 'per_page' => 60, 'event' => 'waf_logged' ) );
		$rows = array_merge( $a['rows'], $b['rows'] );
		usort( $rows, function ( $x, $y ) { return $y->id <=> $x->id; } );
		$rows = array_slice( $rows, 0, 60 );
		echo '<section class="nfp-card flush"><div class="nfp-card-head"><h2>' . esc_html__( 'Recent firewall events', 'nfp-login-guard' ) . '</h2><span class="muted small">' . esc_html__( '"Allow" makes an exception for that rule, address and field only.', 'nfp-login-guard' ) . '</span></div>';
		if ( ! $rows ) {
			echo '<p class="muted" style="padding:0 20px 20px">' . esc_html__( 'Nothing yet.', 'nfp-login-guard' ) . '</p>';
		} else {
			$labels = self::rule_labels();
			echo '<div class="nfp-scroll"><table class="nfp-table"><thead><tr><th scope="col" style="width:13%">' . esc_html__( 'Time', 'nfp-login-guard' ) . '</th><th scope="col" style="width:12%">IP</th><th scope="col" style="width:25%">' . esc_html__( 'Rule', 'nfp-login-guard' ) . '</th><th scope="col" style="width:40%">' . esc_html__( 'Request', 'nfp-login-guard' ) . '</th><th scope="col" style="width:10%"><br></th></tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$e    = json_decode( (string) $row->context, true );
				$e    = is_array( $e ) ? $e : array();
				$path = (string) wp_parse_url( (string) ( $e['uri'] ?? '/' ), PHP_URL_PATH );
				$blk  = 'waf_blocked' === $row->event;
				echo '<tr><td>' . esc_html( wp_date( 'm-d H:i', strtotime( $row->created_gmt . ' UTC' ) ) ) . '<br><span class="nfp-tag ' . ( $blk ? 'bad' : 'warn' ) . '">' . esc_html( $blk ? __( 'blocked', 'nfp-login-guard' ) : __( 'would block', 'nfp-login-guard' ) ) . '</span></td>';
				echo '<td><code>' . esc_html( $row->ip ) . '</code></td>';
				echo '<td><strong>' . esc_html( $labels[ $e['rule'] ?? '' ] ?? ( $e['label'] ?? '' ) ) . '</strong><br><span class="muted small ltr">' . esc_html( ( $e['rule'] ?? '' ) . ( ! empty( $e['param'] ) ? ' · ' . $e['param'] : '' ) ) . '</span></td>';
				echo '<td><code>' . esc_html( ( $e['method'] ?? '' ) . ' ' . ( $e['uri'] ?? '' ) ) . '</code><br><span class="muted small ltr" style="word-break:break-all">' . esc_html( $e['match'] ?? '' ) . '</span></td><td>';
				if ( ! empty( $e['rule'] ) && ! in_array( $e['rule'], array( 'ip_blocked', 'ip_blacklist', 'rate_limit', 'country' ), true ) ) {
					echo self::btn( __( 'Allow', 'nfp-login-guard' ), self::action_url( 'waf_allow', array( 'rule' => $e['rule'], 'path' => $path, 'param' => $e['param'] ?? '' ) ), 'sm', __( 'Allow this rule on this address (for this field only)? Only do this for requests you recognise as your own.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
				echo '</td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';

		echo '<section class="nfp-row">';
		$blocks = NFP_LG_Firewall::blocks();
		echo '<div class="nfp-card">';
		/* translators: %s: count */
		self::card_head( __( 'Blocked IPs', 'nfp-login-guard' ), '', '<span class="muted">' . esc_html( self::num( count( $blocks ) ) ) . '</span>' );
		if ( ! $blocks ) {
			echo '<p class="muted">' . esc_html__( 'Nobody.', 'nfp-login-guard' ) . '</p>';
		}
		foreach ( $blocks as $ip => $bl ) {
			/* translators: 1: reason, 2: date */
			echo '<div class="nfp-item"><div class="txt"><code>' . esc_html( $ip ) . '</code><span class="muted small">' . esc_html( sprintf( __( '%1$s · until %2$s', 'nfp-login-guard' ), $bl['reason'], wp_date( 'm-d H:i', $bl['until'] ) ) ) . '</span></div>' . self::btn( __( 'Unblock', 'nfp-login-guard' ), self::action_url( 'waf_unblock', array( 'ip' => $ip ) ), 'sm' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div>';

		$ex = (array) NFP_LG_Settings::get( 'waf_exceptions' );
		echo '<div class="nfp-card">';
		self::card_head( __( 'Exceptions', 'nfp-login-guard' ), '', '<span class="muted">' . esc_html( self::num( count( $ex ) ) ) . '</span>' );
		if ( ! $ex ) {
			echo '<p class="muted">' . esc_html__( 'None.', 'nfp-login-guard' ) . '</p>';
		}
		foreach ( $ex as $i => $x ) {
			echo '<div class="nfp-item"><div class="txt"><code>' . esc_html( $x['rule'] . ' @ ' . $x['path'] ) . '</code><span class="muted small ltr">' . esc_html( ! empty( $x['param'] ) ? $x['param'] : '*' ) . '</span></div>' . self::btn( __( 'Remove', 'nfp-login-guard' ), self::action_url( 'waf_exception_remove', array( 'i' => $i ) ), 'sm' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div></section>';
	}

	/* ---------------------------------------------------------------------
	 * Users & login
	 * ------------------------------------------------------------------- */

	private function tab_users() {
		$allowed = NFP_LG_Settings::allowed_admins();
		$pending = NFP_LG_Admin_Guard::pending();
		$locked  = NFP_LG_Settings::allowed_admins_locked();

		$users = array();
		foreach ( NFP_LG_Admin_Guard::privileged_users() as $u ) {
			$users[ $u->ID ] = $u;
		}
		foreach ( get_users( array( 'meta_key' => NFP_LG_Admin_Guard::DEMOTED_META ) ) as $u ) { // phpcs:ignore WordPress.DB.SlowDBQuery
			$users[ $u->ID ] = $u;
		}
		foreach ( $allowed as $id ) {
			if ( ! isset( $users[ $id ] ) && ( $u = get_userdata( $id ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition
				$users[ $id ] = $u;
			}
		}
		ksort( $users );

		echo '<section class="nfp-card flush"><div class="nfp-card-head"><div><h2>' . esc_html__( 'Administrator accounts', 'nfp-login-guard' ) . '</h2><p class="muted">' . esc_html__( 'To add a new administrator: create the user as Administrator (it will be blocked automatically), then click "Approve & restore role" here.', 'nfp-login-guard' ) . '</p></div>';
		echo NFP_LG_Admin_Guard::enforcing() ? '<span class="nfp-pill ok"><span class="dot"></span>' . esc_html__( 'Guard on', 'nfp-login-guard' ) . '</span>' : '<span class="nfp-pill warn"><span class="dot"></span>' . esc_html__( 'Guard off', 'nfp-login-guard' ) . '</span>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '</div>';
		if ( $locked ) {
			echo '<p class="muted" style="padding:0 20px 12px">' . esc_html__( 'The approved list is fixed in wp-config.php (NFP_LG_ALLOWED_ADMINS) and cannot be changed here.', 'nfp-login-guard' ) . '</p>';
		}
		echo '<div class="nfp-scroll"><table class="nfp-table"><thead><tr><th scope="col" style="width:22%">' . esc_html__( 'Username', 'nfp-login-guard' ) . '</th><th scope="col" style="width:24%">' . esc_html__( 'E-mail', 'nfp-login-guard' ) . '</th><th scope="col" style="width:14%">' . esc_html__( 'Role', 'nfp-login-guard' ) . '</th><th scope="col" style="width:20%">' . esc_html__( 'Status', 'nfp-login-guard' ) . '</th><th scope="col" style="width:20%"><br></th></tr></thead><tbody>';
		foreach ( $users as $id => $u ) {
			$demoted = get_user_meta( $id, NFP_LG_Admin_Guard::DEMOTED_META, true );
			if ( in_array( $id, $allowed, true ) ) {
				$status = '<span class="nfp-pill ok"><span class="dot"></span>' . esc_html__( 'Approved', 'nfp-login-guard' ) . '</span>';
			} elseif ( in_array( $id, $pending, true ) ) {
				$status = '<span class="nfp-pill warn"><span class="dot"></span>' . esc_html__( 'Waiting for review', 'nfp-login-guard' ) . '</span>';
			} elseif ( is_array( $demoted ) ) {
				/* translators: 1: time ago, 2: previous roles */
				$status = '<span class="nfp-pill bad"><span class="dot"></span>' . esc_html__( 'Blocked', 'nfp-login-guard' ) . '</span><div class="muted small">' . esc_html( sprintf( __( '%1$s · was %2$s', 'nfp-login-guard' ), self::time_ago( $demoted['time'] ), implode( ', ', (array) $demoted['roles'] ) ) ) . '</div>';
			} else {
				$status = '<span class="nfp-pill bad"><span class="dot"></span>' . esc_html__( 'Not approved', 'nfp-login-guard' ) . '</span>';
			}
			echo '<tr><td><a href="' . esc_url( get_edit_user_link( $id ) ) . '" style="font-weight:700">' . esc_html( $u->user_login ) . '</a><div class="muted small">#' . (int) $id . ' · ' . esc_html( mysql2date( 'Y-m-d', $u->user_registered ) ) . '</div></td><td class="ltr">' . esc_html( $u->user_email ) . '</td><td>' . esc_html( implode( ', ', (array) $u->roles ) ) . '</td><td>' . $status . '</td><td><div class="nfp-actions">'; // phpcs:ignore WordPress.Security.EscapeOutput
			if ( ! $locked ) {
				if ( ! in_array( $id, $allowed, true ) ) {
					echo self::btn( is_array( $demoted ) ? __( 'Approve & restore role', 'nfp-login-guard' ) : __( 'Approve', 'nfp-login-guard' ), self::action_url( 'approve', array( 'user' => $id ) ), 'p sm' ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
				if ( get_current_user_id() !== $id && ( in_array( $id, $allowed, true ) || in_array( $id, $pending, true ) ) ) {
					echo self::btn( __( 'Block', 'nfp-login-guard' ), self::action_url( 'block', array( 'user' => $id ) ), 'd sm', __( 'Block this administrator? It will be demoted to Subscriber now.', 'nfp-login-guard' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
				}
			}
			echo '</div></td></tr>';
		}
		echo '</tbody></table></div></section>';

		echo '<section class="nfp-row">';
		$lockouts = NFP_LG_Limit_Login::lockouts();
		echo '<div class="nfp-card">';
		self::card_head( __( 'Locked out right now', 'nfp-login-guard' ), '', '<span class="muted">' . esc_html( self::num( count( $lockouts ) ) ) . '</span>' );
		if ( ! $lockouts ) {
			echo '<p class="muted">' . esc_html__( 'Nobody.', 'nfp-login-guard' ) . '</p>';
		}
		foreach ( $lockouts as $ip => $row ) {
			/* translators: 1: username, 2: date */
			echo '<div class="nfp-item' . ( ! empty( $row['long'] ) ? ' warn' : '' ) . '"><div class="txt"><code>' . esc_html( $ip ) . '</code><span class="muted small">' . esc_html( sprintf( __( 'last tried "%1$s" · until %2$s', 'nfp-login-guard' ), $row['username'], wp_date( 'm-d H:i', $row['until'] ) ) ) . '</span></div>' . self::btn( __( 'Unlock', 'nfp-login-guard' ), self::action_url( 'unlock', array( 'ip' => $ip ) ), 'sm' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</div>';

		echo '<div class="nfp-card">';
		self::card_head( __( 'Login address', 'nfp-login-guard' ) );
		if ( NFP_LG_Login_URL::active() ) {
			echo '<div class="nfp-item"><div class="txt"><code style="font-size:14px">' . esc_html( NFP_LG_Login_URL::login_url() ) . '</code><span class="muted small">' . esc_html__( 'wp-login.php and wp-admin are hidden from visitors.', 'nfp-login-guard' ) . '</span></div></div>';
		} else {
			echo '<div class="nfp-item warn"><div class="txt"><strong>' . esc_html__( 'Not hidden (wp-login.php is public)', 'nfp-login-guard' ) . '</strong></div></div>';
		}
		$failed = NFP_LG_Logger::query( array( 'event' => 'login_failed', 'per_page' => 1 ) );
		/* translators: %s: count */
		echo '<div class="nfp-kv"><span>' . esc_html__( 'Failed logins in the log', 'nfp-login-guard' ) . '</span><strong>' . esc_html( self::num( $failed['total'] ) ) . '</strong></div>';
		echo '<div class="nfp-actions">' . self::btn( __( 'Change in settings', 'nfp-login-guard' ), self::url( 'settings' ) . '#login', 'sm' ) . self::btn( __( 'Failed logins', 'nfp-login-guard' ), self::url( 'log', array( 'event' => 'login_failed' ) ), 'sm' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<details><summary class="muted small">' . esc_html__( 'Emergency switches (wp-config.php)', 'nfp-login-guard' ) . '</summary><pre class="nfp-code">define( \'NFP_LG_DISABLE_LOGIN_URL\', true );\ndefine( \'NFP_LG_DISABLE_ADMIN_GUARD\', true );</pre></details>';
		echo '</div></section>';
	}

	/* ---------------------------------------------------------------------
	 * Logs
	 * ------------------------------------------------------------------- */

	private function tab_log() {
		NFP_LG_Notifier::clear_panel_alerts();
		NFP_LG_Firewall::import_log();

		// phpcs:disable WordPress.Security.NonceVerification
		$event    = isset( $_GET['event'] ) ? sanitize_key( $_GET['event'] ) : '';
		$severity = isset( $_GET['severity'] ) ? sanitize_key( $_GET['severity'] ) : '';
		$search   = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
		$paged    = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
		// phpcs:enable
		$data = NFP_LG_Logger::query( compact( 'event', 'severity', 'search' ) + array( 'page' => $paged, 'per_page' => 50 ) );

		echo '<section class="nfp-card flush"><div class="nfp-card-head"><form method="get" class="nfp-filters"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '"><input type="hidden" name="tab" value="log">';
		echo '<select name="event" class="nfp-in" aria-label="' . esc_attr__( 'Event', 'nfp-login-guard' ) . '"><option value="">' . esc_html__( 'All events', 'nfp-login-guard' ) . '</option>';
		foreach ( NFP_LG_Logger::events() as $e ) {
			echo '<option value="' . esc_attr( $e ) . '" ' . selected( $event, $e, false ) . '>' . esc_html( $e ) . '</option>';
		}
		echo '</select><select name="severity" class="nfp-in" aria-label="' . esc_attr__( 'Level', 'nfp-login-guard' ) . '"><option value="">' . esc_html__( 'All levels', 'nfp-login-guard' ) . '</option>';
		foreach ( array( 'info', 'warning', 'critical' ) as $s ) {
			echo '<option value="' . esc_attr( $s ) . '" ' . selected( $severity, $s, false ) . '>' . esc_html( $s ) . '</option>';
		}
		echo '</select><input type="search" name="s" class="nfp-in" value="' . esc_attr( $search ) . '" placeholder="' . esc_attr__( 'Username, IP or text', 'nfp-login-guard' ) . '"><button type="submit" class="nfp-btn">' . esc_html__( 'Filter', 'nfp-login-guard' ) . '</button></form>';
		echo self::btn( __( 'Clear log', 'nfp-login-guard' ), self::action_url( 'clear_log' ), 'd sm', __( 'Delete all log entries?', 'nfp-login-guard' ) ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput

		echo '<div class="nfp-scroll"><table class="nfp-table"><thead><tr><th scope="col" style="width:14%">' . esc_html__( 'Time', 'nfp-login-guard' ) . '</th><th scope="col" style="width:14%">' . esc_html__( 'Event', 'nfp-login-guard' ) . '</th><th scope="col" style="width:12%">' . esc_html__( 'User', 'nfp-login-guard' ) . '</th><th scope="col" style="width:12%">IP</th><th scope="col" style="width:48%">' . esc_html__( 'Details', 'nfp-login-guard' ) . '</th></tr></thead><tbody>';
		if ( ! $data['rows'] ) {
			echo '<tr><td colspan="5" class="muted">' . esc_html__( 'No entries.', 'nfp-login-guard' ) . '</td></tr>';
		}
		$tagc = array( 'critical' => 'bad', 'warning' => 'warn', 'info' => '' );
		foreach ( $data['rows'] as $row ) {
			$ts = strtotime( $row->created_gmt . ' UTC' );
			echo '<tr><td title="' . esc_attr( $row->created_gmt ) . ' UTC">' . esc_html( wp_date( 'Y-m-d H:i:s', $ts ) ) . '</td>';
			echo '<td><span class="nfp-tag ' . esc_attr( $tagc[ $row->severity ] ?? '' ) . ' ltr">' . esc_html( $row->event ) . '</span></td>';
			echo '<td>' . esc_html( $row->username ) . '</td><td><code>' . esc_html( $row->ip ) . '</code></td><td>' . esc_html( $row->message );
			$ctx = json_decode( (string) $row->context, true );
			if ( ! empty( $ctx['issues'] ) ) {
				echo '<details><summary class="small">' . esc_html__( 'Files', 'nfp-login-guard' ) . '</summary><pre class="nfp-code" style="max-height:240px;overflow:auto">' . esc_html( implode( "\n", (array) $ctx['issues'] ) ) . '</pre></details>';
			}
			if ( ! empty( $ctx['ua'] ) ) {
				echo '<div class="muted small ltr">' . esc_html( $ctx['ua'] ) . '</div>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';

		$pages = (int) ceil( $data['total'] / 50 );
		if ( $pages > 1 ) {
			echo '<div class="nfp-card-head" style="justify-content:center">';
			echo paginate_links( // phpcs:ignore WordPress.Security.EscapeOutput
				array(
					'base'    => add_query_arg( 'paged', '%#%' ),
					'format'  => '',
					'current' => $paged,
					'total'   => $pages,
				)
			);
			echo '</div>';
		}
		echo '</section>';
	}

	/* ---------------------------------------------------------------------
	 * Settings: everything in one form
	 * ------------------------------------------------------------------- */

	private function tab_settings() {
		$sections = array(
			'login'     => __( 'Login & hidden address', 'nfp-login-guard' ),
			'admins'    => __( 'Administrator guard', 'nfp-login-guard' ),
			'firewall'  => __( 'Firewall', 'nfp-login-guard' ),
			'scan'      => __( 'Scan & file monitor', 'nfp-login-guard' ),
			'ai'        => __( 'AI analysis', 'nfp-login-guard' ),
			'hardening' => __( 'Hardening', 'nfp-login-guard' ),
			'notify'    => __( 'Notifications & log', 'nfp-login-guard' ),
			'advanced'  => __( 'Advanced', 'nfp-login-guard' ),
		);
		$mode = NFP_LG_Settings::get( 'waf_mode' );

		echo '<div class="nfp-settings"><aside class="nfp-side" aria-label="' . esc_attr__( 'Settings sections', 'nfp-login-guard' ) . '"><div class="ttl">' . esc_html__( 'Settings sections', 'nfp-login-guard' ) . '</div>';
		foreach ( $sections as $id => $label ) {
			$tag = '';
			if ( 'firewall' === $id ) {
				$tag = '<span class="nfp-tag ' . ( 'protect' === $mode ? '' : 'warn' ) . '">' . esc_html( array( 'off' => __( 'Off', 'nfp-login-guard' ), 'learning' => __( 'Learning', 'nfp-login-guard' ), 'protect' => __( 'Protect', 'nfp-login-guard' ) )[ $mode ] ?? '' ) . '</span>';
			}
			echo '<a href="#' . esc_attr( $id ) . '">' . esc_html( $label ) . $tag . '</a>'; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</aside><div class="nfp-sections">';

		echo '<form id="nfp-settings-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:flex;flex-direction:column;gap:18px">';
		echo '<input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="save_all">';
		wp_nonce_field( 'nfp_lg_save_all' );

		// Login.
		echo '<section id="login" class="nfp-card">';
		self::card_head( $sections['login'], __( 'wp-login.php and wp-admin are hidden from visitors.', 'nfp-login-guard' ) );
		self::sw( 'login_url_enabled', __( 'Hide the login address', 'nfp-login-guard' ), is_multisite() ? __( 'Not available on multisite.', 'nfp-login-guard' ) : __( 'The login page opens only at the address below', 'nfp-login-guard' ) );
		$base = wp_parse_url( home_url( '/' ), PHP_URL_HOST ) . (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ) . ( get_option( 'permalink_structure' ) ? '' : '?' );
		$beh  = NFP_LG_Settings::get( 'blocked_behavior' );
		echo '<div class="nfp-grid g2"><label class="nfp-field">' . esc_html__( 'New login address', 'nfp-login-guard' ) . '<span class="nfp-prefix"><span>' . esc_html( $base ) . '</span><input type="text" name="login_slug" value="' . esc_attr( NFP_LG_Settings::get( 'login_slug' ) ) . '"></span><span class="hint">' . esc_html__( 'Letters, numbers and dashes. Avoid easy words like login, admin or your site name.', 'nfp-login-guard' ) . '</span></label>';
		echo '<div class="nfp-field">' . esc_html__( 'Visitors to wp-login.php / wp-admin get', 'nfp-login-guard' ) . '<div class="nfp-seg"><label><input type="radio" name="blocked_behavior" value="404" ' . checked( $beh, '404', false ) . '>' . esc_html__( 'A 404 page', 'nfp-login-guard' ) . '</label><label><input type="radio" name="blocked_behavior" value="home" ' . checked( $beh, 'home', false ) . '>' . esc_html__( 'The home page', 'nfp-login-guard' ) . '</label></div></div></div>';
		echo '<div class="nfp-sep"></div>';
		self::sw( 'limit_enabled', __( 'Limit failed logins', 'nfp-login-guard' ), __( 'Applies to every login route: login page, XML-RPC, REST application passwords, WooCommerce login form.', 'nfp-login-guard' ) );
		echo '<div class="nfp-inline">' . esc_html__( 'Lock out after', 'nfp-login-guard' ) . ' ' . self::numin( 'max_attempts', 1, 50 ) . ' ' . esc_html__( 'failures within', 'nfp-login-guard' ) . ' ' . self::numin( 'attempt_window', 1, 1440 ) . ' ' . esc_html__( 'minutes, for', 'nfp-login-guard' ) . ' ' . self::numin( 'lockout_minutes', 1, 10080 ) . ' ' . esc_html__( 'minutes.', 'nfp-login-guard' ) . ' · ' . esc_html__( 'After', 'nfp-login-guard' ) . ' ' . self::numin( 'max_lockouts', 1, 50 ) . ' ' . esc_html__( 'lockouts in 24 hours, lock out for', 'nfp-login-guard' ) . ' ' . self::numin( 'long_lockout_hours', 1, 8760 ) . ' ' . esc_html__( 'hours.', 'nfp-login-guard' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<div class="nfp-grid g2">';
		/* translators: %s: IP */
		self::textarea( 'ip_whitelist', __( 'Never lock out these IPs', 'nfp-login-guard' ), sprintf( __( 'One IP or CIDR range per line. Also never blocked by the firewall. Your current IP: %s', 'nfp-login-guard' ), NFP_LG_Utils::client_ip() ) );
		$sources = array(
			'REMOTE_ADDR'           => __( 'REMOTE_ADDR (direct connection — default, safest)', 'nfp-login-guard' ),
			'HTTP_CF_CONNECTING_IP' => __( 'CF-Connecting-IP (site behind Cloudflare)', 'nfp-login-guard' ),
			'HTTP_X_FORWARDED_FOR'  => __( 'X-Forwarded-For (behind a reverse proxy / load balancer)', 'nfp-login-guard' ),
			'HTTP_X_REAL_IP'        => __( 'X-Real-IP (behind nginx proxy)', 'nfp-login-guard' ),
		);
		echo '<label class="nfp-field">' . esc_html__( 'Read the visitor IP from', 'nfp-login-guard' ) . '<select name="ip_source">';
		foreach ( $sources as $k => $l ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_Settings::get( 'ip_source' ), $k, false ) . '>' . esc_html( $l ) . '</option>';
		}
		echo '</select><span class="hint">' . esc_html__( 'Only change this if the site really is behind that proxy. Otherwise attackers can fake their IP with the header and dodge the lockout.', 'nfp-login-guard' ) . '</span></label></div>';
		echo '</section>';

		// Admins.
		echo '<section id="admins" class="nfp-card">';
		/* translators: %s: count */
		self::card_head( $sections['admins'], __( 'Only approved administrators keep full rights.', 'nfp-login-guard' ), self::btn( sprintf( __( 'Administrator list (%s approved)', 'nfp-login-guard' ), self::num( count( NFP_LG_Settings::allowed_admins() ) ) ), self::url( 'users' ), 'sm' ) );
		self::sw( 'guard_enabled', __( 'Block unknown administrators', 'nfp-login-guard' ), __( 'Also accounts inserted straight into the database', 'nfp-login-guard' ) );
		self::sw( 'guard_reset_password', __( 'Reset password and log out everywhere', 'nfp-login-guard' ), __( 'When an account is blocked', 'nfp-login-guard' ) );
		echo '</section>';

		// Firewall.
		echo '<section id="firewall" class="nfp-card">';
		$fw_pill = NFP_LG_Firewall::prepend_active() ? '<span class="nfp-pill ok"><span class="dot"></span>' . esc_html__( 'Loader active', 'nfp-login-guard' ) . '</span>' : self::btn( __( 'Install the loader', 'nfp-login-guard' ), self::url( 'firewall' ), 'sm' );
		self::card_head( $sections['firewall'], __( 'Administrators are never blocked by the rules; editors and others who may post HTML skip only the XSS rules.', 'nfp-login-guard' ), $fw_pill );
		echo '<div class="nfp-seg" role="radiogroup" aria-label="' . esc_attr__( 'Firewall mode', 'nfp-login-guard' ) . '">';
		foreach ( array( 'off' => __( 'Off', 'nfp-login-guard' ), 'learning' => __( 'Learning · log only', 'nfp-login-guard' ), 'protect' => __( 'Protect · block', 'nfp-login-guard' ) ) as $k => $l ) {
			echo '<label><input type="radio" name="waf_mode" value="' . esc_attr( $k ) . '" ' . checked( $mode, $k, false ) . '>' . esc_html( $l ) . '</label>';
		}
		echo '</div><div class="nfp-field">' . esc_html__( 'Rules', 'nfp-login-guard' ) . '<div class="nfp-chips">';
		$groups = (array) NFP_LG_Settings::get( 'waf_groups' );
		foreach ( self::waf_group_labels() as $k => $l ) {
			echo '<label><input type="checkbox" name="waf_groups[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( $k, $groups, true ), true, false ) . '>' . esc_html( $l ) . '</label>';
		}
		echo '<label><input type="checkbox" name="waf_generic_clients" value="1" ' . checked( (bool) NFP_LG_Settings::get( 'waf_generic_clients' ), true, false ) . '>' . esc_html__( 'curl, wget and empty User-Agents', 'nfp-login-guard' ) . '</label></div></div>';
		echo '<div class="nfp-inline">' . esc_html__( 'Max', 'nfp-login-guard' ) . ' ' . self::numin( 'waf_rate_limit', 0, 100000 ) . ' ' . esc_html__( 'requests per minute per IP, then block for', 'nfp-login-guard' ) . ' ' . self::numin( 'waf_rate_block_min', 1, 10080 ) . ' ' . esc_html__( 'minutes.', 'nfp-login-guard' ) . ' · ' . esc_html__( 'Block an IP for', 'nfp-login-guard' ) . ' ' . self::numin( 'waf_autoblock_min', 1, 43200 ) . ' ' . esc_html__( 'minutes after', 'nfp-login-guard' ) . ' ' . self::numin( 'waf_autoblock_hits', 0, 1000 ) . ' ' . esc_html__( 'blocked attacks in 10 minutes, or after', 'nfp-login-guard' ) . ' ' . self::numin( 'waf_404_limit', 0, 10000 ) . ' ' . esc_html__( '"not found" pages in one minute (0 = off).', 'nfp-login-guard' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<div class="nfp-grid g2">';
		self::textarea( 'waf_blacklist', __( 'Always block these IPs', 'nfp-login-guard' ), __( 'One IP or CIDR range per line.', 'nfp-login-guard' ), 2 );
		echo '<label class="nfp-field">' . esc_html__( 'Block countries', 'nfp-login-guard' ) . '<input type="text" class="ltr" name="waf_countries" placeholder="CN, RU" value="' . esc_attr( str_replace( "\n", ', ', (string) NFP_LG_Settings::get( 'waf_countries' ) ) ) . '"><span class="hint">' . esc_html__( 'Two-letter country codes. Works only when the site is behind Cloudflare (it uses the CF-IPCountry header).', 'nfp-login-guard' ) . '</span></label></div>';
		echo '</section>';

		// Scan.
		$meta = NFP_LG_Signatures::meta();
		echo '<section id="scan" class="nfp-card">';
		self::card_head( $sections['scan'], __( 'Official checksums, malware patterns and Linux Malware Detect signatures', 'nfp-login-guard' ) );
		echo '<label class="nfp-sw-row"><span class="txt"><strong>' . esc_html__( 'Scan files automatically', 'nfp-login-guard' ) . '</strong><span class="muted small">' . esc_html__( 'In the background with WP-Cron', 'nfp-login-guard' ) . '</span></span><span style="display:flex;gap:10px;align-items:center"><select class="nfp-in" name="files_frequency" style="width:auto" aria-label="' . esc_attr__( 'Frequency', 'nfp-login-guard' ) . '">';
		foreach ( array( 'hourly' => __( 'Hourly', 'nfp-login-guard' ), 'twicedaily' => __( 'Twice a day', 'nfp-login-guard' ), 'daily' => __( 'Daily', 'nfp-login-guard' ) ) as $k => $l ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_Settings::get( 'files_frequency' ), $k, false ) . '>' . esc_html( $l ) . '</option>';
		}
		echo '</select><input type="checkbox" class="nfp-sw" name="files_enabled" value="1" ' . checked( (bool) NFP_LG_Settings::get( 'files_enabled' ), true, false ) . '></span></label>';
		self::sw( 'files_deep', __( 'Full scan of every PHP file', 'nfp-login-guard' ), __( 'Including files already in the trusted baseline', 'nfp-login-guard' ) );
		/* translators: 1: version, 2: count */
		self::sw( 'sig_enabled', __( 'Malware signatures', 'nfp-login-guard' ), ! empty( $meta['version'] ) ? sprintf( __( 'Version %1$s · %2$s signatures', 'nfp-login-guard' ), $meta['version'], self::num( (int) $meta['md5'] + (int) $meta['hex'] ) ) : __( 'Not downloaded yet', 'nfp-login-guard' ) );
		self::sw( 'sig_auto_update', __( 'Weekly signature update', 'nfp-login-guard' ), __( 'From cdn.rfxn.com, checked with SHA-256', 'nfp-login-guard' ) );
		self::textarea( 'files_exclude', __( 'Skip these folders', 'nfp-login-guard' ), __( 'Paths relative to the WordPress folder, one per line (cache folders, backups).', 'nfp-login-guard' ) );
		echo '</section>';

		// AI.
		echo '<section id="ai" class="nfp-card">';
		self::card_head( $sections['ai'], __( 'A second opinion on suspicious files · wp-config.php is never sent', 'nfp-login-guard' ), '' !== NFP_LG_AI::api_key( true ) ? self::btn( __( 'Test the connection', 'nfp-login-guard' ), self::action_url( 'ai_test' ), 'sm' ) : '' );
		self::sw( 'ai_enabled', __( 'Enable AI analysis', 'nfp-login-guard' ) );
		self::sw( 'ai_consent', __( 'I agree to send file contents', 'nfp-login-guard' ), __( 'I agree that the content of files I analyse is sent to the AI provider below, under that provider\'s terms and privacy policy.', 'nfp-login-guard' ) );
		echo '<div class="nfp-grid g3"><label class="nfp-field">' . esc_html__( 'Provider', 'nfp-login-guard' ) . '<select name="ai_provider">';
		foreach ( NFP_LG_AI::providers() as $k => $pv ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( NFP_LG_AI::provider(), $k, false ) . '>' . esc_html( $pv['label'] ) . '</option>';
		}
		echo '</select></label><label class="nfp-field">' . esc_html__( 'Model', 'nfp-login-guard' ) . '<input type="text" class="ltr" name="ai_model" placeholder="' . esc_attr( NFP_LG_AI::providers()[ NFP_LG_AI::provider() ]['model'] ) . '" value="' . esc_attr( NFP_LG_Settings::get( 'ai_model' ) ) . '"></label>';
		echo '<label class="nfp-field">' . esc_html__( 'API key', 'nfp-login-guard' );
		if ( defined( 'NFP_LG_AI_KEY' ) && NFP_LG_AI_KEY ) {
			echo '<span class="hint">' . esc_html__( 'Set in wp-config.php (NFP_LG_AI_KEY).', 'nfp-login-guard' ) . '</span>';
		} else {
			echo '<input type="password" class="ltr" name="ai_key" autocomplete="new-password" placeholder="' . esc_attr( NFP_LG_AI::key_hint() ) . '"><span class="hint">' . esc_html__( 'Stored encrypted; leave empty to keep the saved key.', 'nfp-login-guard' ) . '</span>';
		}
		echo '</label></div>';
		echo '<label class="nfp-field">' . esc_html__( 'API address (only for "Other")', 'nfp-login-guard' ) . '<input type="url" class="ltr" name="ai_endpoint" placeholder="https://openrouter.ai/api/v1" value="' . esc_attr( NFP_LG_Settings::get( 'ai_endpoint' ) ) . '"><span class="hint">' . esc_html__( '"Other" works with any OpenAI-compatible API: OpenRouter, Groq, DeepSeek, Mistral, Google Gemini (OpenAI endpoint), a local Ollama or LM Studio, and others.', 'nfp-login-guard' ) . '</span></label>';
		if ( NFP_LG_AI::key_hint() ) {
			echo '<label class="small" style="display:flex;gap:8px;align-items:center"><input type="checkbox" name="ai_key_clear" value="1">' . esc_html__( 'Remove the saved key', 'nfp-login-guard' ) . '</label>';
		}
		echo '</section>';

		// Hardening.
		echo '<section id="hardening" class="nfp-card">';
		self::card_head( $sections['hardening'] );
		self::sw( 'disable_xmlrpc', __( 'Block xmlrpc.php completely', 'nfp-login-guard' ), __( 'Unless you use the old WordPress mobile app or Jetpack', 'nfp-login-guard' ) );
		self::sw( 'block_enumeration', __( 'Hide usernames from visitors', 'nfp-login-guard' ), __( '?author=, the REST users endpoint and the users sitemap', 'nfp-login-guard' ) );
		self::sw( 'generic_login_error', __( 'Same error for wrong username and wrong password', 'nfp-login-guard' ), __( 'Otherwise WordPress tells attackers which usernames exist.', 'nfp-login-guard' ) );
		$edit_desc = ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT && ! NFP_LG_Settings::get( 'disable_file_edit' ) ) ? __( 'Already off in wp-config.php', 'nfp-login-guard' ) : __( 'No need to edit wp-config.php', 'nfp-login-guard' );
		self::sw( 'disable_file_edit', __( 'Turn off the WordPress code editor', 'nfp-login-guard' ), $edit_desc, true );
		echo '</section>';

		// Notifications.
		echo '<section id="notify" class="nfp-card">';
		self::card_head( $sections['notify'], '', self::btn( __( 'Send a test e-mail', 'nfp-login-guard' ), self::action_url( 'test_mail' ), 'sm' ) );
		echo '<div class="nfp-grid g2"><label class="nfp-field">' . esc_html__( 'Send alerts to', 'nfp-login-guard' ) . '<input type="email" class="ltr" name="notify_email" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '" value="' . esc_attr( NFP_LG_Settings::get( 'notify_email' ) ) . '"><span class="hint">' . esc_html__( 'Empty = site admin e-mail. An attacker who changes the site admin e-mail does not change this one.', 'nfp-login-guard' ) . '</span></label>';
		echo '<label class="nfp-field">' . esc_html__( 'Keep log entries for (days)', 'nfp-login-guard' ) . '<input type="number" name="log_retention_days" min="1" max="3650" value="' . esc_attr( NFP_LG_Settings::get( 'log_retention_days' ) ) . '"></label></div>';
		echo '<div class="nfp-field">' . esc_html__( 'E-mail me when', 'nfp-login-guard' ) . '<div class="nfp-checks">';
		$events = (array) NFP_LG_Settings::get( 'notify_events' );
		foreach ( NFP_LG_Notifier::event_labels() as $k => $l ) {
			echo '<label><input type="checkbox" name="notify_events[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( $k, $events, true ), true, false ) . '>' . esc_html( $l ) . '</label>';
		}
		echo '</div></div>';
		self::sw( 'weekly_digest', __( 'Weekly summary e-mail', 'nfp-login-guard' ), __( 'Attacks blocked, lockouts, scan result and anything that needs you', 'nfp-login-guard' ), true );
		echo '</section>';

		echo '<div class="nfp-savebar"><span class="muted">' . esc_html__( 'All sections above are saved together.', 'nfp-login-guard' ) . '</span><button type="submit" class="nfp-btn p">' . esc_html__( 'Save all', 'nfp-login-guard' ) . '</button></div>';
		echo '</form>';

		// Advanced (own forms).
		echo '<section id="advanced" class="nfp-card">';
		self::card_head( $sections['advanced'], __( 'For several sites: export the settings here and import them on the other site. Secrets, the login address and the administrator list are not included.', 'nfp-login-guard' ) );
		echo '<div class="nfp-actions" style="align-items:center">' . self::btn( __( 'Export settings (JSON)', 'nfp-login-guard' ), self::action_url( 'export_settings' ) ); // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<form method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="nfp-actions" style="align-items:center"><input type="hidden" name="action" value="nfp_lg"><input type="hidden" name="do" value="import_settings">';
		wp_nonce_field( 'nfp_lg_import_settings' );
		echo '<input type="file" name="settings_file" accept=".json,application/json" style="max-width:220px" aria-label="' . esc_attr__( 'Settings file', 'nfp-login-guard' ) . '"><button type="submit" class="nfp-btn" onclick="return confirm(\'' . esc_js( __( 'Replace the settings on this site with the ones in the file?', 'nfp-login-guard' ) ) . '\')">' . esc_html__( 'Import settings', 'nfp-login-guard' ) . '</button></form></div>';
		echo '<div class="nfp-field">' . esc_html__( 'Emergency switches (wp-config.php)', 'nfp-login-guard' ) . '<pre class="nfp-code">define( \'NFP_LG_DISABLE_LOGIN_URL\', true );   // ' . esc_html__( 'login at wp-login.php again', 'nfp-login-guard' ) . "\n" . 'define( \'NFP_LG_DISABLE_ADMIN_GUARD\', true ); // ' . esc_html__( 'stop the administrator guard', 'nfp-login-guard' ) . "\n" . 'define( \'NFP_LG_ALLOWED_ADMINS\', \'' . esc_html( implode( ',', NFP_LG_Settings::allowed_admins() ) ) . '\' );     // ' . esc_html__( 'fixed administrator IDs', 'nfp-login-guard' ) . '</pre></div>';
		echo '</section>';

		echo '</div></div>';
	}
}
