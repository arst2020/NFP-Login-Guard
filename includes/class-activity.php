<?php
/**
 * Activity log: logins, users, plugins, themes, critical options.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Activity {

	/** Options attackers like to change. */
	public static function watched_options() {
		return array( 'admin_email', 'users_can_register', 'default_role', 'siteurl', 'home', 'active_plugins', 'template', 'stylesheet' );
	}

	public function __construct() {
		add_action( 'wp_login', array( $this, 'login' ), 10, 2 );
		add_action( 'wp_logout', array( $this, 'logout' ) );
		add_action( 'after_password_reset', array( $this, 'password_reset' ) );
		add_action( 'delete_user', array( $this, 'delete_user' ) );
		add_action( 'profile_update', array( $this, 'profile_update' ), 10, 2 );

		add_action( 'activated_plugin', array( $this, 'plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'plugin_deactivated' ), 10, 2 );
		add_action( 'deleted_plugin', array( $this, 'plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'theme_switched' ), 10, 3 );
		add_action( 'wp_ajax_edit-theme-plugin-file', array( $this, 'file_edited' ), 1 );

		add_action( 'updated_option', array( $this, 'option_updated' ), 10, 3 );
	}

	public function login( $user_login, $user ) {
		$ip         = NFP_LG_Utils::client_ip();
		$privileged = $user instanceof WP_User && NFP_LG_Admin_Guard::is_privileged( new WP_User( $user->ID ) );
		$known      = $user instanceof WP_User ? NFP_LG_Logger::user_known_ip( $user->ID, $ip ) : true;

		NFP_LG_Logger::log(
			'login_success',
			/* translators: %s: username */
			sprintf( __( 'User "%s" logged in.', 'nfp-login-guard' ), $user_login ),
			$privileged ? NFP_LG_Logger::WARNING : NFP_LG_Logger::INFO,
			array( 'privileged' => $privileged ),
			$user instanceof WP_User ? $user->ID : 0,
			$user_login
		);

		if ( $privileged && ! $known ) {
			NFP_LG_Notifier::alert(
				'admin_new_ip',
				__( 'Administrator login from a new IP', 'nfp-login-guard' ),
				/* translators: 1: username, 2: IP, 3: user agent */
				sprintf( __( 'Administrator "%1$s" logged in from %2$s for the first time. Browser: %3$s. If this was not you, change the password now.', 'nfp-login-guard' ), $user_login, $ip, NFP_LG_Utils::user_agent() )
			);
		}
	}

	public function logout( $user_id = 0 ) {
		$user = get_userdata( $user_id );
		/* translators: %s: username */
		NFP_LG_Logger::log( 'logout', sprintf( __( 'User "%s" logged out.', 'nfp-login-guard' ), $user ? $user->user_login : '?' ), NFP_LG_Logger::INFO, array(), (int) $user_id, $user ? $user->user_login : '' );
	}

	public function password_reset( $user ) {
		/* translators: %s: username */
		NFP_LG_Logger::log( 'password_reset', sprintf( __( 'Password reset via e-mail link for "%s".', 'nfp-login-guard' ), $user->user_login ), NFP_LG_Logger::WARNING, array(), $user->ID, $user->user_login );
	}

	public function delete_user( $id ) {
		$user = get_userdata( $id );
		NFP_LG_Logger::log(
			'user_deleted',
			/* translators: 1: username, 2: ID */
			sprintf( __( 'User "%1$s" (ID %2$d) deleted.', 'nfp-login-guard' ), $user ? $user->user_login : '?', $id ),
			NFP_LG_Logger::WARNING,
			array( 'target_user' => $id )
		);
	}

	public function profile_update( $user_id, $old ) {
		$new = get_userdata( $user_id );
		if ( ! $new || ! $old ) {
			return;
		}
		$changes = array();
		if ( $old->user_email !== $new->user_email ) {
			$changes[] = sprintf( 'email: %s → %s', $old->user_email, $new->user_email );
		}
		if ( $old->user_pass !== $new->user_pass ) {
			$changes[] = 'password';
		}
		if ( $changes ) {
			NFP_LG_Logger::log(
				'profile_changed',
				/* translators: 1: username, 2: list of changes */
				sprintf( __( 'Profile of "%1$s" changed: %2$s.', 'nfp-login-guard' ), $new->user_login, implode( ', ', $changes ) ),
				NFP_LG_Logger::WARNING,
				array( 'target_user' => $user_id )
			);
		}
	}

	public function plugin_activated( $plugin, $network ) {
		/* translators: %s: plugin file */
		$msg = sprintf( __( 'Plugin activated: %s', 'nfp-login-guard' ), $plugin );
		NFP_LG_Logger::log( 'plugin_activated', $msg, NFP_LG_Logger::WARNING );
		NFP_LG_Notifier::alert( 'plugin_change', __( 'Plugin activated', 'nfp-login-guard' ), $msg );
	}

	public function plugin_deactivated( $plugin, $network ) {
		/* translators: %s: plugin file */
		$msg = sprintf( __( 'Plugin deactivated: %s', 'nfp-login-guard' ), $plugin );
		NFP_LG_Logger::log( 'plugin_deactivated', $msg, NFP_LG_Logger::WARNING );
		if ( plugin_basename( NFP_LG_FILE ) === $plugin ) {
			NFP_LG_Notifier::alert( 'plugin_change', __( 'NFP Login Guard was deactivated', 'nfp-login-guard' ), $msg );
		}
	}

	public function plugin_deleted( $plugin, $deleted ) {
		/* translators: %s: plugin file */
		NFP_LG_Logger::log( 'plugin_deleted', sprintf( __( 'Plugin deleted: %s', 'nfp-login-guard' ), $plugin ), NFP_LG_Logger::WARNING );
	}

	public function theme_switched( $new_name, $new_theme, $old_theme ) {
		/* translators: 1: old theme, 2: new theme */
		$msg = sprintf( __( 'Theme switched from "%1$s" to "%2$s".', 'nfp-login-guard' ), $old_theme ? $old_theme->get( 'Name' ) : '?', $new_name );
		NFP_LG_Logger::log( 'theme_switched', $msg, NFP_LG_Logger::WARNING );
		NFP_LG_Notifier::alert( 'plugin_change', __( 'Theme switched', 'nfp-login-guard' ), $msg );
	}

	public function file_edited() {
		$file = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$where = ! empty( $_POST['plugin'] ) ? 'plugin' : 'theme'; // phpcs:ignore WordPress.Security.NonceVerification
		/* translators: 1: plugin|theme, 2: file */
		$msg = sprintf( __( 'Code edited in the %1$s file editor: %2$s', 'nfp-login-guard' ), $where, $file );
		NFP_LG_Logger::log( 'file_edited', $msg, NFP_LG_Logger::CRITICAL );
		NFP_LG_Notifier::alert( 'plugin_change', __( 'Code edited in the WordPress editor', 'nfp-login-guard' ), $msg );
	}

	public function option_updated( $option, $old, $new ) {
		if ( ! in_array( $option, self::watched_options(), true ) ) {
			return;
		}
		if ( 'active_plugins' === $option ) {
			return; // Covered by activated/deactivated hooks.
		}
		$fmt = function ( $v ) {
			return is_scalar( $v ) ? (string) $v : wp_json_encode( $v );
		};
		$msg = sprintf(
			/* translators: 1: option name, 2: old value, 3: new value */
			__( 'Site setting "%1$s" changed from "%2$s" to "%3$s".', 'nfp-login-guard' ),
			$option,
			$fmt( $old ),
			$fmt( $new )
		);
		$dangerous = ( 'users_can_register' === $option && $new )
			|| ( 'default_role' === $option && 'subscriber' !== $new && 'customer' !== $new )
			|| in_array( $option, array( 'admin_email', 'siteurl', 'home' ), true );

		NFP_LG_Logger::log( 'option_changed', $msg, $dangerous ? NFP_LG_Logger::CRITICAL : NFP_LG_Logger::WARNING );
		if ( $dangerous ) {
			NFP_LG_Notifier::alert( 'critical_option', __( 'Critical site setting changed', 'nfp-login-guard' ), $msg );
		}
	}
}
