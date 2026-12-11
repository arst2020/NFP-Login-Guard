<?php
/**
 * Admin guard: only approved users may hold administrator-level capabilities.
 *
 * Any other user that ends up with the administrator role (or any role/cap that
 * can run code or manage users) loses those capabilities immediately, is demoted
 * to subscriber, gets a random password and is logged out everywhere.
 *
 * This also catches accounts inserted straight into the database (SQL injection,
 * stolen DB password): the user_has_cap filter strips their rights on the very
 * first request, and a periodic scan demotes them.
 *
 * Emergency switch: define( 'NFP_LG_DISABLE_ADMIN_GUARD', true ); in wp-config.php.
 * Hard allowlist:   define( 'NFP_LG_ALLOWED_ADMINS', '1,5' ); in wp-config.php.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Admin_Guard {

	const DEMOTED_META = 'nfp_lg_demoted';

	/** Capabilities that let a user run code, change plugins or hand out roles. */
	public static function privileged_caps() {
		return apply_filters(
			'nfp_lg_privileged_caps',
			array( 'manage_options', 'activate_plugins', 'install_plugins', 'edit_plugins', 'delete_plugins', 'update_plugins', 'edit_themes', 'install_themes', 'update_core', 'promote_users', 'delete_users', 'unfiltered_upload', 'manage_network' )
		);
	}

	/** @var bool */
	private $busy = false;

	/** @var NFP_LG_Admin_Guard|null */
	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function __construct() {
		self::$instance = $this;
		add_filter( 'user_has_cap', array( $this, 'filter_caps' ), 9999, 4 );

		add_action( 'user_register', array( $this, 'on_user_register' ), 99 );
		add_action( 'set_user_role', array( $this, 'on_role_change' ), 99, 3 );
		add_action( 'add_user_role', array( $this, 'on_role_added' ), 99, 2 );
		add_action( 'added_user_meta', array( $this, 'on_meta' ), 99, 4 );
		add_action( 'updated_user_meta', array( $this, 'on_meta' ), 99, 4 );
		add_action( 'wp_login', array( $this, 'on_login' ), 1, 2 );

		add_action( 'admin_init', array( $this, 'scan' ), 1 );
		add_action( 'init', array( $this, 'throttled_scan' ), 1 );
		add_action( 'nfp_lg_hourly', array( $this, 'scan' ) );
	}

	public static function enforcing() {
		if ( defined( 'NFP_LG_DISABLE_ADMIN_GUARD' ) && NFP_LG_DISABLE_ADMIN_GUARD ) {
			return false;
		}
		// Fail safe: without at least one approved admin the guard would lock everybody out.
		return NFP_LG_Settings::get( 'guard_enabled' ) && count( NFP_LG_Settings::allowed_admins() ) > 0;
	}

	public static function pending() {
		return array_values( array_diff( array_map( 'absint', (array) NFP_LG_Settings::get( 'pending_admins' ) ), NFP_LG_Settings::allowed_admins() ) );
	}

	public static function is_allowed( $user_id ) {
		return in_array( (int) $user_id, NFP_LG_Settings::allowed_admins(), true );
	}

	/** Approved, or found at activation and still waiting for review. */
	public static function is_trusted( $user_id ) {
		return self::is_allowed( $user_id ) || in_array( (int) $user_id, self::pending(), true );
	}

	/**
	 * Does this user hold privileged rights by role or direct capability?
	 * Reads roles and raw caps directly so it never calls has_cap() (no recursion).
	 */
	public static function is_privileged( $user ) {
		if ( ! $user instanceof WP_User || ! $user->ID ) {
			return false;
		}
		if ( in_array( 'administrator', (array) $user->roles, true ) ) {
			return true;
		}
		$priv  = self::privileged_caps();
		$roles = wp_roles();
		foreach ( (array) $user->roles as $role_name ) {
			$role = $roles->get_role( $role_name );
			if ( $role ) {
				foreach ( $priv as $cap ) {
					if ( ! empty( $role->capabilities[ $cap ] ) ) {
						return true;
					}
				}
			}
		}
		foreach ( $priv as $cap ) {
			if ( ! empty( $user->caps[ $cap ] ) ) {
				return true;
			}
		}
		return false;
	}

	/** Role names that carry privileged capabilities. */
	public static function privileged_roles() {
		$out  = array( 'administrator' );
		$priv = self::privileged_caps();
		foreach ( wp_roles()->roles as $name => $data ) {
			foreach ( $priv as $cap ) {
				if ( ! empty( $data['capabilities'][ $cap ] ) ) {
					$out[] = $name;
					break;
				}
			}
		}
		return array_values( array_unique( $out ) );
	}

	/** @return WP_User[] */
	public static function privileged_users() {
		$users = get_users(
			array(
				'role__in' => self::privileged_roles(),
				'orderby'  => 'ID',
			)
		);
		return array_values( array_filter( $users, array( __CLASS__, 'is_privileged' ) ) );
	}

	/* ---------------------------------------------------------------------
	 * Enforcement
	 * ------------------------------------------------------------------- */

	public function filter_caps( $allcaps, $caps, $args, $user ) {
		if ( $this->busy || ! self::enforcing() || ! $user instanceof WP_User || ! $user->ID ) {
			return $allcaps;
		}
		if ( self::is_trusted( $user->ID ) || ! self::is_privileged( $user ) ) {
			return $allcaps;
		}
		// Strip everything; the account is demoted for good on the next check.
		return array(
			'read'    => true,
			'level_0' => true,
		);
	}

	public function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$msg = sprintf(
			/* translators: 1: username, 2: email, 3: roles */
			__( 'New user account created: %1$s (%2$s), role: %3$s.', 'nfp-login-guard' ),
			$user->user_login,
			$user->user_email,
			implode( ', ', (array) $user->roles )
		);
		$privileged = self::is_privileged( $user );
		if ( get_user_meta( $user_id, self::DEMOTED_META, true ) ) {
			$msg .= ' ' . __( 'It was created as an administrator and has been blocked.', 'nfp-login-guard' );
			$privileged = true;
		}
		NFP_LG_Logger::log( 'user_created', $msg, $privileged ? NFP_LG_Logger::CRITICAL : NFP_LG_Logger::INFO, array( 'new_user_id' => $user_id ) );
		if ( self::is_privileged( $user ) ) {
			$this->check_user( $user_id, 'created_as_admin' );
		} elseif ( ! $privileged ) {
			NFP_LG_Notifier::alert( 'user_created', __( 'New user account', 'nfp-login-guard' ), $msg, 'user_created' );
		}
	}

	public function on_role_change( $user_id, $role, $old_roles ) {
		if ( $this->busy ) {
			return;
		}
		if ( ! empty( $old_roles ) ) {
			NFP_LG_Logger::log(
			'role_changed',
			sprintf(
				/* translators: 1: user ID, 2: old roles, 3: new role */
				__( 'Role of user #%1$d changed from "%2$s" to "%3$s".', 'nfp-login-guard' ),
				$user_id,
				implode( ', ', (array) $old_roles ),
				$role
			),
			NFP_LG_Logger::WARNING,
			array( 'target_user' => $user_id )
			);
		}
		$this->check_user( $user_id, 'role_changed' );
	}

	public function on_role_added( $user_id, $role ) {
		if ( ! $this->busy ) {
			$this->check_user( $user_id, 'role_added' );
		}
	}

	public function on_meta( $meta_id, $user_id, $meta_key, $value ) {
		global $wpdb;
		if ( $this->busy || $meta_key !== $wpdb->get_blog_prefix() . 'capabilities' ) {
			return;
		}
		$this->check_user( $user_id, 'capabilities_changed' );
	}

	public function on_login( $user_login, $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}
		// Fresh object; the passed one may be cached.
		$this->check_user( $user->ID, 'login' );
	}

	public function throttled_scan() {
		if ( get_transient( 'nfp_lg_guard_scan' ) ) {
			return;
		}
		set_transient( 'nfp_lg_guard_scan', 1, 5 * MINUTE_IN_SECONDS );
		$this->scan();
	}

	public function scan() {
		if ( ! self::enforcing() ) {
			return;
		}
		$this->busy = true;
		$users      = self::privileged_users();
		$this->busy = false;
		foreach ( $users as $user ) {
			if ( ! self::is_trusted( $user->ID ) ) {
				$this->demote( $user->ID, 'scan' );
			}
		}
	}

	private function check_user( $user_id, $reason ) {
		if ( ! self::enforcing() || self::is_trusted( $user_id ) ) {
			return;
		}
		clean_user_cache( $user_id );
		$user = new WP_User( $user_id );
		if ( self::is_privileged( $user ) ) {
			$this->demote( $user_id, $reason );
		} elseif ( get_user_meta( $user_id, self::DEMOTED_META, true ) && (int) get_user_meta( $user_id, $GLOBALS['wpdb']->get_blog_prefix() . 'user_level', true ) > 0 ) {
			// A stale WP_User object may have written the old legacy level after we demoted it.
			update_user_meta( $user_id, $GLOBALS['wpdb']->get_blog_prefix() . 'user_level', 0 );
		}
	}

	/**
	 * Demote to subscriber, remove privileged direct caps, reset the password, kill sessions.
	 */
	public function demote( $user_id, $reason ) {
		if ( $this->busy || self::is_trusted( $user_id ) ) {
			return;
		}
		$user = new WP_User( $user_id );
		if ( ! $user->exists() ) {
			return;
		}

		$this->busy = true;

		$old_roles = (array) $user->roles;
		$old_caps  = array();
		foreach ( self::privileged_caps() as $cap ) {
			if ( isset( $user->caps[ $cap ] ) ) {
				$old_caps[] = $cap;
				$user->remove_cap( $cap );
			}
		}
		update_user_meta(
			$user_id,
			self::DEMOTED_META,
			array(
				'time'   => time(),
				'roles'  => $old_roles,
				'caps'   => $old_caps,
				'reason' => $reason,
				'ip'     => NFP_LG_Utils::client_ip(),
			)
		);
		$user->set_role( 'subscriber' );

		if ( NFP_LG_Settings::get( 'guard_reset_password' ) ) {
			wp_set_password( wp_generate_password( 40, true, true ), $user_id );
		}
		if ( class_exists( 'WP_Session_Tokens' ) ) {
			WP_Session_Tokens::get_instance( $user_id )->destroy_all();
		}

		$this->busy = false;

		$msg = sprintf(
			/* translators: 1: username, 2: user ID, 3: email, 4: old roles, 5: reason */
			__( 'Blocked unapproved administrator "%1$s" (ID %2$d, %3$s). Previous role: %4$s. Trigger: %5$s. The account is now a subscriber, its password was reset and all its sessions were ended. If this is a legitimate admin, approve it in NFP Login Guard > Administrators.', 'nfp-login-guard' ),
			$user->user_login,
			$user_id,
			$user->user_email,
			implode( ', ', $old_roles ),
			$reason
		);
		NFP_LG_Logger::log( 'admin_blocked', $msg, NFP_LG_Logger::CRITICAL, array( 'target_user' => $user_id, 'roles' => $old_roles, 'reason' => $reason ), $user_id, $user->user_login );
		NFP_LG_Notifier::alert( 'admin_blocked', __( 'Unknown administrator blocked', 'nfp-login-guard' ), $msg );
	}

	/* ---------------------------------------------------------------------
	 * Management (called from the settings page)
	 * ------------------------------------------------------------------- */

	/**
	 * Approve a user; if the guard had demoted it, restore its previous roles.
	 */
	public static function approve( $user_id ) {
		$user_id = absint( $user_id );
		$allowed = (array) NFP_LG_Settings::get( 'allowed_admins' );
		$allowed[] = $user_id;
		NFP_LG_Settings::update(
			array(
				'allowed_admins' => array_values( array_unique( array_map( 'absint', $allowed ) ) ),
				'pending_admins' => array_values( array_diff( array_map( 'absint', (array) NFP_LG_Settings::get( 'pending_admins' ) ), array( $user_id ) ) ),
			)
		);

		$demoted = get_user_meta( $user_id, self::DEMOTED_META, true );
		$user    = new WP_User( $user_id );
		if ( is_array( $demoted ) && $user->exists() ) {
			$roles = ! empty( $demoted['roles'] ) ? (array) $demoted['roles'] : array( 'administrator' );
			$user->set_role( array_shift( $roles ) );
			foreach ( $roles as $r ) {
				$user->add_role( $r );
			}
			foreach ( (array) ( $demoted['caps'] ?? array() ) as $cap ) {
				$user->add_cap( $cap );
			}
			delete_user_meta( $user_id, self::DEMOTED_META );
		}

		NFP_LG_Logger::log(
			'admin_approved',
			/* translators: 1: username, 2: user ID */
			sprintf( __( 'Administrator "%1$s" (ID %2$d) approved.', 'nfp-login-guard' ), $user->user_login, $user_id ),
			NFP_LG_Logger::WARNING,
			array( 'target_user' => $user_id )
		);
	}

	/**
	 * Remove approval. The user is demoted on the next check unless it is no longer privileged.
	 */
	public static function revoke( $user_id ) {
		$user_id = absint( $user_id );
		NFP_LG_Settings::update(
			array(
				'allowed_admins' => array_values( array_diff( array_map( 'absint', (array) NFP_LG_Settings::get( 'allowed_admins' ) ), array( $user_id ) ) ),
				'pending_admins' => array_values( array_diff( array_map( 'absint', (array) NFP_LG_Settings::get( 'pending_admins' ) ), array( $user_id ) ) ),
			)
		);
		$user = get_userdata( $user_id );
		NFP_LG_Logger::log(
			'admin_revoked',
			/* translators: 1: username, 2: user ID */
			sprintf( __( 'Approval removed from "%1$s" (ID %2$d).', 'nfp-login-guard' ), $user ? $user->user_login : '?', $user_id ),
			NFP_LG_Logger::WARNING,
			array( 'target_user' => $user_id )
		);
	}

	/** First-run setup: approve the activating user, mark other admins as pending review. */
	public static function bootstrap( $current_user_id ) {
		$allowed = NFP_LG_Settings::allowed_admins();
		if ( $allowed ) {
			return;
		}
		$pending = array();
		foreach ( self::privileged_users() as $u ) {
			if ( (int) $u->ID !== (int) $current_user_id ) {
				$pending[] = (int) $u->ID;
			}
		}
		NFP_LG_Settings::update(
			array(
				'allowed_admins' => $current_user_id ? array( (int) $current_user_id ) : array(),
				'pending_admins' => $pending,
			)
		);
	}
}
