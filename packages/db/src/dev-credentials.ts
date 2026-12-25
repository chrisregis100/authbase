// Throwaway credentials of a local development database. Documented in
// README.md. Never reuse any of these values outside a developer machine.

/** Hex-encoded 32-byte AES-256-GCM master key (`MASTER_ENCRYPTION_KEY_V1`). */
export const LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1 =
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

/** Hex-encoded 32-byte pepper for `hashClientSecret` (`CLIENT_SECRET_PEPPER`). */
export const LOCAL_DEV_CLIENT_SECRET_PEPPER =
  'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

export const LOCAL_DEV_ADMIN_EMAIL = 'admin@authbase.local';
export const LOCAL_DEV_ADMIN_PASSWORD = 'authbase-admin-dev-password';
export const LOCAL_DEV_ADMIN_NAME = 'AuthBase Admin';

export const LOCAL_DEV_USER_EMAIL = 'user@authbase.local';
export const LOCAL_DEV_USER_PASSWORD = 'authbase-user-dev-password';
export const LOCAL_DEV_USER_NAME = 'AuthBase User';

export const LOCAL_DEV_DEMO_APP_1_CLIENT_ID = 'demo-app-1';
export const LOCAL_DEV_DEMO_APP_1_CLIENT_SECRET =
  'ab_sec_local_dev_demo_app_1_client_secret_devlocal';

export const LOCAL_DEV_DEMO_APP_2_CLIENT_ID = 'demo-app-2';
export const LOCAL_DEV_DEMO_APP_2_CLIENT_SECRET =
  'ab_sec_local_dev_demo_app_2_client_secret_devlocal';
