import { describe, expect, it } from 'vitest';

import {
  LOCAL_DEV_CLIENT_SECRET_PEPPER,
  LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1,
} from './dev-credentials.js';
import { resolveDevelopmentSeedSecrets } from './seed.js';

const OTHER_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const OTHER_PEPPER = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

describe('resolveDevelopmentSeedSecrets', () => {
  it('uses the documented local throwaway keys when the environment is empty', () => {
    const secrets = resolveDevelopmentSeedSecrets({});

    expect(Buffer.from(secrets.masterEncryptionKeyV1).toString('hex')).toBe(
      LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1,
    );
    expect(Buffer.from(secrets.clientSecretPepper).toString('hex')).toBe(
      LOCAL_DEV_CLIENT_SECRET_PEPPER,
    );
  });

  it('reads MASTER_ENCRYPTION_KEY_V1 and CLIENT_SECRET_PEPPER from the environment', () => {
    const secrets = resolveDevelopmentSeedSecrets({
      MASTER_ENCRYPTION_KEY_V1: OTHER_KEY,
      CLIENT_SECRET_PEPPER: OTHER_PEPPER,
    });

    expect(Buffer.from(secrets.masterEncryptionKeyV1).toString('hex')).toBe(OTHER_KEY);
    expect(Buffer.from(secrets.clientSecretPepper).toString('hex')).toBe(OTHER_PEPPER);
  });

  it.each(['MASTER_ENCRYPTION_KEY_V1', 'CLIENT_SECRET_PEPPER'] as const)(
    'refuses a malformed %s without quoting its value',
    (name) => {
      const value = 'not-a-hex-key-value';
      expect(() => resolveDevelopmentSeedSecrets({ [name]: value })).toThrow(
        `${name} must be 64 hexadecimal characters (32 bytes).`,
      );
      try {
        resolveDevelopmentSeedSecrets({ [name]: value });
      } catch (error) {
        expect(String(error)).not.toContain(value);
      }
    },
  );
});
