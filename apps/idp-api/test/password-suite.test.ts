import { describe, expect, it } from 'vitest';

import {
  prepareAuthRuntime,
  runLoginVerificationSuite,
  type PasswordCrypto,
  type PasswordVerifyCall,
} from '../src/services/password-suite.js';

function fakeCrypto(): PasswordCrypto & { hashes: string[] } {
  const hashes: string[] = [];
  return {
    hashes,
    hash(password, memoryCostKiB) {
      const value = `$argon2id$v=19$m=${memoryCostKiB},t=3,p=1$fake$${password}`;
      hashes.push(value);
      return Promise.resolve(value);
    },
    verify(password, passwordHash) {
      return Promise.resolve(passwordHash.endsWith(`$${password}`));
    },
    createDummy(memoryCostKiB) {
      return Promise.resolve(`$argon2id$v=19$m=${memoryCostKiB},t=3,p=1$dummy$dummy-password`);
    },
    needsRehash() {
      return false;
    },
    isUsableHash(passwordHash) {
      return passwordHash.startsWith('$argon2id$v=19$');
    },
  };
}

describe('SEC-03 login verification suite', () => {
  it('verifies dummy hashes at every configured cost when the account is missing', async () => {
    const crypto = fakeCrypto();
    const runtime = await prepareAuthRuntime({
      memoryCostKiB: 65_536,
      otherMemoryCostsKiB: [19_456],
      crypto,
    });
    const calls: PasswordVerifyCall[] = [];
    runtime.onVerify = (call) => {
      calls.push(call);
    };

    const result = await runLoginVerificationSuite({
      runtime,
      password: 'violet-orbit-lantern-92',
      storedHash: undefined,
    });

    expect(result).toEqual({ matched: false, storedHashUsable: false });
    expect(calls).toEqual([
      { memoryCostKiB: 19_456, kind: 'dummy' },
      { memoryCostKiB: 65_536, kind: 'dummy' },
    ]);
  });

  it('verifies the account hash at its cost and dummy hashes at the others', async () => {
    const crypto = fakeCrypto();
    const runtime = await prepareAuthRuntime({
      memoryCostKiB: 65_536,
      otherMemoryCostsKiB: [19_456],
      crypto,
    });
    const storedHash = await crypto.hash('violet-orbit-lantern-92', 19_456);
    const calls: PasswordVerifyCall[] = [];
    runtime.onVerify = (call) => {
      calls.push(call);
    };

    const result = await runLoginVerificationSuite({
      runtime,
      password: 'violet-orbit-lantern-92',
      storedHash,
    });

    expect(result).toEqual({ matched: true, storedHashUsable: true });
    expect(calls).toEqual([
      { memoryCostKiB: 19_456, kind: 'account' },
      { memoryCostKiB: 65_536, kind: 'dummy' },
    ]);
  });

  it('never verifies a stored hash outside SEC-03 parameters', async () => {
    const crypto = fakeCrypto();
    const runtime = await prepareAuthRuntime({
      memoryCostKiB: 19_456,
      otherMemoryCostsKiB: [],
      crypto,
    });
    const calls: PasswordVerifyCall[] = [];
    runtime.onVerify = (call) => {
      calls.push(call);
    };

    const result = await runLoginVerificationSuite({
      runtime,
      password: 'violet-orbit-lantern-92',
      storedHash: '$argon2i$v=19$m=19456,t=3,p=1$fake$violet-orbit-lantern-92',
    });

    expect(result.matched).toBe(false);
    expect(result.storedHashUsable).toBe(false);
    expect(calls).toEqual([{ memoryCostKiB: 19_456, kind: 'dummy' }]);
  });

  it('treats a hash with non-SEC-03 time cost as unusable instead of throwing', async () => {
    const runtime = await prepareAuthRuntime({
      memoryCostKiB: 19_456,
      otherMemoryCostsKiB: [],
    });
    const storedHash = (await runtime.crypto.hash('violet-orbit-lantern-92', 19_456)).replace(
      't=3',
      't=1',
    );
    const calls: PasswordVerifyCall[] = [];
    runtime.onVerify = (call) => {
      calls.push(call);
    };

    await expect(
      runLoginVerificationSuite({
        runtime,
        password: 'violet-orbit-lantern-92',
        storedHash,
      }),
    ).resolves.toEqual({ matched: false, storedHashUsable: false });
    expect(calls).toEqual([{ memoryCostKiB: 19_456, kind: 'dummy' }]);
  });

  it('propagates dummy-hash verification failures instead of treating them as bad credentials', async () => {
    const crypto = fakeCrypto();
    crypto.verify = () => Promise.reject(new Error('argon2 verify failed'));
    const runtime = await prepareAuthRuntime({
      memoryCostKiB: 19_456,
      otherMemoryCostsKiB: [],
      crypto,
    });

    await expect(
      runLoginVerificationSuite({
        runtime,
        password: 'violet-orbit-lantern-92',
        storedHash: undefined,
      }),
    ).rejects.toThrow('argon2 verify failed');
  });
});
