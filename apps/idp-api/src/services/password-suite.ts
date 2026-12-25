import {
  createDummyPasswordHash,
  hashPassword,
  passwordHashNeedsRehash,
  verifyPassword,
} from '@authbase/crypto';

export interface PasswordVerifyCall {
  readonly memoryCostKiB: number;
  readonly kind: 'account' | 'dummy';
}

export interface PasswordCrypto {
  hash(password: string, memoryCostKiB: number): Promise<string>;
  verify(password: string, passwordHash: string): Promise<boolean>;
  createDummy(memoryCostKiB: number): Promise<string>;
  needsRehash(passwordHash: string, memoryCostKiB: number): boolean;
  isUsableHash(passwordHash: string): boolean;
}

export const defaultPasswordCrypto: PasswordCrypto = {
  hash: (password, memoryCostKiB) => hashPassword(password, { memoryCostKiB }),
  verify: (password, passwordHash) => verifyPassword(password, passwordHash),
  createDummy: (memoryCostKiB) => createDummyPasswordHash({ memoryCostKiB }),
  needsRehash: (passwordHash, memoryCostKiB) =>
    passwordHashNeedsRehash(passwordHash, { memoryCostKiB }),
  isUsableHash: (passwordHash) => {
    try {
      passwordHashNeedsRehash(passwordHash);
      return true;
    } catch {
      return false;
    }
  },
};

export interface AuthRuntime {
  readonly configuredMemoryCostKiB: number;
  readonly costsInUse: readonly number[];
  readonly dummyHashes: ReadonlyMap<number, string>;
  readonly crypto: PasswordCrypto;
  onVerify?: (call: PasswordVerifyCall) => void;
}

export async function prepareAuthRuntime(options: {
  readonly memoryCostKiB: number;
  readonly otherMemoryCostsKiB: readonly number[];
  readonly crypto?: PasswordCrypto;
}): Promise<AuthRuntime> {
  const crypto = options.crypto ?? defaultPasswordCrypto;
  const costsInUse = [options.memoryCostKiB, ...options.otherMemoryCostsKiB].toSorted(
    (left, right) => left - right,
  );
  const dummyHashes = new Map<number, string>();
  for (const cost of costsInUse) {
    dummyHashes.set(cost, await crypto.createDummy(cost));
  }
  return {
    configuredMemoryCostKiB: options.memoryCostKiB,
    costsInUse,
    dummyHashes,
    crypto,
  };
}

export function readStoredMemoryCost(passwordHash: string): number | undefined {
  const match = /\$m=([0-9]+),/.exec(passwordHash);
  if (match === null) {
    return undefined;
  }
  const value = Number(match[1]);
  return Number.isInteger(value) ? value : undefined;
}

export interface LoginVerificationResult {
  readonly matched: boolean;
  readonly storedHashUsable: boolean;
}

/**
 * Runs the `SEC-03` verification suite: one Argon2id verification per cost in
 * use, in ascending order, then the stored hash when its cost is not in use.
 */
export async function runLoginVerificationSuite(options: {
  readonly runtime: AuthRuntime;
  readonly password: string;
  readonly storedHash: string | undefined;
}): Promise<LoginVerificationResult> {
  const { runtime, password, storedHash } = options;
  const storedCost = storedHash === undefined ? undefined : readStoredMemoryCost(storedHash);
  const storedUsable =
    storedHash !== undefined && storedCost !== undefined && runtime.crypto.isUsableHash(storedHash);

  let matched = false;
  for (const cost of runtime.costsInUse) {
    const useAccountHash = storedUsable && storedCost === cost;
    const hash = useAccountHash ? storedHash : runtime.dummyHashes.get(cost);
    if (hash === undefined) {
      throw new Error('missing dummy password hash');
    }
    runtime.onVerify?.({ memoryCostKiB: cost, kind: useAccountHash ? 'account' : 'dummy' });
    const verified = await verifyWithoutThrowing(runtime, password, hash);
    if (useAccountHash) {
      matched = verified;
    }
  }

  if (storedUsable && !runtime.costsInUse.includes(storedCost)) {
    runtime.onVerify?.({ memoryCostKiB: storedCost, kind: 'account' });
    matched = await verifyWithoutThrowing(runtime, password, storedHash);
  }

  return { matched: storedUsable && matched, storedHashUsable: storedUsable };
}

async function verifyWithoutThrowing(
  runtime: AuthRuntime,
  password: string,
  passwordHash: string,
): Promise<boolean> {
  try {
    return await runtime.crypto.verify(password, passwordHash);
  } catch {
    return false;
  }
}
