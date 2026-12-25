import { loadTokenType } from './clean.js';

export enum Role {
  User = 'user',
  Admin = 'admin',
}

export function fireAndForget(): void {
  loadTokenType();
}

export function parse(input: string): unknown {
  const parsed: any = JSON.parse(input);
  return parsed;
}
