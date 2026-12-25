import type { EndpointName } from '../src/index.js';

export interface EndpointInputs {
  params?: Record<string, unknown>;
  query?: Record<string, unknown>;
  body?: Record<string, unknown>;
}

export const USER_ID = '019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f6';
export const CLIENT_UUID = '019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f7';
export const SESSION_ID = '019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f8';
export const VALID_PASSWORD = 'correct horse battery staple';

const credentials = { email: 'ada@example.com', password: VALID_PASSWORD };

/** A valid request for each endpoint; an endpoint without input maps to an empty object. */
export const validInputs: Record<EndpointName, EndpointInputs> = {
  healthz: {},
  readyz: {},
  getCsrfToken: {},
  getSession: {},
  register: { body: { ...credentials, name: 'Ada Lovelace' } },
  login: { body: { ...credentials, rememberMe: true } },
  logout: {},
  verifyEmail: { body: { token: 'verification-token' } },
  resendVerification: { body: { email: 'ada@example.com' } },
  forgotPassword: { body: { email: 'ada@example.com' } },
  resetPassword: { body: { token: 'reset-token', newPassword: VALID_PASSWORD } },
  getInteraction: { params: { uid: 'Xq3vJ8m2' } },
  interactionLogin: { params: { uid: 'Xq3vJ8m2' }, body: credentials },
  interactionConsent: {
    params: { uid: 'Xq3vJ8m2' },
    body: { approvedScopes: ['openid', 'profile'] },
  },
  interactionAbort: { params: { uid: 'Xq3vJ8m2' } },
  getProfile: {},
  updateProfile: { body: { name: 'Ada', avatarUrl: 'https://cdn.example.com/ada.png' } },
  changePassword: {
    body: { currentPassword: 'previous password value', newPassword: VALID_PASSWORD },
  },
  listSessions: {},
  revokeSession: { params: { sessionId: SESSION_ID } },
  revokeSessions: { query: { scope: 'all' } },
  listAuthorizedApps: {},
  revokeAuthorizedApp: { params: { clientId: 'demo-app-1' } },
  listClients: { query: { limit: '10', status: 'active', search: 'demo' } },
  createClient: {
    body: {
      name: 'Demo App 1',
      clientType: 'confidential',
      redirectUris: ['https://app1.example.com/callback'],
      allowedScopes: ['openid', 'profile', 'email'],
      grantTypes: ['authorization_code', 'refresh_token'],
    },
  },
  getClient: { params: { id: CLIENT_UUID } },
  updateClient: { params: { id: CLIENT_UUID }, body: { status: 'disabled' } },
  deleteClient: { params: { id: CLIENT_UUID } },
  rotateClientSecret: { params: { id: CLIENT_UUID }, body: { gracePeriodHours: 0 } },
  listAuditLogs: {
    query: {
      limit: '50',
      eventType: 'auth.login_failed',
      actorUserId: USER_ID,
      clientId: 'demo-app-1',
      outcome: 'failure',
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-25T00:00:00Z',
    },
  },
  listSigningKeys: {},
  rotateSigningKey: { body: { action: 'prepare_next', algorithm: 'ES256' } },
  revokeSigningKey: {
    params: { kid: 'key-2026-12' },
    body: { reason: 'Suspected compromise of the signing host.' },
  },
};
