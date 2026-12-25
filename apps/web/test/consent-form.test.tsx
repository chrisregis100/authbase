import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ConsentForm } from '../src/components/consent-form.js';
import { INTERRUPTED_LOGIN_TITLE } from '../src/lib/messages.js';

afterEach(() => {
  vi.unstubAllGlobals();
  document.cookie = 'authbase_csrf=; Max-Age=0';
});

describe('ConsentForm', () => {
  it('shows the interrupted screen for an invalid interaction uid', () => {
    render(<ConsentForm interactionUid="not a uid" />);
    expect(screen.getByRole('heading', { name: INTERRUPTED_LOGIN_TITLE })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Autoriser' })).not.toBeInTheDocument();
  });

  it('shows incremental consent and submits every known requested scope', async () => {
    document.cookie = 'authbase_csrf=test-csrf';
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url === '/api/v1/auth/session') {
        return jsonResponse(200, {
          authenticated: true,
          user: {
            id: '0193f0c0-7c3a-7a1e-8c2b-1a2b3c4d5e6f',
            email: 'user@example.com',
            name: 'Ada',
            avatarUrl: null,
            role: 'user',
            emailVerified: true,
            mfaEnabled: false,
          },
          session: {
            id: '0193f0c0-7c3a-7a1e-8c2b-1a2b3c4d5e70',
            amr: ['pwd'],
            authTime: '2026-12-25T12:00:00.000Z',
            expiresAt: '2026-12-26T12:00:00.000Z',
          },
        });
      }
      if (url === '/api/v1/interactions/consentUid1') {
        return jsonResponse(200, {
          uid: 'consentUid1',
          prompt: { name: 'consent', reasons: ['consent_required'] },
          params: { scope: 'openid profile email' },
          client: {
            clientId: 'demo-app-1',
            name: 'Demo App',
            description: null,
            logoUrl: null,
            domain: 'https://app.example',
            isFirstParty: true,
          },
          requestedScopes: [
            {
              name: 'openid',
              label: 'Confirmer votre identité',
              description: 'Identité',
              alreadyGranted: true,
            },
            {
              name: 'profile',
              label: 'Consulter votre nom et photo de profil',
              description: 'Profil',
              alreadyGranted: true,
            },
            {
              name: 'email',
              label: 'Consulter votre adresse email et son statut de vérification',
              description: 'Email',
              alreadyGranted: false,
            },
          ],
          user: {
            id: '0193f0c0-7c3a-7a1e-8c2b-1a2b3c4d5e6f',
            email: 'user@example.com',
            name: 'Ada',
            avatarUrl: null,
            emailVerified: true,
          },
        });
      }
      if (url === '/api/v1/interactions/consentUid1/consent') {
        return jsonResponse(200, {
          status: 'redirect',
          redirectTo: '/oauth/authorize/consentUid1',
        });
      }
      return jsonResponse(500, {
        code: 'INTERNAL_ERROR',
        message: `unexpected ${url} ${init?.method ?? 'GET'}`,
        requestId: 'req_unexpected',
      });
    });
    vi.stubGlobal('fetch', fetchMock);
    const assign = vi.fn();
    vi.stubGlobal('location', { assign });

    const user = userEvent.setup();
    render(<ConsentForm interactionUid="consentUid1" />);

    expect(await screen.findByText('Nouvelles permissions demandées')).toBeInTheDocument();
    expect(screen.getByText('Déjà autorisées')).toBeInTheDocument();
    expect(screen.getAllByText('Officielle').length).toBeGreaterThan(0);

    await user.click(screen.getByRole('button', { name: 'Autoriser' }));

    await waitFor(() => {
      expect(assign).toHaveBeenCalledWith('/oauth/authorize/consentUid1');
    });

    const consentCall = fetchMock.mock.calls.find(
      (call) => requestUrl(call[0]) === '/api/v1/interactions/consentUid1/consent',
    );
    expect(consentCall).toBeDefined();
    const body = consentCall?.[1]?.body;
    expect(typeof body).toBe('string');
    if (typeof body !== 'string') {
      throw new Error('expected a JSON consent body');
    }
    expect(JSON.parse(body)).toEqual({
      approvedScopes: ['openid', 'profile', 'email'],
    });
  });
});

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.href;
  }
  return input.url;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}
