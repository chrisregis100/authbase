import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LoginForm } from '../src/components/login-form.js';
import { INTERRUPTED_LOGIN_TITLE, INVALID_CREDENTIALS_MESSAGE } from '../src/lib/messages.js';

afterEach(() => {
  vi.unstubAllGlobals();
  document.cookie = 'authbase_csrf=; Max-Age=0';
});

describe('LoginForm A28', () => {
  it('shows the same generic message after INVALID_CREDENTIALS', async () => {
    document.cookie = 'authbase_csrf=test-csrf';
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url === '/api/v1/auth/session') {
        return jsonResponse(200, { authenticated: false });
      }
      if (url === '/api/v1/auth/login') {
        return jsonResponse(401, {
          code: 'INVALID_CREDENTIALS',
          message: 'Identifiants invalides.',
          requestId: 'req_test',
        });
      }
      return jsonResponse(500, {
        code: 'INTERNAL_ERROR',
        message: 'unexpected',
        requestId: 'req_unexpected',
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(<LoginForm />);

    await waitFor(() => {
      expect(screen.getByLabelText(/Email/)).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText(/Email/), 'user@example.com');
    await user.type(screen.getByLabelText(/Mot de passe/), 'wrong-password-value');
    await user.click(screen.getByRole('button', { name: 'Se connecter' }));

    expect(await screen.findByText(INVALID_CREDENTIALS_MESSAGE)).toBeInTheDocument();
    expect(screen.queryByText(/verrouill/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/minute/i)).not.toBeInTheDocument();
  });
});

describe('LoginForm invalid interaction', () => {
  it('shows the interrupted screen and never the standalone form', () => {
    render(<LoginForm interactionUid="not a uid" />);
    expect(screen.getByRole('heading', { name: INTERRUPTED_LOGIN_TITLE })).toBeInTheDocument();
    expect(screen.queryByLabelText(/Email/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Se connecter' })).not.toBeInTheDocument();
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
