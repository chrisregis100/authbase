import { describe, expect, it, vi } from 'vitest';

import {
  createConsoleTransport,
  createEmailTransport,
  createResendTransport,
  createSmtpTransport,
  loadEmailConfig,
} from '../src/index.js';

const message = {
  from: 'AuthBase <no-reply@authbase.local>',
  to: 'user@example.test',
  subject: 'Test',
  html: '<p>Hello</p>',
  text: 'Hello',
};

describe('transport selection', () => {
  it('creates a console transport from console config', () => {
    const transport = createEmailTransport(loadEmailConfig({ EMAIL_PROVIDER: 'console' }));
    expect(transport.provider).toBe('console');
  });

  it('creates an smtp transport from smtp config', () => {
    const transport = createEmailTransport(loadEmailConfig({ EMAIL_PROVIDER: 'smtp' }));
    expect(transport.provider).toBe('smtp');
  });

  it('creates a Resend transport from resend config', () => {
    const transport = createEmailTransport(
      loadEmailConfig({
        EMAIL_PROVIDER: 'resend',
        RESEND_API_KEY: 're_test_key_not_a_real_secret',
      }),
    );
    expect(transport.provider).toBe('resend');
  });
});

describe('console transport', () => {
  it('writes the plain-text body for local development', async () => {
    const chunks: string[] = [];
    const transport = createConsoleTransport({
      write: (chunk) => {
        chunks.push(chunk);
      },
    });
    const result = await transport.send(message);
    expect(result.provider).toBe('console');
    expect(chunks.join('')).toContain('Hello');
    expect(chunks.join('')).toContain('user@example.test');
  });
});

describe('smtp transport', () => {
  it('forwards html and text to the transporter', async () => {
    const sendMail = vi.fn().mockResolvedValue({ messageId: '<smtp-1@mailpit>' });
    const transport = createSmtpTransport({
      smtp: { host: 'localhost', port: 1025 },
      transporter: { sendMail } as never,
    });
    const result = await transport.send(message);
    expect(result).toEqual({ provider: 'smtp', messageId: '<smtp-1@mailpit>' });
    expect(sendMail).toHaveBeenCalledWith(message);
  });

  it('maps transporter failures to a static delivery error', async () => {
    const sendMail = vi
      .fn()
      .mockRejectedValue(new Error('connect ECONNREFUSED smtp-secret-password'));
    const transport = createSmtpTransport({
      smtp: { host: 'localhost', port: 1025, pass: 'smtp-secret-password' },
      transporter: { sendMail } as never,
    });
    await expect(transport.send(message)).rejects.toMatchObject({
      name: 'EmailError',
      code: 'DELIVERY_FAILED',
      message: 'SMTP delivery failed',
    });
    try {
      await transport.send(message);
    } catch (error) {
      expect(String(error)).not.toContain('smtp-secret-password');
    }
  });
});

describe('Resend transport', () => {
  it('returns the provider message id', async () => {
    const send = vi.fn().mockResolvedValue({ data: { id: 're_msg_1' }, error: null });
    const transport = createResendTransport({
      apiKey: 're_test_key_not_a_real_secret',
      client: { emails: { send } },
    });
    await expect(transport.send(message)).resolves.toEqual({
      provider: 'resend',
      messageId: 're_msg_1',
    });
  });

  it('posts to the Resend HTTP API without putting the key in the error', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: false,
      json: () => Promise.resolve({ message: 'invalid re_test_key_not_a_real_secret' }),
    });
    vi.stubGlobal('fetch', fetchMock);
    const transport = createResendTransport({ apiKey: 're_test_key_not_a_real_secret' });
    try {
      await transport.send(message);
      expect.unreachable();
    } catch (error) {
      expect(error).toMatchObject({ code: 'DELIVERY_FAILED' });
      expect(String(error)).not.toContain('re_test_key_not_a_real_secret');
    }
    expect(fetchMock).toHaveBeenCalledOnce();
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.headers).toMatchObject({
      Authorization: 'Bearer re_test_key_not_a_real_secret',
    });
  });

  it('does not leak the API key when Resend fails', async () => {
    const send = vi.fn().mockRejectedValue(new Error('invalid re_test_key_not_a_real_secret'));
    const transport = createResendTransport({
      apiKey: 're_test_key_not_a_real_secret',
      client: { emails: { send } },
    });
    try {
      await transport.send(message);
      expect.unreachable();
    } catch (error) {
      expect(error).toMatchObject({ code: 'DELIVERY_FAILED', message: 'Resend delivery failed' });
      expect(String(error)).not.toContain('re_test_key_not_a_real_secret');
    }
  });
});
