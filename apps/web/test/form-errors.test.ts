import { describe, expect, it } from 'vitest';

import { apiErrorMessage } from '../src/lib/form-errors.js';
import { CSRF_INVALID_MESSAGE } from '../src/lib/messages.js';

describe('apiErrorMessage', () => {
  it('keeps CSRF and email-verification messages on HTTP 403', () => {
    expect(
      apiErrorMessage(
        {
          code: 'CSRF_INVALID',
          message: 'csrf',
          requestId: 'req_csrf',
        },
        403,
      ),
    ).toBe(CSRF_INVALID_MESSAGE);
    expect(
      apiErrorMessage(
        {
          code: 'EMAIL_NOT_VERIFIED',
          message: 'email',
          requestId: 'req_email',
        },
        403,
      ),
    ).toBe('Vérifiez votre adresse email avant de continuer.');
  });
});
