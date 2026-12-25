import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { InterruptedLogin } from '../src/components/interrupted-login.js';
import { INTERRUPTED_LOGIN_TITLE } from '../src/lib/messages.js';

describe('InterruptedLogin', () => {
  it('shows the interrupted screen without a form or query-derived links', () => {
    render(<InterruptedLogin />);
    expect(screen.getByRole('heading', { name: INTERRUPTED_LOGIN_TITLE })).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(screen.queryByText(/interaction=/i)).not.toBeInTheDocument();
  });
});
