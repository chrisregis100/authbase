interface MailpitList {
  readonly messages: ReadonlyArray<{
    readonly ID: string;
    readonly To: ReadonlyArray<{ readonly Address: string }>;
    readonly Subject: string;
  }>;
}

interface MailpitMessage {
  readonly Text: string;
  readonly HTML: string;
  readonly Subject: string;
}

export async function waitForVerificationUrl(input: {
  readonly mailpitOrigin: string;
  readonly to: string;
}): Promise<string> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const messages = await listMessagesFor(input.mailpitOrigin, input.to);
    for (const summary of messages) {
      const message = await readMessage(input.mailpitOrigin, summary.ID);
      const match = /https?:\/\/[^\s"'<>]+/.exec(`${message.Text}\n${message.HTML}`);
      if (match !== null && match[0].includes('verify-email')) {
        return match[0];
      }
    }
    await delay(200);
  }
  throw new Error(`verification email for ${input.to} was not received`);
}

export async function waitForLockoutEmail(input: {
  readonly mailpitOrigin: string;
  readonly to: string;
}): Promise<string> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const messages = await listMessagesFor(input.mailpitOrigin, input.to);
    for (const summary of messages) {
      const message = await readMessage(input.mailpitOrigin, summary.ID);
      const text = `${message.Subject}\n${message.Text}\n${message.HTML}`;
      if (/verrouill/i.test(text)) {
        return text;
      }
    }
    await delay(200);
  }
  throw new Error(`lockout email for ${input.to} was not received`);
}

export function tokenFromVerifyUrl(verifyUrl: string): string {
  const token = new URL(verifyUrl).searchParams.get('token');
  if (token === null || token.length === 0) {
    throw new Error('verification URL did not contain a token');
  }
  return token;
}

async function listMessagesFor(
  mailpitOrigin: string,
  to: string,
): Promise<MailpitList['messages']> {
  const response = await fetch(`${mailpitOrigin}/api/v1/messages`);
  if (!response.ok) {
    throw new Error(`Mailpit list failed: ${String(response.status)}`);
  }
  const list = (await response.json()) as MailpitList;
  return list.messages.filter((message) =>
    message.To.some((recipient) => recipient.Address.toLowerCase() === to.toLowerCase()),
  );
}

async function readMessage(mailpitOrigin: string, id: string): Promise<MailpitMessage> {
  const detail = await fetch(`${mailpitOrigin}/api/v1/message/${id}`);
  if (!detail.ok) {
    throw new Error(`Mailpit message fetch failed: ${String(detail.status)}`);
  }
  return (await detail.json()) as MailpitMessage;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
