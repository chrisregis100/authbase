interface MailpitList {
  readonly messages: ReadonlyArray<{
    readonly ID: string;
    readonly To: ReadonlyArray<{ readonly Address: string }>;
    readonly Subject: string;
  }>;
}

interface MailpitMessage {
  readonly ID: string;
  readonly Text: string;
  readonly HTML: string;
  readonly Subject: string;
}

export async function waitForMailpitMessage(input: {
  readonly mailpitOrigin: string;
  readonly to: string;
  readonly subjectIncludes?: string;
  readonly timeoutMs?: number;
}): Promise<MailpitMessage> {
  const deadline = Date.now() + (input.timeoutMs ?? 10_000);
  while (Date.now() < deadline) {
    const found = await findMailpitMessage(input);
    if (found !== undefined) {
      return found;
    }
    await delay(200);
  }
  throw new Error(`Mailpit message for ${input.to} was not received`);
}

export async function findMailpitMessage(input: {
  readonly mailpitOrigin: string;
  readonly to: string;
  readonly subjectIncludes?: string;
}): Promise<MailpitMessage | undefined> {
  const response = await fetch(`${input.mailpitOrigin}/api/v1/messages`);
  if (!response.ok) {
    throw new Error(`Mailpit list failed: ${String(response.status)}`);
  }
  const list = (await response.json()) as MailpitList;
  const match = list.messages.find((message) => {
    const addressed = message.To.some(
      (recipient) => recipient.Address.toLowerCase() === input.to.toLowerCase(),
    );
    if (!addressed) {
      return false;
    }
    if (input.subjectIncludes === undefined) {
      return true;
    }
    return message.Subject.toLowerCase().includes(input.subjectIncludes.toLowerCase());
  });
  if (match === undefined) {
    return undefined;
  }
  const detail = await fetch(`${input.mailpitOrigin}/api/v1/message/${match.ID}`);
  if (!detail.ok) {
    throw new Error(`Mailpit message fetch failed: ${String(detail.status)}`);
  }
  return (await detail.json()) as MailpitMessage;
}

export function extractUrl(text: string): string {
  const match = /https?:\/\/[^\s"'<>]+/.exec(text);
  if (match === null) {
    throw new Error('no URL found in email body');
  }
  return match[0];
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
