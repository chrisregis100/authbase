export interface EmailLogFields {
  readonly template?: string;
  readonly provider?: string;
  readonly messageId?: string;
  readonly err?: { readonly name: string; readonly code?: string };
}

export interface EmailLogger {
  info(fields: EmailLogFields, message: string): void;
  error(fields: EmailLogFields, message: string): void;
}

export const silentLogger: EmailLogger = {
  info() {
    return;
  },
  error() {
    return;
  },
};
