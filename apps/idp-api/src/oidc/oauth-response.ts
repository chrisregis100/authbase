import type { ServerResponse } from 'node:http';

import type { RequestProto } from '../context.js';

type WriteCallback = (error?: Error | null) => void;
type WriteHeadArgs = Parameters<ServerResponse['writeHead']>;
type HeaderValue = number | string | string[] | undefined;

interface ResponseSnapshot {
  readonly statusCode: number;
  readonly statusMessage: string;
  readonly headers: ReadonlyArray<readonly [string, HeaderValue]>;
}

export interface HeldServerResponse {
  readonly finished: Promise<void>;
  peek(): { readonly statusCode: number; readonly body: string };
  flush(): Promise<void>;
  release(): void;
}

/**
 * Delays Node header/body flush so AuthBase can rewrite `Set-Cookie` and apply
 * `SEC-07` headers before the provider response leaves the process.
 */
export function holdServerResponse(outgoing: ServerResponse): HeldServerResponse {
  const originalWriteHead = outgoing.writeHead.bind(outgoing);
  const originalWrite = outgoing.write.bind(outgoing);
  const originalEnd = outgoing.end.bind(outgoing);
  const originalFlushHeaders = outgoing.flushHeaders.bind(outgoing);
  const snapshot = snapshotResponse(outgoing);

  const chunks: Buffer[] = [];
  let writeHeadArgs: WriteHeadArgs | undefined;
  let resolveFinished: (() => void) | undefined;
  let rejectFinished: ((error: Error) => void) | undefined;
  const finished = new Promise<void>((resolve, reject) => {
    resolveFinished = resolve;
    rejectFinished = reject;
  });
  let held = true;

  outgoing.writeHead = ((...args: WriteHeadArgs) => {
    if (!held) {
      return originalWriteHead(...args);
    }
    writeHeadArgs = args;
    return outgoing;
  }) as ServerResponse['writeHead'];

  outgoing.flushHeaders = () => {
    if (!held) {
      originalFlushHeaders();
    }
  };

  outgoing.write = ((
    chunk: unknown,
    encoding?: BufferEncoding | WriteCallback,
    callback?: WriteCallback,
  ) => {
    if (!held) {
      return writeChunk(originalWrite, chunk, encoding, callback);
    }
    if (chunk !== undefined && chunk !== null) {
      chunks.push(toBuffer(chunk, typeof encoding === 'string' ? encoding : undefined));
    }
    const done = typeof encoding === 'function' ? encoding : callback;
    done?.();
    return true;
  }) as ServerResponse['write'];

  outgoing.end = ((
    chunk?: unknown,
    encoding?: BufferEncoding | WriteCallback,
    callback?: WriteCallback,
  ) => {
    if (!held) {
      return endChunk(originalEnd, chunk, encoding, callback);
    }
    if (typeof chunk !== 'function' && chunk !== undefined && chunk !== null) {
      chunks.push(toBuffer(chunk, typeof encoding === 'string' ? encoding : undefined));
    }
    const done =
      typeof chunk === 'function' ? chunk : typeof encoding === 'function' ? encoding : callback;
    if (isWriteCallback(done)) {
      done();
    }
    resolveFinished?.();
    return outgoing;
  }) as ServerResponse['end'];

  outgoing.once('error', (error: Error) => {
    rejectFinished?.(error);
  });

  const restore = (): void => {
    if (!held) {
      return;
    }
    held = false;
    outgoing.writeHead = originalWriteHead;
    outgoing.write = originalWrite;
    outgoing.end = originalEnd;
    outgoing.flushHeaders = originalFlushHeaders;
  };

  return {
    finished,
    peek() {
      const statusFromHead =
        writeHeadArgs !== undefined && typeof writeHeadArgs[0] === 'number'
          ? writeHeadArgs[0]
          : outgoing.statusCode;
      return {
        statusCode: statusFromHead,
        body: Buffer.concat(chunks).toString('utf8'),
      };
    },
    release() {
      restore();
      chunks.length = 0;
      writeHeadArgs = undefined;
      restoreResponse(outgoing, snapshot);
    },
    async flush() {
      restore();
      await new Promise<void>((resolve, reject) => {
        outgoing.once('finish', resolve);
        outgoing.once('error', reject);
        if (writeHeadArgs !== undefined) {
          originalWriteHead(...writeHeadArgs);
        }
        for (const chunk of chunks) {
          originalWrite(chunk);
        }
        originalEnd();
      });
    },
  };
}

export function applyOauthSecurityHeaders(
  outgoing: ServerResponse,
  input: { readonly isProduction: boolean; readonly requestProto: RequestProto },
): void {
  outgoing.setHeader('X-Content-Type-Options', 'nosniff');
  outgoing.setHeader('X-Frame-Options', 'DENY');
  outgoing.setHeader('Referrer-Policy', 'no-referrer');
  outgoing.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  if (outgoing.getHeader('Cache-Control') === undefined) {
    outgoing.setHeader('Cache-Control', 'no-store');
  }
  if (outgoing.getHeader('Pragma') === undefined) {
    outgoing.setHeader('Pragma', 'no-cache');
  }
  if (input.isProduction && input.requestProto === 'https') {
    outgoing.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
}

function snapshotResponse(outgoing: ServerResponse): ResponseSnapshot {
  return {
    statusCode: outgoing.statusCode,
    statusMessage: outgoing.statusMessage,
    headers: outgoing.getHeaderNames().map((name) => [name, outgoing.getHeader(name)]),
  };
}

function restoreResponse(outgoing: ServerResponse, snapshot: ResponseSnapshot): void {
  if (outgoing.headersSent) {
    return;
  }
  outgoing.statusCode = snapshot.statusCode;
  outgoing.statusMessage = snapshot.statusMessage;
  const kept = new Set(snapshot.headers.map(([name]) => name.toLowerCase()));
  for (const name of outgoing.getHeaderNames()) {
    if (!kept.has(name.toLowerCase())) {
      outgoing.removeHeader(name);
    }
  }
  for (const [name, value] of snapshot.headers) {
    if (value !== undefined) {
      outgoing.setHeader(name, value);
    }
  }
}

function writeChunk(
  write: ServerResponse['write'],
  chunk: unknown,
  encoding?: BufferEncoding | WriteCallback,
  callback?: WriteCallback,
): boolean {
  const payload = asChunk(chunk);
  if (typeof encoding === 'function') {
    return write(payload, encoding);
  }
  if (typeof encoding === 'string') {
    return write(payload, encoding, callback);
  }
  return write(payload, callback);
}

function endChunk(
  end: ServerResponse['end'],
  chunk?: unknown,
  encoding?: BufferEncoding | WriteCallback,
  callback?: WriteCallback,
): ServerResponse {
  if (typeof chunk === 'function') {
    return end(chunk);
  }
  if (chunk === undefined) {
    return typeof encoding === 'function' ? end(encoding) : end(callback);
  }
  const payload = asChunk(chunk);
  if (typeof encoding === 'function') {
    return end(payload, encoding);
  }
  if (typeof encoding === 'string') {
    return end(payload, encoding, callback);
  }
  return end(payload, callback);
}

function isWriteCallback(value: unknown): value is WriteCallback {
  return typeof value === 'function';
}

function asChunk(chunk: unknown): string | Uint8Array {
  if (typeof chunk === 'string' || chunk instanceof Uint8Array) {
    return chunk;
  }
  throw new Error('unsupported response chunk');
}

function toBuffer(chunk: unknown, encoding?: BufferEncoding): Buffer {
  if (Buffer.isBuffer(chunk)) {
    return chunk;
  }
  if (chunk instanceof Uint8Array) {
    return Buffer.from(chunk);
  }
  if (typeof chunk === 'string') {
    return Buffer.from(chunk, encoding);
  }
  throw new Error('unsupported response chunk');
}
