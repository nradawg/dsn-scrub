/*
 * Public entry points.
 *
 * scrubUrl takes exactly one URL or DSN and either scrubs it or throws a
 * DsnScrubError explaining why it refused. It throws rather than returning
 * the input unchanged because a scrubber that silently passes through what it
 * could not parse is a scrubber that leaks exactly when the input is weird,
 * and weird inputs are where the passwords are.
 *
 * scrubText takes free form text (a log line, an error message, a stack
 * trace) and scrubs every URL shaped token plus keyword style connection
 * string passwords. It never throws on content, only on non-string input,
 * because a formatter in a logging pipeline must not turn a scrubbing
 * question into a crash.
 */

import { scrubAuthority } from "./authority.js";
import { buildSecretKeySet, scrubTrailer } from "./params.js";

export interface ScrubOptions {
  /**
   * Replacement text for masked values. Fixed width by design: the mask must
   * not reveal the length of what it replaced. Defaults to "*****".
   */
  mask?: string;
  /**
   * Also mask the username in "user:password" userinfo. Off by default
   * because the username usually identifies which service connected, which is
   * exactly what an on-call engineer needs from a log line. Usernames that
   * cannot be proven to be usernames are masked regardless of this flag.
   */
  maskUsername?: boolean;
  /**
   * Extra query and fragment parameter names to mask, added to
   * DEFAULT_SECRET_PARAMS. Matched with the same normalisation as the
   * defaults (case, ".", "-", "_", and percent encoding are ignored).
   */
  secretParams?: readonly string[];
}

export type DsnScrubErrorCode = "NOT_A_STRING" | "EMPTY_INPUT" | "UNSAFE_INPUT" | "NO_SCHEME";

export class DsnScrubError extends Error {
  readonly code: DsnScrubErrorCode;
  constructor(code: DsnScrubErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = "DsnScrubError";
  }
}

const DEFAULT_MASK = "*****";

/*
 * Scheme detection anchors everything. Only after "scheme://" is located can
 * the authority be bounded, and only inside the authority can the userinfo
 * question be asked. The pattern follows RFC 3986: a letter, then letters,
 * digits, "+", ".", or "-".
 */
const SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

/** Core pipeline shared by scrubUrl and scrubText; input is pre-validated. */
function scrubUrlCore(
  url: string,
  schemeEnd: number,
  mask: string,
  maskUsername: boolean,
  secrets: ReadonlySet<string>,
): string {
  const rest = url.slice(schemeEnd);
  const auth = scrubAuthority(rest, mask, maskUsername);
  return url.slice(0, schemeEnd) + auth.text + scrubTrailer(rest.slice(auth.nextIndex), secrets, mask);
}

/**
 * Scrub a single connection string or URL. Throws DsnScrubError when the
 * input is not something it can safely treat as one URL.
 */
export function scrubUrl(url: string, options: ScrubOptions = {}): string {
  if (typeof url !== "string") {
    throw new DsnScrubError(
      "NOT_A_STRING",
      `scrubUrl expected a string but received ${typeof url}. A non-string value cannot be scanned for credentials, and passing it through untouched could hand a secret straight to a log. Convert the value to a string before calling, or fix the call site that produced it.`,
    );
  }
  if (url.length === 0) {
    throw new DsnScrubError(
      "EMPTY_INPUT",
      "scrubUrl received an empty string. An empty string is never a connection string, so this almost always means the real DSN was lost somewhere upstream, and returning it silently would hide that bug. Pass the actual connection string or URL.",
    );
  }
  if (/[\s\u0000-\u001f\u007f]/.test(url)) {
    throw new DsnScrubError(
      "UNSAFE_INPUT",
      "scrubUrl received input containing whitespace or control characters, which cannot appear inside a single URL. This usually means a whole log line or error message was passed where one URL was expected, and guessing at URL boundaries inside free text risks leaving part of a password unmasked. Use scrubText for free-form text.",
    );
  }
  if (!SCHEME_RE.test(url)) {
    throw new DsnScrubError(
      "NO_SCHEME",
      'scrubUrl could not find a scheme followed by "://" at the start of the input. Without that marker there is no reliable way to locate the authority section where credentials live, and masking the wrong bytes is worse than refusing. Pass a full URL such as "postgres://user:pw@host/db", or use scrubText to scan free-form text, which also handles keyword style connection strings like "host=db password=x".',
    );
  }
  // SCHEME_RE.test guarantees the first "://" is the scheme separator.
  const schemeEnd = url.indexOf("://") + 3;
  const mask = options.mask ?? DEFAULT_MASK;
  const secrets = buildSecretKeySet(options.secretParams);
  return scrubUrlCore(url, schemeEnd, mask, options.maskUsername ?? false, secrets);
}

/*
 * Token extraction for free text. Quotes and angle brackets end a token
 * because log lines routinely wrap URLs in them; square brackets do not,
 * because bracketed IPv6 hosts are part of the URL itself.
 */
const URL_TOKEN_RE = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'`<>]+/g;

/*
 * Keyword style passwords in free text: libpq conninfo strings
 * ("host=db password=hunter2"), ODBC strings ("Server=x;Pwd=y;Database=z"),
 * and environment dumps ("PGPASSWORD=..."). The key pattern matches any
 * identifier containing "password", "passwd", or "pwd", which deliberately
 * catches prefixed forms like DB_PASSWORD and MYSQL_PWD. Only the password
 * family is scrubbed in free text; the wide DEFAULT_SECRET_PARAMS list would
 * mass produce false positives outside URL context, where "key=" and "auth="
 * mean many things.
 *
 * The value is either a single quoted string (libpq quoting, with backslash
 * escapes) or a run of characters that stops at whitespace and ";" so that
 * ODBC's "Pwd=x;Database=y" does not swallow the next field.
 */
const KEYWORD_RE = /\b([A-Za-z0-9_]*(?:password|passwd|pwd)[A-Za-z0-9_]*)(\s*=\s*)('(?:[^'\\]|\\.)*'|[^\s;]+)/gi;

function countChar(s: string, ch: string): number {
  return s.split(ch).length - 1;
}

/**
 * Trim trailing prose punctuation off an extracted token. A DSN at the end of
 * a sentence arrives as "postgres://h/db." and the "." belongs to the
 * sentence, not the path. Closing brackets are trimmed only when unbalanced,
 * so "(see scheme://h/db)" loses its ")" while an IPv6 "[::1]" keeps its "]".
 */
function trimToken(token: string): string {
  let t = token;
  for (;;) {
    const before = t;
    t = t.replace(/[.,;:!?]+$/, "");
    while (t.endsWith(")") && countChar(t, "(") < countChar(t, ")")) t = t.slice(0, -1);
    while (t.endsWith("]") && countChar(t, "[") < countChar(t, "]")) t = t.slice(0, -1);
    if (t === before) break;
  }
  return t;
}

/**
 * Scrub every URL shaped token and every keyword style password inside a
 * block of free text. Content never throws; only a non-string input does.
 */
export function scrubText(text: string, options: ScrubOptions = {}): string {
  if (typeof text !== "string") {
    throw new DsnScrubError(
      "NOT_A_STRING",
      `scrubText expected a string but received ${typeof text}. A non-string value cannot be scanned for credentials, and passing it through untouched could hand a secret straight to a log. Convert the value to a string before calling, or fix the call site that produced it.`,
    );
  }
  const mask = options.mask ?? DEFAULT_MASK;
  const maskUsername = options.maskUsername ?? false;
  const secrets = buildSecretKeySet(options.secretParams);

  let out = text.replace(URL_TOKEN_RE, (raw) => {
    const token = trimToken(raw);
    const dropped = raw.slice(token.length);
    if (!SCHEME_RE.test(token)) return raw;
    const schemeEnd = token.indexOf("://") + 3;
    return scrubUrlCore(token, schemeEnd, mask, maskUsername, secrets) + dropped;
  });

  out = out.replace(KEYWORD_RE, (_whole: string, key: string, sep: string, value: string) => {
    // A bare value at the end of a sentence drags its punctuation along, so
    // hand the punctuation back to the sentence instead of masking it.
    const punct = value.startsWith("'") ? "" : (value.match(/[.,:!?)\]]+$/)?.[0] ?? "");
    return key + sep + mask + punct;
  });

  return out;
}

/**
 * A scrubbed, serialisable snapshot of an Error. It is a plain object rather
 * than an Error on purpose: mutating the caller's error could break upstream
 * handlers that inspect the original message, and constructing a new Error
 * would capture a fresh stack here instead of carrying the scrubbed one. A
 * plain object is unambiguous about exactly which strings were scrubbed.
 */
export interface ScrubbedError {
  name: string;
  message: string;
  stack?: string;
  cause?: ScrubbedError;
}

function stringifySafely(value: unknown): string {
  // Crash paths are exactly where hostile objects show up, and a toString
  // that throws inside the crash reporter would replace the real error with
  // a scrubbing error. Refusing to print is safer than crashing the handler.
  try {
    return String(value);
  } catch {
    return "[value that could not be converted to a string]";
  }
}

function scrubErrorInner(err: unknown, options: ScrubOptions, seen: Set<Error>): ScrubbedError {
  if (err instanceof Error) {
    if (seen.has(err)) {
      // Error.cause chains can be circular (a wraps b wraps a). Without this
      // guard the walk never terminates, and a crash reporter that hangs is
      // worse than the crash it was reporting.
      return { name: err.name, message: "[circular error cause chain truncated here]" };
    }
    seen.add(err);
    const out: ScrubbedError = { name: err.name, message: scrubText(err.message, options) };
    // Driver errors routinely embed the DSN in the stack's first line (it
    // repeats the message) and sometimes in frame paths, so the whole stack
    // gets the same treatment as the message.
    if (typeof err.stack === "string") out.stack = scrubText(err.stack, options);
    if (err.cause !== undefined) out.cause = scrubErrorInner(err.cause, options, seen);
    return out;
  }
  // Anything can be thrown in JavaScript. A thrown string or object still
  // reaches the crash report, so it still gets scrubbed.
  return {
    name: "NonError",
    message: scrubText(typeof err === "string" ? err : stringifySafely(err), options),
  };
}

/**
 * Scrub an error for a crash report: its message, its stack, and every link
 * of its cause chain, using the same rules as scrubText. Accepts anything a
 * catch block can receive and never throws on content.
 */
export function scrubError(err: unknown, options: ScrubOptions = {}): ScrubbedError {
  return scrubErrorInner(err, options, new Set());
}
