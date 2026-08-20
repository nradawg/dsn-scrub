/*
 * Authority handling for DSN style URLs.
 *
 * Why this file exists: RFC 3986 says userinfo ends at the first "@" and that
 * "@" may not appear again inside the authority. Real database drivers do not
 * follow that rule. libpq, the WHATWG URL parser, and most driver URI parsers
 * split userinfo from host at the LAST "@" inside the authority, precisely so
 * that passwords can contain a literal "@" without percent encoding. A
 * scrubber that splits at the first "@" masks only the head of such a
 * password and prints the tail into the log line it was supposed to protect:
 * "postgres://app:p@ss@db.internal/x" becomes
 * "postgres://***:***@ss@db.internal/x", leaking "ss".
 *
 * Everything below is organised around two commitments. First, choose the
 * split that the consuming driver would choose, which means the last "@" of
 * the authority, with the authority bounded the way drivers bound it. Second,
 * when the candidate parsers disagree about which bytes are credentials, do
 * not guess: mask every byte that any of them would treat as a credential,
 * up to and including masking the entire authority.
 */

/** Result of scrubbing the authority component of a URL. */
export interface AuthorityScrub {
  /** The authority text to emit, already masked where masking was needed. */
  text: string;
  /**
   * Offset into the post scheme input where the authority handling stopped.
   * The caller resumes query and fragment scrubbing from this index.
   */
  nextIndex: number;
}

/** First position of any of the given single characters, or s.length. */
function firstIndexOfAny(s: string, chars: readonly string[]): number {
  let best = s.length;
  for (const ch of chars) {
    const i = s.indexOf(ch);
    if (i !== -1 && i < best) best = i;
  }
  return best;
}

/** Last position of ch strictly before index end, or -1. */
function lastIndexBefore(s: string, ch: string, end: number): number {
  // lastIndexOf treats a negative fromIndex as 0 and would still inspect the
  // first character, so an explicit guard is needed for an empty range.
  if (end <= 0) return -1;
  return s.lastIndexOf(ch, end - 1);
}

/*
 * Host validation exists to answer one question: after we split at the last
 * "@", do the remaining bytes read as host[:port]? If they do not, we cannot
 * prove they are not more credential material under some other split, and the
 * caller falls back to masking the whole authority.
 *
 * A bracketed IPv6 literal is the one place where colons inside the host are
 * legal, so the port split must respect the brackets. A naive split on ":"
 * reads "[::1]:5432" as host "[" with garbage after it and either mangles the
 * host or, worse for us, declares a perfectly good authority ambiguous and
 * nukes it. The brackets are an explicit delimiter, so anything inside them
 * is host bytes by construction and is deliberately validated loosely.
 */
function isCleanBracketHost(part: string): boolean {
  const close = part.indexOf("]");
  if (close === -1) return false;
  const inner = part.slice(1, close);
  if (inner.length === 0) return false;
  // Reject structural characters that could not appear inside an IP literal;
  // hex groups, ":", ".", "%25zone" per RFC 6874, and IPvFuture all pass.
  if (/[[@/?#\s]/.test(inner)) return false;
  const after = part.slice(close + 1);
  if (after === "") return true;
  // An empty port after ":" is valid per RFC 3986 and harmless to keep.
  return /^:\d*$/.test(after);
}

function isCleanPlainHost(part: string): boolean {
  const colon = part.indexOf(":");
  const host = colon === -1 ? part : part.slice(0, colon);
  const port = colon === -1 ? "" : part.slice(colon + 1);
  // Requiring digits after the single colon also catches a second colon,
  // which is how "db:pass:5432" (a colon inside what might be a password)
  // fails this check and triggers the fail closed path in the caller.
  if (!/^\d*$/.test(port)) return false;
  return !/[[\]@:/?#\s]/.test(host);
}

/**
 * True when tail reads as host[:port], including bracketed IPv6 literals and
 * the comma separated multi host form that libpq and MongoDB accept, for
 * example "db1.internal:5432,db2.internal:5433".
 */
export function isCleanHostPort(tail: string): boolean {
  // An empty host is legal in several drivers (libpq falls back to the local
  // socket), so an empty tail is clean rather than suspicious.
  if (tail === "") return true;
  for (const part of tail.split(",")) {
    if (part === "") continue;
    const ok = part.startsWith("[") ? isCleanBracketHost(part) : isCleanPlainHost(part);
    if (!ok) return false;
  }
  return true;
}

/**
 * Mask the userinfo bytes (everything before the chosen "@").
 *
 * The username survives only when it is provably the same string under every
 * candidate split. For "app:p@ss" the first ":" precedes the first "@", so
 * every split that ends userinfo at any of the "@" positions reads the same
 * username "app", and only the password differs. When the first "@" comes
 * before the first ":" (as in "user@x:pw"), a first "@" split and a last "@"
 * split disagree about what the leading bytes even are, so nothing before
 * the "@" can be proven safe and all of it is masked.
 */
function maskUserinfo(u: string, mask: string, maskUsername: boolean): string {
  if (u === "") {
    // "scheme://@host" carries no credential bytes at all; inventing a mask
    // here would make the output lie about what the input contained.
    return "";
  }
  const firstColon = u.indexOf(":");
  const firstAt = u.indexOf("@");
  if (firstColon === -1) {
    // A lone token in the userinfo slot is nominally a username, but access
    // tokens are routinely passed in exactly this position (for example
    // "https://<token>@git.example.com"). There is no way to prove the token
    // is not a credential, so it is masked unconditionally.
    return mask;
  }
  if (firstAt !== -1 && firstAt < firstColon) {
    return mask;
  }
  if (maskUsername) return mask;
  return u.slice(0, firstColon) + ":" + mask;
}

/**
 * Scrub the authority section of rest, where rest is the input with the
 * leading "scheme://" removed. Returns the text to emit in place of the
 * authority plus the offset where path, query, and fragment handling should
 * resume.
 */
export function scrubAuthority(rest: string, mask: string, maskUsername: boolean): AuthorityScrub {
  // Two candidate ends for the authority. RFC 3986 and the WHATWG parser end
  // it at the first "/", "?", or "#". libpq style parsers do not treat "#"
  // as special and end it at the first "/" or "?" only. When the two bounds
  // capture different "@" characters, the parser families disagree about
  // where the password ends, and that disagreement is handled below.
  const endStrict = firstIndexOfAny(rest, ["/", "?", "#"]);
  const endLoose = firstIndexOfAny(rest, ["/", "?"]);
  const atStrict = lastIndexBefore(rest, "@", endStrict);
  const atLoose = lastIndexBefore(rest, "@", endLoose);
  const atAnywhere = rest.lastIndexOf("@");

  if (atAnywhere === -1) {
    // No "@" anywhere means no parser in the @-splitting family can read a
    // userinfo section, so there is no password position to protect here.
    // Secret query parameters are handled separately by the caller.
    return { text: rest.slice(0, endStrict), nextIndex: endStrict };
  }

  if (atStrict !== -1 && atStrict === atLoose) {
    // Every authority-bounded parser agrees: userinfo ends at this "@".
    const tail = rest.slice(atStrict + 1, endStrict);
    if (!isCleanHostPort(tail)) {
      // The bytes after the last "@" do not read as host[:port]. That means
      // no bounded parser accepts this authority as written, so we cannot
      // prove which bytes the consuming driver treats as credentials. Fail
      // closed: the whole authority collapses to the mask. Over-masking a
      // hostname is recoverable; under-masking a password is not.
      return { text: mask, nextIndex: endStrict };
    }
    const userinfo = maskUserinfo(rest.slice(0, atStrict), mask, maskUsername);
    return { text: userinfo + "@" + tail, nextIndex: endStrict };
  }

  if (atLoose !== -1) {
    // A "#" appears before the first "/" or "?" and an "@" follows it within
    // the loose bound. WHATWG style parsers end the authority at the "#" and
    // see no credentials at all, while libpq style parsers read everything up
    // to that "@" as userinfo. Scrubbing under the WHATWG reading would leave
    // the libpq reading's password in the clear, so every byte up to the "@"
    // is masked. The tail is kept only if it reads as host[:port].
    const tail = rest.slice(atLoose + 1, endLoose);
    if (!isCleanHostPort(tail)) {
      return { text: mask, nextIndex: endLoose };
    }
    return { text: mask + "@" + tail, nextIndex: endLoose };
  }

  // From here on, "@" exists only past the first "/" or "?". All authority
  // bounded parsers agree there is no userinfo.
  const strictAuthority = rest.slice(0, endStrict);
  if (isCleanHostPort(strictAuthority)) {
    // The authority reads cleanly as host[:port] and carries no "@", so this
    // is an ordinary URL that happens to contain an "@" later, usually an
    // email address in a query value. Masking here would rewrite legitimate
    // URLs like "https://api.example.com/send?to=a@b.example" for no gain.
    return { text: strictAuthority, nextIndex: endStrict };
  }
  // The authority does not parse, which looks like "scheme://user:pa/ss@host"
  // where a password contains an unencoded "/". No bounded parser accepts
  // this string, so if it works anywhere it works in a parser that scans for
  // the last "@" of the whole value, and under that reading every byte up to
  // that "@" is a credential candidate. Fail closed and mask through it.
  return { text: mask + "@", nextIndex: atAnywhere + 1 };
}
