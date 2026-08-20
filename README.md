# dsn-scrub

Scrub passwords and secret query params out of connection strings and URLs before they reach logs, error messages, and crash reports. Zero dependencies.

```ts
import { scrubUrl, scrubText } from 'dsn-scrub';

scrubUrl('postgres://app:p@ss@db.internal:5432/x');
// 'postgres://app:*****@db.internal:5432/x'

scrubText('connection failed: host=db.internal password=hunter2 port=5432');
// 'connection failed: host=db.internal password=***** port=5432'
```

Install with `npm install dsn-scrub`. `scrubUrl` takes exactly one URL or DSN and throws a typed `DsnScrubError` when it refuses. `scrubText` takes free-form text (a log line, an error message) and never throws on content. `scrubError` takes anything a catch block received and scrubs its message, stack, and cause chain for a crash report.

## The first "@" is the wrong "@"

The obvious scrubber is one regex:

```
s.replace(/:\/\/([^:]+):([^@]+)@/, '://$1:*****@')
```

It passes every test written with RFC-clean URLs, and it has a bug that only fires on the passwords most worth protecting. RFC 3986 says userinfo ends at the first `@`, and the character class `[^@]+` encodes exactly that assumption. Real database drivers do not follow the RFC: libpq, the WHATWG URL parser, and most driver URI parsers split userinfo from host at the **last** `@` in the authority, precisely so passwords can contain a literal `@` without percent encoding.

So for a DSN whose password is `p@ss`:

```
input:  postgres://app:p@ss@db.internal:5432/x
naive:  postgres://app:*****@ss@db.internal:5432/x
```

The regex stopped the password class at the first `@`, masked `p`, and printed `ss`, the tail of the password, into every log line. The scrubber ran, the log looks scrubbed, and the credential is half in the clear.

dsn-scrub splits at the last `@` of the authority, the way the consuming driver does, so the whole password is inside the masked span. The username survives only because it is provably identical under every candidate split: in `app:p@ss@...` the first `:` precedes the first `@`, so a first-`@` parser and a last-`@` parser both read the username as `app`. When that proof fails (`user@x:pw@host`, where the first `@` precedes the first `:`), the two parser families disagree about what the leading bytes even are, and all of them are masked.

## Brackets before colons

The port split has the same class of bug. `postgres://app:pw@[::1]:5432/x` has three colons after the `@`, and a splitter that scans for `:` reads the host as `[` followed by garbage. Inside `[...]` colons are host bytes by definition, so dsn-scrub locates the closing bracket first and only then looks for a port. Scoped addresses (`[fe80::1%25eth0]`), IPvFuture literals, and the comma-separated multi-host form that libpq and MongoDB accept (`h1:5432,h2:5433`) all pass through intact.

## Failing closed

When dsn-scrub cannot prove which split the consuming driver uses, it masks everything a wrong guess could leak, rather than picking an interpretation:

- **Tail after the last `@` is not host[:port].** In `postgres://user:pw@db:pass:5432/x`, the bytes `db:pass:5432` are neither a host nor a host with a numeric port. Under some other split those middle bytes could be credentials, so the entire authority collapses to the mask: `postgres://*****/x`.
- **A `#` hides the `@` from some parsers.** WHATWG-style parsers end the authority at `#`; libpq-style parsers do not. For `postgres://user:p#ss@host/db` the strict reading sees no credentials at all, while the loose reading sees password `p#ss`. Scrubbing under the strict reading would leave the loose reading's password in the clear, so every byte up to the `@` is masked.
- **The authority does not parse at all.** `postgres://user:pa/ss@host/db` is rejected by every authority-bounded parser, so if it works anywhere it works in a parser that scans for the last `@` of the whole value, and under that reading everything before the `@` is credential material. Masked through the `@`.
- **A lone token in the userinfo slot.** `https://<token>@git.example.com` is nominally a username, but access tokens are routinely passed in exactly that position. There is no way to prove otherwise, so it is masked unconditionally.

The failure direction is deliberate: over-masking a hostname costs a debugging step, under-masking a password costs an incident. On the other side, an RFC-clean URL with no credentials is left byte-for-byte unchanged, including `@` in query values (`?to=alice@example.com` survives), so the fail-closed rules do not degrade ordinary web URLs.

The mask itself is fixed width. A mask that grows with the password reveals its length, and a masked empty password should be indistinguishable from a masked long one.

## Secret query params and fragments

Credentials do not only live in userinfo. libpq accepts `?password=`, presigned object storage URLs carry their grant in `X-Amz-Signature`, and OAuth implicit flows return tokens in the URL fragment. `scrubUrl` and `scrubText` both mask the values of secret-named keys in the query and in fragments that look like parameter lists. Matching ignores case, `.`, `-`, `_`, and percent encoding in the key, so `Api-Key`, `api_key`, and `%70assword` all match. The default list (`DEFAULT_SECRET_PARAMS`) leans toward over-matching, and `secretParams` adds names to it.

`scrubText` additionally handles keyword-style connection strings: libpq conninfo (`password=hunter2`, quoted values included), ODBC (`Pwd=x;Database=y`), and environment dumps (`PGPASSWORD=...`). In free text only the password family of keys is scrubbed; the wide query param list would mass-produce false positives where `key=` and `auth=` mean many things.

## API

```ts
scrubUrl(url: string, options?: ScrubOptions): string    // throws DsnScrubError on refusal
scrubText(text: string, options?: ScrubOptions): string  // never throws on content
scrubError(err: unknown, options?: ScrubOptions): ScrubbedError
// ScrubbedError is a plain { name, message, stack?, cause? } object, safe to
// hand to any logger; the walk survives circular cause chains and thrown
// non-errors.

interface ScrubOptions {
  mask?: string;                    // default '*****'
  maskUsername?: boolean;           // default false: provable usernames are kept
  secretParams?: readonly string[]; // extra query/fragment keys to mask
}
```

`scrubUrl` refuses (with `code` set to `EMPTY_INPUT`, `UNSAFE_INPUT`, `NO_SCHEME`, or `NOT_A_STRING`) instead of returning input it could not parse, because a scrubber that silently passes through what it does not understand leaks exactly when the input is weird, and weird inputs are where the passwords are.

## Known limitations

- **Parsers that split on the last `@` of the entire value, ignoring `/` and `?`, are only partially covered.** When the authority parses cleanly without an `@`, a later `@` is treated as data (this is what keeps emails in query strings intact). A hypothetical driver that reads `postgres://host/pa@ss` as having credentials would disagree. No mainstream driver does this; the fail-closed path covers the cases where the authority itself is malformed.
- **Bare `host:port` DSNs without a scheme are refused by `scrubUrl` and ignored by `scrubText`.** Without the `://` marker there is no reliable authority boundary.
- **Usernames are kept by default** in `user:password` userinfo. If your usernames are secrets, pass `maskUsername: true`.
- **The default param list over-matches.** `?key=` is masked even when it is a page size or a map setting. That is the intended trade; shrinking the list is not supported, only growing it.
- **`PWD=` in free text is masked** by the keyword pass even when it is a shell working-directory variable, because `Pwd=` is a real password key in ODBC strings.
- **Path segments and matrix parameters are not scrubbed.** A secret embedded in a path (`/v1/keys/abc123`) is invisible to this library.
- **JSON bodies are not parsed.** `scrubText` masks what looks like URLs and keyword pairs. It does not understand `{"password": "x"}`; the keyword pass matches `password=`, not `"password":`, so JSON-shaped secrets outside of URL values pass through. Scrub structured payloads with a structured tool before serialising them.

## Test

```bash
npm install
npm test   # 77 tests: last-@ splits, IPv6 port splits, fail-closed authorities, query/fragment params, free text, crash reports
```

## License

MIT
