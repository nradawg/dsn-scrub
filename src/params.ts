/*
 * Query and fragment scrubbing.
 *
 * Credentials do not only live in the userinfo slot. libpq accepts
 * "postgres://host/db?password=hunter2", presigned object storage URLs carry
 * their entire grant in "X-Amz-Signature", and OAuth implicit flows return
 * access tokens in the fragment. A scrubber that stops at the authority
 * leaves all of those in the log.
 */

/**
 * Parameter names whose values are masked by default. Matching is case
 * insensitive and ignores ".", "-", "_", and percent encoding in the key, so
 * "api_key", "Api-Key", and "%61pi_key" all match "apikey". The list leans
 * toward over-matching: masking a harmless value costs a little debugging
 * convenience, while missing a real credential costs an incident.
 */
export const DEFAULT_SECRET_PARAMS: readonly string[] = Object.freeze([
  "password",
  "passwd",
  "pwd",
  "pass",
  "secret",
  "client_secret",
  "api_secret",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth_token",
  "session_token",
  "api_key",
  "apikey",
  "key",
  "sig",
  "signature",
  "x-amz-signature",
  "x-amz-credential",
  "x-amz-security-token",
  "x-goog-signature",
  "credential",
  "credentials",
  "auth",
  "authorization",
  "bearer",
  "sslpassword",
  "private_key",
  "sharedaccesssignature",
  "sas_token",
]);

/**
 * Normalise a raw key for comparison. Percent decoding happens first because
 * a driver decodes the key before acting on it, so "%70assword" reaches the
 * server as "password" and must be treated as such here.
 */
export function normalizeKey(raw: string): string {
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    // A malformed percent escape cannot be decoded. Refusing to match at all
    // would let a mangled key slip through unmasked, so the raw text is
    // matched instead, which can only over-match, never under-match.
  }
  return decoded.toLowerCase().replace(/[\s_.-]/g, "");
}

/** Build the effective secret key set from the defaults plus caller extras. */
export function buildSecretKeySet(extra?: readonly string[]): Set<string> {
  const set = new Set<string>();
  for (const name of DEFAULT_SECRET_PARAMS) set.add(normalizeKey(name));
  if (extra) {
    for (const name of extra) set.add(normalizeKey(name));
  }
  return set;
}

/** Scrub one "k=v" delimited list, preserving delimiters and key spelling. */
function scrubPairList(list: string, secrets: ReadonlySet<string>, mask: string): string {
  // Splitting with a captured delimiter keeps the separators in the output in
  // their original positions, so nothing about the URL shape changes except
  // the masked values. Segments land at even indexes, delimiters at odd. A
  // literal "?" also splits: it is legal inside query and fragment values, and
  // treating "frag?password=abc" as one key named "frag?password" would let
  // the real key sail through unmasked.
  const parts = list.split(/([&;?])/);
  for (let i = 0; i < parts.length; i += 2) {
    const seg = parts[i];
    if (seg === undefined || seg === "") continue;
    const eq = seg.indexOf("=");
    // A bare flag such as "?debug" has no value to hide, and inventing an
    // "=" would change what the URL means.
    if (eq === -1) continue;
    const key = seg.slice(0, eq);
    if (secrets.has(normalizeKey(key))) {
      // The value is replaced even when it is already empty. A fixed width
      // mask must reveal nothing about the original, including whether it
      // existed and how long it was.
      parts[i] = key + "=" + mask;
    }
  }
  return parts.join("");
}

/**
 * Scrub everything after the authority: path, query, and fragment. The
 * fragment gets the same treatment as the query when it looks like a
 * parameter list, because OAuth implicit flows put access tokens there.
 */
export function scrubTrailer(s: string, secrets: ReadonlySet<string>, mask: string): string {
  const hashIdx = s.indexOf("#");
  let queryIdx = s.indexOf("?");
  // A "?" that appears after the "#" is fragment data, not a query start.
  if (hashIdx !== -1 && queryIdx > hashIdx) queryIdx = -1;

  let out: string;
  if (queryIdx !== -1) {
    const queryEnd = hashIdx === -1 ? s.length : hashIdx;
    out = s.slice(0, queryIdx) + "?" + scrubPairList(s.slice(queryIdx + 1, queryEnd), secrets, mask);
  } else {
    out = hashIdx === -1 ? s : s.slice(0, hashIdx);
  }
  if (hashIdx !== -1) {
    const frag = s.slice(hashIdx + 1);
    // "#section-2" style anchors carry no "=" and are left alone; rewriting
    // them would break deep links for nothing.
    out += "#" + (frag.includes("=") ? scrubPairList(frag, secrets, mask) : frag);
  }
  return out;
}
