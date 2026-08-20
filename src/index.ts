/*
 * dsn-scrub: scrub passwords and secret query parameters out of connection
 * strings and URLs before they reach logs, error messages, and crash reports.
 *
 * Three entry points. scrubUrl for exactly one URL or DSN (throws
 * DsnScrubError when it refuses), scrubText for free-form text such as log
 * lines (never throws on content), and scrubError for anything a catch block
 * received, covering the message, the stack, and the cause chain.
 */

export { scrubUrl, scrubText, scrubError, DsnScrubError } from "./scrub.js";
export type { ScrubOptions, ScrubbedError, DsnScrubErrorCode } from "./scrub.js";
export { DEFAULT_SECRET_PARAMS } from "./params.js";
