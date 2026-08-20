import { describe, expect, it } from "vitest";
import { DEFAULT_SECRET_PARAMS, DsnScrubError, scrubError, scrubText, scrubUrl } from "../src/index.js";

describe("secret query parameters", () => {
  it("masks password in the query while keeping non-secret params", () => {
    expect(scrubUrl("postgres://db.internal/app?password=hunter2&user=app")).toBe(
      "postgres://db.internal/app?password=*****&user=app",
    );
  });

  it("matches keys case-insensitively and preserves the original spelling", () => {
    expect(scrubUrl("https://h.example/p?PassWord=abc")).toBe("https://h.example/p?PassWord=*****");
  });

  it("treats api-key and api_key as the same key", () => {
    expect(scrubUrl("https://h.example/p?api-key=a&api_key=b&apikey=c")).toBe(
      "https://h.example/p?api-key=*****&api_key=*****&apikey=*****",
    );
  });

  it("matches a percent-encoded key, because the server decodes it", () => {
    expect(scrubUrl("https://h.example/p?%70assword=abc")).toBe("https://h.example/p?%70assword=*****");
  });

  it("masks presigned URL signatures but keeps the harmless params", () => {
    const out = scrubUrl(
      "https://bucket.s3.example.com/f.txt?X-Amz-Signature=abc123&X-Amz-Date=20260820T000000Z",
    );
    expect(out).toContain("X-Amz-Signature=*****");
    expect(out).toContain("X-Amz-Date=20260820T000000Z");
  });

  it("masks OAuth tokens in the fragment (implicit flow)", () => {
    expect(scrubUrl("https://app.example.com/cb#access_token=abc&state=xyz")).toBe(
      "https://app.example.com/cb#access_token=*****&state=xyz",
    );
  });

  it("leaves a plain anchor fragment untouched", () => {
    const url = "https://docs.example.com/page#section-2";
    expect(scrubUrl(url)).toBe(url);
  });

  it("handles semicolon-delimited parameter lists", () => {
    expect(scrubUrl("postgres://h/db?opt=1;password=abc;other=2")).toBe(
      "postgres://h/db?opt=1;password=*****;other=2",
    );
  });

  it("masks every repetition of a secret key", () => {
    expect(scrubUrl("https://h.example/p?password=a&x=1&password=b")).toBe(
      "https://h.example/p?password=*****&x=1&password=*****",
    );
  });

  it("leaves a valueless flag alone rather than inventing an =", () => {
    const url = "https://h.example/p?token&debug";
    expect(scrubUrl(url)).toBe(url);
  });

  it("masks an empty secret value, so the mask hides that it was empty", () => {
    expect(scrubUrl("https://h.example/p?password=")).toBe("https://h.example/p?password=*****");
  });

  it("accepts extra secret param names via options, with normalisation", () => {
    expect(scrubUrl("https://h.example/p?customsecret=v", { secretParams: ["custom-secret"] })).toBe(
      "https://h.example/p?customsecret=*****",
    );
  });

  it("masks a bare key param (documented as intentionally aggressive)", () => {
    expect(scrubUrl("https://maps.example.com/api?key=abc123&zoom=4")).toBe(
      "https://maps.example.com/api?key=*****&zoom=4",
    );
  });

  it("masks libpq sslpassword in the query", () => {
    expect(scrubUrl("postgres://h/db?sslpassword=abc&sslmode=require")).toBe(
      "postgres://h/db?sslpassword=*****&sslmode=require",
    );
  });

  it("does not treat a ? inside the fragment as a query start", () => {
    expect(scrubUrl("https://h.example/p#frag?password=abc")).toBe(
      "https://h.example/p#frag?password=*****",
    );
  });

  it("exports a frozen default param list that includes password", () => {
    expect(Object.isFrozen(DEFAULT_SECRET_PARAMS)).toBe(true);
    expect(DEFAULT_SECRET_PARAMS).toContain("password");
  });
});

describe("scrubUrl refusals", () => {
  it("throws a typed error on empty input", () => {
    try {
      scrubUrl("");
      expect.unreachable("scrubUrl must throw on empty input");
    } catch (err) {
      expect(err).toBeInstanceOf(DsnScrubError);
      expect((err as DsnScrubError).code).toBe("EMPTY_INPUT");
    }
  });

  it("throws NO_SCHEME when there is no scheme marker", () => {
    try {
      scrubUrl("db.internal:5432/x");
      expect.unreachable("scrubUrl must throw without a scheme");
    } catch (err) {
      expect(err).toBeInstanceOf(DsnScrubError);
      expect((err as DsnScrubError).code).toBe("NO_SCHEME");
    }
  });

  it("throws UNSAFE_INPUT on whitespace and points at scrubText", () => {
    try {
      scrubUrl("connection failed for postgres://a:b@h/db");
      expect.unreachable("scrubUrl must refuse free text");
    } catch (err) {
      expect(err).toBeInstanceOf(DsnScrubError);
      expect((err as DsnScrubError).code).toBe("UNSAFE_INPUT");
      expect((err as DsnScrubError).message).toContain("scrubText");
    }
  });

  it("throws NOT_A_STRING on non-string input", () => {
    try {
      scrubUrl(42 as unknown as string);
      expect.unreachable("scrubUrl must refuse non-strings");
    } catch (err) {
      expect(err).toBeInstanceOf(DsnScrubError);
      expect((err as DsnScrubError).code).toBe("NOT_A_STRING");
    }
  });

  it("names its errors so logs identify the thrower", () => {
    try {
      scrubUrl("");
      expect.unreachable();
    } catch (err) {
      expect((err as Error).name).toBe("DsnScrubError");
      expect(err).toBeInstanceOf(Error);
    }
  });

  it("scrubText throws NOT_A_STRING on non-string input", () => {
    try {
      scrubText(null as unknown as string);
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(DsnScrubError);
      expect((err as DsnScrubError).code).toBe("NOT_A_STRING");
    }
  });
});

describe("scrubText: URLs embedded in free text", () => {
  it("scrubs a DSN mid-sentence and gives the trailing period back to the sentence", () => {
    expect(scrubText("connection failed for postgres://app:p@ss@db.internal:5432/x.")).toBe(
      "connection failed for postgres://app:*****@db.internal:5432/x.",
    );
  });

  it("scrubs multiple different URLs in one line", () => {
    expect(scrubText("first mysql://a:b@h1/d then redis://:c@h2:6379/0 end")).toBe(
      "first mysql://a:*****@h1/d then redis://:*****@h2:6379/0 end",
    );
  });

  it("scrubs a quoted URL inside JSON-ish text without eating the quote", () => {
    expect(scrubText('{"dsn":"postgres://u:pw@h/db"}')).toBe('{"dsn":"postgres://u:*****@h/db"}');
  });

  it("trims an unbalanced closing paren but keeps balanced IPv6 brackets", () => {
    expect(scrubText("(see https://user:pw@example.com/path)")).toBe(
      "(see https://user:*****@example.com/path)",
    );
    expect(scrubText("dial postgres://app:pw@[::1]:5432/x failed")).toBe(
      "dial postgres://app:*****@[::1]:5432/x failed",
    );
  });

  it("finds the URL inside a jdbc: prefixed connection string", () => {
    expect(scrubText("using jdbc:postgresql://reporter:hunter2@db.internal/reports")).toBe(
      "using jdbc:postgresql://reporter:*****@db.internal/reports",
    );
  });

  it("handles mongodb+srv schemes", () => {
    expect(scrubText("dsn is mongodb+srv://app:hunter2@cluster0.example.net/db?retryWrites=true")).toBe(
      "dsn is mongodb+srv://app:*****@cluster0.example.net/db?retryWrites=true",
    );
  });

  it("scrubs secret query params inside embedded URLs", () => {
    expect(scrubText("GET https://api.example.com/v1?token=abc123&page=2 returned 500")).toBe(
      "GET https://api.example.com/v1?token=*****&page=2 returned 500",
    );
  });

  it("leaves text without URLs or passwords untouched", () => {
    const line = "nothing sensitive here, just a normal log line (code 7)";
    expect(scrubText(line)).toBe(line);
  });

  it("respects options in text mode", () => {
    expect(scrubText("dsn postgres://app:pw@h/db here", { mask: "<hidden>", maskUsername: true })).toBe(
      "dsn postgres://<hidden>@h/db here",
    );
  });
});

describe("scrubText: keyword style connection strings", () => {
  it("masks a libpq conninfo password and nothing else", () => {
    expect(scrubText("connection to server failed: host=db.internal password=hunter2 port=5432")).toBe(
      "connection to server failed: host=db.internal password=***** port=5432",
    );
  });

  it("masks a quoted conninfo password containing spaces and @", () => {
    expect(scrubText("options: password='p@ss w0rd' user=app")).toBe(
      "options: password=***** user=app",
    );
  });

  it("masks environment style variables that contain the word password", () => {
    expect(scrubText("env: PGPASSWORD=hunter2 PGHOST=db.internal")).toBe(
      "env: PGPASSWORD=***** PGHOST=db.internal",
    );
  });

  it("masks the Pwd field of an ODBC string without swallowing the next field", () => {
    expect(scrubText("Server=db;Uid=sa;Pwd=hunter2;Database=app")).toBe(
      "Server=db;Uid=sa;Pwd=*****;Database=app",
    );
  });

  it("gives sentence punctuation back after a bare keyword value", () => {
    expect(scrubText("failed with password=hunter2.")).toBe("failed with password=*****.");
  });

  it("is idempotent over free text", () => {
    const line = 'retry "postgres://app:p@ss@db/x" with password=hunter2; token at https://h/p?token=abc';
    const once = scrubText(line);
    expect(scrubText(once)).toBe(once);
    expect(once).not.toContain("hunter2");
    expect(once).not.toContain("p@ss");
    expect(once).not.toContain("abc");
  });
});

describe("scrubError: crash report scrubbing", () => {
  it("scrubs the message and preserves the error name", () => {
    const err = new TypeError("connect failed for postgres://app:p@ss@db.internal:5432/x");
    const out = scrubError(err);
    expect(out.name).toBe("TypeError");
    expect(out.message).toBe("connect failed for postgres://app:*****@db.internal:5432/x");
  });

  it("scrubs the stack, which repeats the message on its first line", () => {
    const err = new Error("auth failed: password=hunter2");
    const out = scrubError(err);
    expect(out.stack).toBeDefined();
    expect(out.stack).not.toContain("hunter2");
    expect(out.stack).toContain("password=*****");
  });

  it("scrubs every link of the cause chain", () => {
    const inner = new Error("dial redis://:hunter2@cache.internal:6379/0 refused");
    const outer = new Error("startup failed", { cause: inner });
    const out = scrubError(outer);
    expect(out.cause).toBeDefined();
    expect(out.cause?.message).toBe("dial redis://:*****@cache.internal:6379/0 refused");
  });

  it("terminates on a circular cause chain instead of hanging", () => {
    const a = new Error("a sees postgres://u:pw@h/db");
    const b = new Error("b", { cause: a });
    // Deliberately create the cycle a -> b -> a.
    (a as { cause?: unknown }).cause = b;
    const out = scrubError(a);
    expect(out.message).toBe("a sees postgres://u:*****@h/db");
    expect(out.cause?.cause?.message).toContain("circular");
  });

  it("scrubs a thrown string", () => {
    const out = scrubError("raw throw with mysql://a:b@h/d inside");
    expect(out.name).toBe("NonError");
    expect(out.message).toBe("raw throw with mysql://a:*****@h/d inside");
  });

  it("stringifies a thrown non-error object without crashing the handler", () => {
    const out = scrubError({ toString: () => "object with PGPASSWORD=hunter2" });
    expect(out.message).toBe("object with PGPASSWORD=*****");
    const hostile = scrubError({
      toString: () => {
        throw new Error("nope");
      },
    });
    expect(hostile.message).toContain("could not be converted");
  });

  it("passes options through to the underlying text scrub", () => {
    const err = new Error("dsn postgres://app:pw@h/db");
    expect(scrubError(err, { mask: "<x>" }).message).toBe("dsn postgres://app:<x>@h/db");
  });
});
