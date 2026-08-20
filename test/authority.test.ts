import { describe, expect, it } from "vitest";
import { scrubUrl } from "../src/index.js";

/*
 * The naive scrubber that this library exists to replace. It stops the
 * password class at the first "@", which is exactly the bug: driver parsers
 * split userinfo from host at the LAST "@" so passwords may contain "@".
 */
function naiveScrub(s: string): string {
  return s.replace(/:\/\/([^:]+):([^@]+)@/, "://$1:*****@");
}

describe("the last-@ split (the core correctness problem)", () => {
  const dsn = "postgres://app:p@ss@db.internal:5432/x";

  it("masks the whole password when the password contains @", () => {
    expect(scrubUrl(dsn)).toBe("postgres://app:*****@db.internal:5432/x");
  });

  it("leaks no fragment of the password", () => {
    const out = scrubUrl(dsn);
    expect(out).not.toContain("p@ss");
    expect(out).not.toContain("ss@");
    expect(out).not.toContain(":p@");
  });

  it("the naive first-@ regex visibly leaks the password tail, ours does not", () => {
    const naive = naiveScrub(dsn);
    // Documents the bug being defended against: the naive version emits
    // "postgres://app:*****@ss@db.internal:5432/x", printing "ss" (the tail
    // of the password) into the log.
    expect(naive).toContain("ss@db.internal");
    expect(scrubUrl(dsn)).not.toContain("ss@db.internal");
  });

  it("handles a password containing several @ characters", () => {
    const out = scrubUrl("amqp://a:b@c@d@host.example:5672/vhost");
    expect(out).toBe("amqp://a:*****@host.example:5672/vhost");
  });

  it("keeps the username only because it is identical under every candidate split", () => {
    // First ":" precedes the first "@", so a first-@ parser and a last-@
    // parser both read the username as "app".
    expect(scrubUrl("postgres://app:p@ss@h/db")).toBe("postgres://app:*****@h/db");
  });

  it("masks the whole userinfo when the username is not invariant across splits", () => {
    // Here the first "@" precedes the first ":". A first-@ parser reads the
    // username as "user"; a last-@ parser reads it as "user@x". Nothing
    // before the "@" can be proven safe, so all of it goes.
    const out = scrubUrl("postgres://user@x:pw@host.example/db");
    expect(out).toBe("postgres://*****@host.example/db");
    expect(out).not.toContain("user");
    expect(out).not.toContain("pw");
  });
});

describe("plain userinfo shapes", () => {
  it("masks a simple user:password pair, keeping the username", () => {
    expect(scrubUrl("postgres://app:hunter2@db.internal:5432/x")).toBe(
      "postgres://app:*****@db.internal:5432/x",
    );
  });

  it("masks a bare userinfo token because it cannot be proven not to be a credential", () => {
    expect(scrubUrl("https://examplecredential1234@git.example.com/org/repo")).toBe(
      "https://*****@git.example.com/org/repo",
    );
  });

  it("leaves an empty userinfo alone", () => {
    expect(scrubUrl("postgres://@host/db")).toBe("postgres://@host/db");
  });

  it("masks the password of an empty-username DSN (redis style)", () => {
    expect(scrubUrl("redis://:hunter2@cache.internal:6379/0")).toBe(
      "redis://:*****@cache.internal:6379/0",
    );
  });

  it("masks an empty password the same as a long one, so the mask reveals nothing", () => {
    const short = scrubUrl("postgres://app:@host/db");
    const long = scrubUrl("postgres://app:" + "x".repeat(64) + "@host/db");
    expect(short).toBe("postgres://app:*****@host/db");
    expect(long).toBe("postgres://app:*****@host/db");
    expect(short).toBe(long);
  });

  it("masks a percent-encoded password", () => {
    expect(scrubUrl("postgres://app:p%40ss@host/db")).toBe("postgres://app:*****@host/db");
  });

  it("masks the username too when maskUsername is set", () => {
    expect(scrubUrl("postgres://app:pw@host/db", { maskUsername: true })).toBe(
      "postgres://*****@host/db",
    );
  });

  it("uses a caller-supplied mask", () => {
    expect(scrubUrl("postgres://app:pw@host/db", { mask: "[REDACTED]" })).toBe(
      "postgres://app:[REDACTED]@host/db",
    );
  });
});

describe("bracketed IPv6 hosts (the port split must respect brackets)", () => {
  it("keeps a bracketed IPv6 host with a port intact", () => {
    expect(scrubUrl("postgres://app:pw@[::1]:5432/x")).toBe("postgres://app:*****@[::1]:5432/x");
  });

  it("keeps a bracketed IPv6 host without a port", () => {
    expect(scrubUrl("postgres://app:pw@[::1]/db")).toBe("postgres://app:*****@[::1]/db");
  });

  it("keeps a scoped IPv6 host (RFC 6874 zone id)", () => {
    expect(scrubUrl("postgres://app:pw@[fe80::1%25eth0]:5432/db")).toBe(
      "postgres://app:*****@[fe80::1%25eth0]:5432/db",
    );
  });

  it("keeps uppercase IPv6 hex groups", () => {
    expect(scrubUrl("postgres://app:pw@[2001:DB8::1]:5432/db")).toBe(
      "postgres://app:*****@[2001:DB8::1]:5432/db",
    );
  });

  it("keeps an IPvFuture literal", () => {
    expect(scrubUrl("wss://app:pw@[v1.future+addr]:8080/ws")).toBe(
      "wss://app:*****@[v1.future+addr]:8080/ws",
    );
  });

  it("does not mistake the colons inside brackets for a broken port and nuke the host", () => {
    // A colon-based splitter sees three colons in "[::1]:5432", declares the
    // authority malformed, and either mangles the host or masks it away.
    const out = scrubUrl("postgres://app:pw@[::1]:5432/x");
    expect(out).toContain("[::1]:5432");
  });

  it("fails closed on an unterminated bracket, masking the whole authority", () => {
    const out = scrubUrl("postgres://app:pw@[::1/db");
    expect(out).toBe("postgres://*****/db");
    expect(out).not.toContain("app");
    expect(out).not.toContain("pw");
  });
});

describe("multi-host authorities (libpq and MongoDB style)", () => {
  it("keeps a comma separated host list intact", () => {
    expect(scrubUrl("postgres://u:pw@h1.internal:5432,h2.internal:5433/db")).toBe(
      "postgres://u:*****@h1.internal:5432,h2.internal:5433/db",
    );
  });

  it("keeps a mixed list with a bracketed IPv6 member", () => {
    expect(scrubUrl("mongodb://u:pw@h1:27017,[::1]:27018/db")).toBe(
      "mongodb://u:*****@h1:27017,[::1]:27018/db",
    );
  });
});

describe("failing closed when the split cannot be proven", () => {
  it("masks the whole authority when the tail after @ is not host[:port]", () => {
    // "db:pass:5432" is not a host and not a port. Under some other split
    // those middle bytes could be credentials, so everything goes.
    const out = scrubUrl("postgres://user:pw@db:pass:5432/x");
    expect(out).toBe("postgres://*****/x");
    expect(out).not.toContain("pass");
    expect(out).not.toContain("pw");
    expect(out).not.toContain("user");
  });

  it("masks the whole authority when the port is not numeric", () => {
    const out = scrubUrl("postgres://u:pw@host:5x32/db");
    expect(out).toBe("postgres://*****/db");
  });

  it("masks through the @ when a # hides it from strict parsers but not loose ones", () => {
    // WHATWG parsers end the authority at "#" and see no credentials here.
    // libpq style parsers do not treat "#" as special and read "user:p#ss"
    // as userinfo with password "p#ss". Scrubbing under the strict reading
    // would leave that password in the clear.
    const out = scrubUrl("postgres://user:p#ss@host/db");
    expect(out).toBe("postgres://*****@host/db");
    expect(out).not.toContain("p#ss");
    expect(out).not.toContain("#ss");
  });

  it("masks through the @ when a / splits the authority under strict parsing", () => {
    // No bounded parser accepts "user:pa" as host:port, so if this string
    // works anywhere it works in a last-@-of-the-whole-value parser, under
    // which "user:pa/ss" is all credential material.
    const out = scrubUrl("postgres://user:pa/ss@host/db");
    expect(out).toBe("postgres://*****@host/db");
    expect(out).not.toContain("pa");
    expect(out).not.toContain("ss");
  });
});

describe("not over-masking RFC-clean URLs", () => {
  it("leaves an email address in a query value untouched", () => {
    const url = "https://api.example.com/send?to=alice@example.com&subject=hi";
    expect(scrubUrl(url)).toBe(url);
  });

  it("keeps an email query value even when the authority carried a password", () => {
    expect(scrubUrl("postgres://app:pw@db.internal/db?user=me@corp.example")).toBe(
      "postgres://app:*****@db.internal/db?user=me@corp.example",
    );
  });

  it("leaves a credential-free URL byte-for-byte unchanged", () => {
    const url = "https://cdn.example.com:8443/assets/app.js?v=12";
    expect(scrubUrl(url)).toBe(url);
  });

  it("leaves a strange but @-free authority alone", () => {
    // No "@" anywhere means no @-splitting parser can read credentials, so
    // there is nothing to protect and nothing to break.
    const url = "weird://host:abc/path";
    expect(scrubUrl(url)).toBe(url);
  });

  it("handles an empty authority (file URLs)", () => {
    expect(scrubUrl("file:///etc/hosts")).toBe("file:///etc/hosts");
  });

  it("is idempotent: scrubbing scrubbed output changes nothing", () => {
    const once = scrubUrl("postgres://app:p@ss@db.internal:5432/x?password=abc");
    expect(scrubUrl(once)).toBe(once);
  });
});
