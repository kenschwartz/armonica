# Changelog

## 0.2.0 - 2026-12-16

Closes a denial-of-service path. Before this release a request whose body never finished arriving was held open with no time limit, and the body was read before the caller's address was checked. Enough of them at once made the server unreachable. No vault content was exposed.

- The address check runs before any request body is read. A stranger is refused on the guarded paths as soon as the headers arrive.
- A whole request body must arrive within `BODY_READ_TIMEOUT` seconds (default 10), or the request ends with 408.
- One address may have `PER_ADDRESS_INFLIGHT` requests in flight outside the allowlist (default 4). More get 429.
- The server holds at most `MAX_INFLIGHT` connections (default 64).
- Every refusal closes its connection.
- Request bodies are assembled once instead of being copied as they grow.
- README: a configuration table, the port 443 requirement for Claude connectors, and what `setup` prints.

One behavior change: an oversized body from a stranger to a guarded path now gets 403 where it got 413.

Upgrade: pull, then restart the service. No configuration or state changes are needed.

## 0.1.0 - 2026-10-29

Initial public release.
