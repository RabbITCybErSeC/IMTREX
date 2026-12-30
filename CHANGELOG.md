# Changelog

Notable changes to this project are recorded in this file, following the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [Unreleased]

## [0.3.15] - 2026-10-07

### Interception

#### Added

- **New built-in intercept rule "delete-style endpoint paths"**: the built-in HTTP destructive rule previously only recognized the DELETE **method**, while most applications trigger deletion through GET/POST — a call like `curl 'http://t/api/user/delete?id=1'` would really delete target data. A new `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (a separator must follow the verb, so `/delivery`, `/details` and `/delta` are not caught by mistake). Existing instances get it on upgrade and can disable or delete it under "System → Command interception".
- **Model-fallback approval token usage is now visible on its own**: approval calls previously had no separate metering, so spend could only be guessed. They are now metered separately, and a usage card appears under the "Model fallback approval" toggle in "System → Command interception" — cumulative calls, input, output, cache read/write, plus a mini bar chart of the last 30 days.

### Finding notifications

#### Added

- **Findings can be pushed to IM**: a new "System → Notifications" page pushes scan findings to six channel kinds — **DingTalk, Feishu, WeCom, generic Webhook, Telegram and email**. Any number of instances per kind, each with its own on/off switch, rate limit and filter rules.
- **Two delivery modes: realtime and digest**: realtime sends each match immediately; digest merges them into one message per global period (default 30 minutes) headed by the new count and severity distribution. Want "high severity realtime, everything else digested"? Create two channels with different settings.
- **Filters cover four dimensions**: minimum severity, task / asset scope, vulnerability-class keyword include and exclude (exclude wins), and whether to receive disposition status changes (off by default). Messages carry a "View details" button whose target comes from the global "link base URL" setting; empty means no button.
- **Delivery history and manual resend**: lists every delivery's state, attempt count, failure reason and channel, filterable by channel and state; failed items can be resent with one click (resending resets the retry count).
- **Channel credentials echo back masked**: webhook URLs, signing secrets, bot tokens, SMTP passwords and the like are echoed only as masked values with a tail hint; sending them back unchanged means "keep", clearing the field deletes it.

#### Fixed

> This section records a security audit after the feature's first version: every item was reproduced, fixed and covered by a regression test.

- **Fixed mask bypass via "change the target, keep the credentials" (severe)**: config merging kept the stored value for any key not mentioned, so changing only the address while staying silent about credentials made the server send the real stored credentials to an arbitrary address, completely silently. A change of target address now requires every credential field to state itself explicitly — a new value, or an explicit empty string meaning it is no longer needed.
- **Fixed zero escaping of untrusted content in markdown-style channels**: finding titles and summaries come from model output and asset URLs from scan results; a crafted title rendered as a clickable external link in DingTalk / WeCom / Feishu, and image syntax would be fetched by the client on render, leaking the reader's IP. Now normalized to a single line + markdown metacharacter escaping, applied at each channel's render exit rather than in a shared title helper.
- **Fixed the SSRF surface on delivery addresses**: loopback, internal and cloud metadata addresses were all deliverable, and the first 200 bytes of a failed response body went into `last_error` and were echoed by the delivery history — a semi-blind read primitive. The guard now sits at the **dial stage**, covers DNS rebinding and rejects cross-host redirects; loopback and link-local addresses require an explicit `ARTEX_NOTIFY_ALLOW_LOCAL=1`, while RFC1918 private ranges remain allowed (self-hosted internal SMTP relays are common).
- **Fixed notification credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key` and Telegram's bot token all live in the URL, and on delivery failure the full URL flowed into `last_error`, the delivery history, server logs and frontend toasts. All are now redacted down to `scheme://host` plus the underlying reason.
- **Fixed silent loss when a truncated digest batch was marked delivered wholesale**: truncated findings appeared neither in the message nor in the failure list, while the delivery history said success. Messages are now packed **per whole item**; only those included in this message are marked, the rest return to the queue for the next message without consuming retries, and the header states how many will continue in the next one.
- **Fixed a typo in the minimum-severity threshold silently disabling the filter**: a typo like `hgih` for `min_severity` gave the unknown level an ordinal of 0, degenerating the check into always-true, so users thought they were receiving only high severity while every finding was poured into the group. The write path now validates the value and lists the options.
- **Fixed `rate_per_min = 0` (unlimited) being unreachable**: the write layer quietly turned an explicit 0 into the default, so operators thought they had lifted the limit while it still applied. Defaults now move to the API layer and are filled only when the field is absent.
- **Fixed digest channels bypassing the token bucket entirely**: `rate_per_min` previously had no effect in digest mode. The number claimed per round is now bounded by both the round budget and an in-memory upper bound.
- **Fixed failure handling using the batch's max attempt count, letting old deliveries drag down new ones**: an old delivery that had retried twice would pull brand-new deliveries in the same batch into failed, permanently losing new findings that had not used a single retry. Decisions are now per item.
- **Fixed deliveries whose snapshot cannot be parsed being silently marked successful in a digest batch**: such entries were skipped at render time yet counted as successes with the batch. They are now explicitly failed with a reason.
- **Fixed a single channel's per-round claim count possibly exceeding the lease duration**: in multi-instance deployments, rows with expired leases were claimed again, sent twice and double-counted attempts. The per-round cap is now derived backwards from "lease / single attempt timeout", with an assertion pinning the relationship between these constants.
- **Fixed Telegram truncation possibly cutting HTML entities**: truncation avoided half tags but not entity fragments like `&amp`, and the parser could then reject the **entire** message. Both are now avoided.
- **Fixed the email channel treating transient SMTP failures as permanent**: greylisting 4xx codes like `450` are temporary rejections that should be retried later, but were judged fatal, so servers with greylisting would fail every push on its first attempt. The first digit of the response code now decides: 4xx retryable, 5xx permanent.
- **Fixed nested-structure submissions actually writing the mask literal into the database**: object fields like `webhook.headers` can only be masked or submitted as a whole; stuffing the mask sentinel inside the object stored it as a real value and silently broke authentication. Such submissions are now explicitly rejected.

#### Design notes

- **The finding-write transaction does a single blind INSERT**: `notification_events` is written in the same transaction as the finding, so commit guarantees both are atomically consistent. This INSERT deliberately does not read the channel table or run user filter rules, and is wrapped in a `SAVEPOINT` — otherwise one misconfigured filter could abort the transaction and keep a high-severity finding out of the database.
- **Delivery claims use leases, not long transactions**: after claiming with `FOR UPDATE SKIP LOCKED`, the row is set to `sending` and `next_attempt_at` is pushed into the future as the lease; no database lock is held during delivery. Rows left behind by a crashed process are re-claimed after the lease expires, self-healing without infinite retries.
- **Rate limiting does not consume the retry budget**: the round budget is computed from the token bucket first, then that many rows are claimed. The reverse order would waste an attempt on a rate-limited delivery, burning all three attempts on pure waiting before failing.

### Test infrastructure

#### Fixed

- **Fixed permanent asset leftovers caused by cleanup ordering in the company-ICP attribution test**: `defer d.Close()` ran first on function return and `t.Cleanup` after it, so every cleanup statement hit an already-closed connection, errors were discarded, and test assets and companies stayed in the database forever — also making other asset-count assertions fail mysteriously. Closing the connection now goes through `t.Cleanup` registered first, and cleanup failures are surfaced.

### Traffic

#### Added

- **Traffic list gained content search, path / status / length filters and column sorting**: the filter row supports **response content** (via the full-text index), **path**, **status code** (exact or buckets like `2xx`) and **response-length range**, and headers sort by time, status code or response length with the preference stored locally. Two new indexes apply automatically on upgrade; the agent tool's query contract is unchanged.
- **New "Clear all" in the traffic list**: deletes every traffic record at once (ignoring current filters), cleans up historical host directories the index no longer tracks, and follows up with a full compaction reporting how much space was actually released. Traffic evidence already bound to findings lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being released after deleting traffic**: the index database was created without `auto_vacuum`, so the file never shrank; the full-text index also used `contentless_delete`, where `DELETE` only writes tombstones without reclaiming the original postings — deleting traffic made the index grow (measured: 6MB of captured bodies → 16MB index, still 16MB after deleting everything). New index databases enable `auto_vacuum=incremental`, and each delete runs a background chunked full-text merge plus incremental reclaim, gradually returning space to the system (the same scenario drops to 104KB); reclaim releases the write lock between chunks and does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set at database creation, so **existing instances' index databases stay in the old mode** where incremental reclaim is a no-op (a notice is printed at startup). On such databases the tombstone growth is already stopped; reclaim the occupied size once with "Clear all" — that step converts the database to incremental-reclaim mode, after which day-to-day deletes take effect by themselves.

### LLM

#### Fixed

- **Fixed the custom session header not taking effect on "one-shot LLM calls"**: goal decomposition (round 0) and cold-node compaction are one-shot calls without a transcript store, so the context had no session id and the gateway could not read the header — against endpoints like opencode zen that return 400 when it is missing, the symptom was "round 0 fails while later planner rounds work perfectly". Both paths now attach an exploration-stable session id, which also lets token usage be attributed to the right exploration (previously not recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not taking effect for MCP and custom tools, letting large results flood the context**: MCP tool returns were not truncated at all, and HTTP custom tools used a hardcoded 6000 characters instead of the session limit because they received an empty tool context. Both paths now go through `actool.Capture`: truncate by the session's `MaxOutputChars` (default 30000), and when `ToolOutputDir` is set, spill the full output to disk keeping only the leading excerpt and a file pointer in the message.
- **Upgraded norma to v0.4.3**: the harness layer uniformly runs `CaptureOnce`, so no tool (including future ones) can overflow the context by missing truncation.

### Deployment

#### Fixed

- **Fixed the activity stream being unreachable behind a reverse proxy**: the SSE URL was unconditionally built as `${hostname}:8787`; in a deployment proxied to 443 the page loaded from `https://domain/` while SSE pointed at port 8787, which is not exposed publicly, showing up as the activity stream reconnecting endlessly. It now follows `NODE_ENV`: same-origin by default in production, with `:8787` kept only under `next dev` to bypass Next.js buffering of SSE; the `NEXT_PUBLIC_SSE_BASE` override remains. The README gained reverse-proxy deployment notes.

### Findings

#### Fixed

- **Fixed the missing scrollbar when the asset list overflows in the "by asset" view**: the outer card only had a `max-height` without a definite height, so the scroll viewport's percentage height could not resolve and a long asset list either burst the card or was cut off without scrolling. The height cap now sits on the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Capped the connection pool**: `database/sql` by default does not limit how many connections the application itself opens; with no idle connection available it would unconditionally create new ones until PostgreSQL's `max_connections` (default 100) rejected them. The cap is now 32, with excess queries waiting for an idle connection — the same load now shows up as slower rather than erroring; if `max_connections` was lowered, lower this in step.
- **Improved connection reuse**: `MaxIdleConns` defaults to 2, so connections beyond two concurrent users were closed on return and the next request had to redo the TCP and PostgreSQL authentication handshake. The idle cap now matches the total cap, plus a 30-minute connection lifetime and 5-minute idle eviction so the pool can naturally rotate out long-lived bad connections.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

