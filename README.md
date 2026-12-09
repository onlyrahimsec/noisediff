# NoiseDiff

A noise-aware response differ for authorization testing (BOLA / IDOR). Version 0.3.

When you compare what two users get from the same endpoint, timestamps, request ids, CSRF tokens and shuffled lists make almost every response look different. The real signal, "user B received user A's data", gets buried. NoiseDiff learns which fields are noise by repeating the owner's request, hides them, and compares only the real data.

> **Authorized testing only.** Use NoiseDiff on systems you own or have written permission to test. It never sends a request without an explicit `--allow` scope, and it never follows redirects.

## What it does

1. Sends the same request several times as the **owner** and learns which fields change on their own (noise).
2. Sends the same request as the **other user** (and optionally with no credentials).
3. Compares the responses field by field, ignoring the noise, with lists matched by `id`/`sku`/`name` instead of position.
4. Gives a verdict: `LIKELY_BOLA`, `REVIEW`, `BLOCKED`, `PUBLIC`, `DIFFERENT`, `INVALID` or `ERROR`.

It only suggests. Confirm every result by hand before you report it.

## Install

Python 3.9+ and no other dependencies.

    pip install .
    # or run without installing:
    PYTHONPATH=src python -m noisediff --help

## Try it on the built-in lab (safe, local)

    python examples/lab_server.py            # terminal 1, listens on 127.0.0.1:8099 only
    # the lab also has /__lab/fix and /__lab/unfix to simulate a developer fix for retest demos
    noisediff compare --identities examples/identities.json --allow 127.0.0.1 --scheme http \
        --req-dir examples/requests --check-anonymous --html report.html --json results.json

## Use it on your own target

1. Save a request from Burp (Save item / Copy to file) or paste a `curl` command into a file. It does not need to contain a token.
2. Create `identities.json`:

        {
          "owner": {"headers": {"Authorization": "Bearer OWNER_TOKEN"}},
          "other": {"headers": {"Authorization": "Bearer OTHER_TOKEN"}}
        }

   Cookies work too: `{"cookie": "session=abc"}`.
3. Run it, with the host you are allowed to test:

        noisediff compare --req orders.req --identities identities.json --allow app.example.test

The request file must target the **owner's object**, for example `GET /api/orders/1042` where 1042 belongs to the owner.

## New in v0.3

**The web UI now does everything the CLI does.** `noisediff ui` has Compare and Retest modes, pasted requests or a HAR file upload (with URL filter and the unsafe-methods switch), a retest that uses the last run in the same window or an uploaded `results.json`, and download buttons for the HTML report and `results.json`. The UI and the reports carry the Rahimsec branding. Fonts and logo are embedded in the package, so nothing is loaded from the internet. Fonts (Poppins, Space Grotesk, Fira Code) are under the SIL Open Font License.

## New in v0.2

**Retest mode.** After the developer fixes a bug, run the same tests again and get a before/after report:

    noisediff compare --har app.har --identities identities.json --allow app.example.test --json before.json
    noisediff retest  --har app.har --identities identities.json --allow app.example.test --previous before.json --retest-html retest.html

Each endpoint is marked `FIXED`, `STILL VULNERABLE`, `REGRESSED`, `Still safe`, `CHANGED`, `ERROR`, `NEW` or `NOT RETESTED`. Exit code 3 if anything is still open or regressed. A retest is evidence, not proof: confirm by hand and try variations.

**HAR import.** `--har file.har` takes requests from a browser or proxy capture. Safety defaults: only `GET`/`HEAD` and GraphQL *queries* are kept (every request is repeated several times, so a replayed write could change real data), hosts outside `--allow` are skipped, and saved credentials are always stripped so the identities file is the only source of credentials. `--har-filter /api/` narrows by URL. `--har-include-unsafe` adds writes and mutations: labs only.

**Text and HTML responses.** Non-JSON responses are compared line by line (minified HTML is split per element). Timestamps, UUIDs and tokens are masked, and lines that change between identical requests are treated as noise. Text lines are masked by default because any line may hold personal data.

**GraphQL.** POST bodies with a `query` are recognised, labelled by operation name, and a response with `errors` and no `data` counts as denied.

**Web UI.** `noisediff ui` opens a small page on this computer only:

    noisediff ui            # prints a link with a secret token, then opens your browser

Safety: it binds to `127.0.0.1`, every call needs the random per-run token, the `Host` and `Origin` headers are checked (this blocks other websites and DNS-rebinding), and the same scope guard, request cap and masking as the CLI apply. Nothing is written to disk by the tool: reports and results are only downloaded if you press the buttons. A HAR upload can be large, and the UI accepts up to 30 MB.

**Behaviour change from v0.1:** credentials that are already inside a request (Authorization, Cookie, API-key headers) are always removed before sending. Each identity must supply its own, so a token saved in a request file can never be sent as the other user.

## Options

| Option | Meaning |
|---|---|
| `--allow HOST` | Required. Allowed host. `*.example.test` allows subdomains. Repeatable. |
| `--baseline N` | Identical owner requests used to learn noise (default 4, minimum 2). |
| `--delay S` | Seconds between requests (default 0.5). |
| `--max-requests N` | Hard cap on requests (default 100). |
| `--check-anonymous` | Also send the request without credentials to spot public data. |
| `--show-values` | Do not mask values in output. Values are masked by default. |
| `--html FILE`, `--json FILE` | Write a report. |
| `--har FILE` | Import requests from a HAR file (read-only requests, credentials stripped). |
| `--insecure` | Skip TLS verification. Labs only. |

Exit codes: `0` finished, `2` usage or scope error (nothing sent), `3` at least one `LIKELY_BOLA`.

## Design choices (and why)

- **Scope guard first.** Every URL is checked against `--allow` before the first request. A blocked URL sends nothing.
- **No redirects.** A redirect can never take a request outside the allowed scope. A redirect is reported as "likely sent to login".
- **Noise is learned, not guessed.** Fields that differ between identical requests are noise. A short list of per-request names (`request_id`, `csrf`, `nonce`, `timestamp`...) is a safety net.
- **Public data check.** If an unauthenticated request returns the same data, the result is `PUBLIC`, not a finding.
- **Masked by default.** Reports often contain personal data. Sensitive values are masked unless you pass `--show-values`.

## Limits

- Results are heuristics. Public data that is not behind login can still look like `LIKELY_BOLA` if you skip `--check-anonymous`.
- Text/HTML comparison is line based and coarser than JSON comparison. Authorization logic that depends on roles or tenants still needs a human.
- A Burp extension is planned for a later version.

## Tests

    python -m unittest discover -s tests

## License

MIT
