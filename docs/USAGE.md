# NoiseDiff usage (command line and options)

For a beginner-friendly walk-through with screenshots, read the [Beginner's guide (PDF)](NoiseDiff_Beginner_Guide.pdf).

## Install

Python 3.9+ and no other dependencies.

    pip install .
    # or run without installing:
    PYTHONPATH=src python -m noisediff --help     # PowerShell: $env:PYTHONPATH = "src"

## Built-in lab (safe, local)

    python examples/lab_server.py            # listens on 127.0.0.1:8099 only
    noisediff compare --identities examples/identities.json --allow 127.0.0.1 --scheme http \
        --req-dir examples/requests --check-anonymous --html report.html --json results.json

The lab also has `/__lab/fix` and `/__lab/unfix` to simulate a developer fix for retest demos.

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

## Retest

    noisediff compare --har app.har --identities identities.json --allow app.example.test --json before.json
    noisediff retest  --har app.har --identities identities.json --allow app.example.test --previous before.json --retest-html retest.html

Each endpoint is marked `FIXED`, `STILL VULNERABLE`, `REGRESSED`, `Still safe`, `CHANGED`, `ERROR`, `NEW` or `NOT RETESTED`. Endpoints are matched by method and URL, so keep the same host and port. A retest is evidence, not proof: confirm by hand and try variations.

## HAR import

`--har file.har` takes requests from a browser or proxy capture. Defaults: only `GET`/`HEAD` and GraphQL *queries* are kept (every request is repeated several times, so a replayed write could change real data), hosts outside `--allow` are skipped, and saved credentials are always stripped. `--har-filter /api/` narrows by URL. `--har-include-unsafe` adds writes and mutations: labs only.

## Text, HTML and GraphQL

Non-JSON responses are compared line by line (minified HTML is split per element). Timestamps, UUIDs and tokens are masked, and lines that change between identical requests are treated as noise. Text lines are masked by default. POST bodies with a `query` are recognised as GraphQL and labelled by operation name; a response with `errors` and no `data` counts as denied.

## Web UI

    noisediff ui

Opens a page on this computer only, with a secret link. It binds to `127.0.0.1`, every call needs the random per-run token, `Host` and `Origin` are checked, and the same scope guard, request cap and masking as the CLI apply. Nothing is written to disk unless you press a download button. HAR uploads are limited to 30 MB.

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
| `--har FILE` | Import requests from a HAR file. |
| `--insecure` | Skip TLS verification. Labs only. |

Exit codes: `0` finished, `2` usage or scope error (nothing sent), `3` at least one `LIKELY_BOLA` (or, in retest, something still vulnerable or regressed).

## Design choices

- **Scope guard first.** Every URL is checked against `--allow` before the first request.
- **No redirects.** A redirect can never leave the allowed scope; it is reported as "likely sent to login".
- **Noise is learned, not guessed.** A short list of per-request names is only a safety net.
- **Public data check.** An unauthenticated request that returns the same data gives `PUBLIC`, not a finding.
- **Masked by default.** Reports often contain personal data.

## Tests

    python -m unittest discover -s tests
