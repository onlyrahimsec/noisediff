# Changelog

## 0.3.1
- Cache headers copied from a browser (`If-None-Match`, `If-Modified-Since` and similar) are no longer replayed. They made servers answer `304 Not Modified` with no body, which gave an INVALID result on the first Juice Shop test.
- A `304` from the owner now explains the cause and the fix ("Disable cache" in DevTools).
- The report footer no longer says values are masked when "Show real values" was ticked.

## 0.3.0
- The web UI (`noisediff ui`) now does everything the CLI does: Compare and Retest modes, pasted requests or HAR upload (URL filter, unsafe-methods switch), retest from the last run or an uploaded `results.json`, download buttons for the HTML report and `results.json`.
- Rahimsec branding in the UI and reports. Fonts and logo are embedded, nothing is loaded from the internet.
- 21 automated tests.

## 0.2.0
- **Retest mode** with before/after reports: `FIXED`, `STILL VULNERABLE`, `REGRESSED`, `Still safe`, `CHANGED`, `ERROR`, `NEW`, `NOT RETESTED`. Exit code 3 if anything is still open or regressed.
- **HAR import**: read-only by default, out-of-scope hosts skipped, saved credentials always stripped.
- **Text and HTML** comparison (line based, masked by default).
- **GraphQL** recognition (operation label, `errors` without `data` counts as denied).
- First version of the local web UI.
- **Behaviour change:** credentials already inside a request are always removed before sending. Each identity supplies its own.

## 0.1.0
- Command line tool: JSON comparison, noise learning, mandatory scope guard, terminal and HTML report.
