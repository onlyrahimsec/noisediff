<p align="center">
  <img src="docs/images/logo.png" alt="Rahimsec logo" width="90">
</p>

<h1 align="center">NoiseDiff</h1>
<p align="center"><b>A noise-aware response differ for BOLA / IDOR testing.</b><br>
It learns which parts of an API response change on their own, hides them, and shows you what is left.</p>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-0.4.0-afff00?labelColor=000">
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-afff00?labelColor=000">
  <img alt="dependencies" src="https://img.shields.io/badge/dependencies-none-afff00?labelColor=000">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-afff00?labelColor=000">
  <a href="https://github.com/onlyrahimsec/noisediff/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/onlyrahimsec/noisediff/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="docs/NoiseDiff_Case_Study.pdf"><b>Case study (PDF)</b></a> ·
  <a href="docs/NoiseDiff_Beginner_Guide.pdf"><b>Beginner's guide (PDF)</b></a> ·
  <a href="#install-and-run-in-5-minutes">Install</a> ·
  <a href="docs/USAGE.md">Full usage</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="docs/images/result_bola.png" alt="NoiseDiff finding a broken access control bug on a practice API" width="70%"><br>
  <sub>A real finding on a practice API: Bob received Alice's private book. Credentials are hidden in this screenshot.</sub>
</p>

> **Authorized testing only.** Use NoiseDiff on systems you own or have written permission to test. It will not send a single request unless you give it an allowed host.

---

## Read first

| Document | What it is | Who it is for |
|---|---|---|
| 📄 **[Case study: what I got wrong, and what I fixed](docs/NoiseDiff_Case_Study.pdf)** | The honest story of building NoiseDiff: the mistakes I found in my own tool, what three practice apps taught me, admitting noise learning was unproven, building NoisyLab to prove it, and the v0.4.0 fix. 13 pages. | Recruiters, reviewers, anyone who wants to know how I think |
| 📘 **[Beginner's guide](docs/NoiseDiff_Beginner_Guide.pdf)** | From an empty Windows computer to your first retest report. Every step, real screenshots, and every error I hit with its fix. 29 pages. | Anyone who wants to run the tool |
| 🛠️ **[Full usage](docs/USAGE.md)** | Command line, request files, every option. | Pentesters who prefer the terminal |

---

## Why I built this

**The bug.** Broken Object Level Authorization (BOLA, also called IDOR) is number one in the OWASP API Security Top 10. User Bob opens `/orders/1042`, which belongs to Alice, and the app returns it. The test is simple: send the same request as two users and compare the answers.

**The problem.** In real apps, two identical requests never return identical answers. Timestamps, request IDs, CSRF tokens and shuffled lists change every time. So the comparison says "different" even when Bob received Alice's private data, and the real finding gets buried in noise. Testers then waste time reading differences by eye.

**The idea.** Ask the same question a few times as the same user. Whatever changes is noise. Hide it. Compare the two users on what is left.

**Where I stand honestly.** I did this during the 90-day *Career Crackerz* challenge, because I want a full-time offensive security job and a working tool shows more than a certificate. Before building, I looked at what exists (Diffuzz, httpdiff, respdiff, Keploy's noise handling, Burp Comparer, Autorize, Auth Analyzer). I did **not** find a popular noise-learning differ made for pentesters. I do not claim it is the first of its kind. If you know a tool that already does this, please open an issue and I will link it here.

**About the code.** I am a penetration tester, not a software developer. The idea, the requirements, the safety rules and all the testing are mine. The code was written with AI assistance, which is why it has 34 automated tests and why I test it by hand before every release.

## What it does

<p align="center">
  <img src="docs/images/lab_report.png" alt="NoiseDiff report on the built-in lab" width="75%"><br>
  <sub>A report from the built-in lab. 5 raw differences, 4 learned as noise. The remaining data matches the owner's 100%, so the verdict is LIKELY BOLA.</sub>
</p>

1. **Owner x4.** Sends the owner's request several times and learns which fields change by themselves.
2. **Other user.** Sends the same request as the other user, and optionally with no login at all.
3. **Compare.** Matches fields by path (lists by `id`, `uuid`, `key`, `slug`, `sku`, `name`) and ignores the noise. A URL-shaped value is also split into scheme, host, path segments and query parameters, so noise is learned per part (v0.4.0).
4. **Verdict.**

| Verdict | Meaning |
|---|---|
| `LIKELY_BOLA` | The other user received (almost) the same data as the owner. Check by hand. |
| `REVIEW` | Part of the data matches. A human should look. |
| `BLOCKED` | The other user got 401, 403, 404 or a redirect. |
| `PUBLIC` | A request with no login returned the same data, so it is public, not a finding. |
| `DIFFERENT` / `INVALID` / `ERROR` | The answers differ, the test was not valid, or the request failed. |

It also has **Retest mode**: after a developer fixes a bug, run the same tests again and get a before/after report (`FIXED`, `STILL VULNERABLE`, `REGRESSED`, `Still safe`).

**It only suggests. Confirm every result by hand before you report it.**

## Challenges I faced, and how I overcame them

The full story, with screenshots, is in the **[case study](docs/NoiseDiff_Case_Study.pdf)**. The short version:

| Challenge | What happened | What I did |
|---|---|---|
| "What counts as noise?" | A field is noise if it changes between identical requests, but lists can come back in a different order. | Learn noise from repeated owner requests. Match list items by an id-like key instead of position. Keep a short safety net of typical names (`request_id`, `csrf`, `nonce`, `timestamp`). |
| Hiding too much | My first version masked even harmless values, so reports were useless. | Mask only values that look sensitive. Keep structure visible. Mask everything by default only for free text. |
| **A credential leak I found in my own tool** | While testing HAR import, I saw that a token saved inside a request could be sent as the *other* user. | Authentication headers are now always removed from request files and HAR files. Each identity supplies its own. I rewrote this and added tests for it. |
| HAR files are dangerous to replay | Every request is repeated several times, so a replayed "delete" could change real data. | HAR import is read-only by default (GET/HEAD and GraphQL queries). Out-of-scope hosts, static files and duplicates are skipped. |
| A local web page can be attacked | Any website you visit could try to talk to a tool on `127.0.0.1`. | Binds to `127.0.0.1` only, needs a random per-run token, checks `Host` and `Origin`, uses a CSP, caps body size and runs one test at a time. |
| A tool can be pointed at the wrong target | A pentest tool that sends requests anywhere is a liability. | Mandatory scope guard (`--allow`), no redirects, request budget, delay. With no allowed host the tool refuses to run. |
| My practice target would not install | VAmPI crashed on my Python 3.15 (old SQLAlchemy and Werkzeug). | I stopped patching it and ran it in Docker, which carries the right library versions. |
| Beginner mistakes in my own guide | Wrong DevTools tab, https instead of http, an expired login token. | I kept every real error and wrote it up in the troubleshooting chapter of the guide. |
| A false "INVALID" on Juice Shop | Browser cache headers (`If-None-Match`) were replayed, so the server answered `304 Not Modified` with no body. | v0.3.1 no longer replays cache headers, and a `304` now explains the cause and the fix. |
| A false 401 on Juice Shop | I pasted a token split over three lines, the way DevTools copies it. | v0.3.2: paste only the token, split headers are joined automatically, and unreadable credential lines stop the run with a clear message. |
| Proving noise learning honestly | VAmPI, Juice Shop and crAPI returned no noisy fields on the endpoints I checked, so they could not prove noise learning. | I said so openly, then built [NoisyLab](examples/noisylab/), a small API with genuinely noisy fields, to prove it properly. |
| A leak hidden inside a noisy field | A signed URL that is both user-specific and random was dropped whole as noise, so a user ID leaking in its path was missed. | v0.4.0 splits URL-shaped values into parts and learns noise per part. NoisyLab's `/profile/picture/buggy` proves it now catches the leak. |
| Chasing a "unique" new project instead | I almost started a new tool (an MCP scanner, an AWS Bedrock auditor) to look impressive. | I researched both, found mature tools already exist, and fixed the real limit in NoiseDiff instead. |

## Who it is for

- **Pentesters and bug bounty hunters** who compare two accounts and drown in meaningless differences.
- **Students and beginners** who want to learn BOLA on a lab with a small page and no coding.
- **Development teams** who want to answer "is it fixed?" with a repeatable before/after report.
- **Trainers** who want a classroom exercise (the built-in lab, NoisyLab and VAmPI).

## What I have tested (and what I have not)

<p align="center">
  <img src="docs/images/result_retest.png" alt="NoiseDiff retest: 1 fixed, 2 still safe" width="70%"><br>
  <sub>The retest after switching VAmPI to its secure mode: 1 fixed, 2 still safe (the book endpoint now returns 404 for the other user). Credentials are hidden.</sub>
</p>

| Test | Result |
|---|---|
| Built-in lab (has noise) | `LIKELY_BOLA`; 5 raw differences, 4 learned as noise |
| [VAmPI](https://github.com/erev0s/VAmPI) compare | `LIKELY_BOLA` on `GET /books/v1/<title>` |
| HAR import from Chrome DevTools | 3 endpoints imported |
| VAmPI retest after secure mode | 1 fixed, 2 still safe |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `LIKELY_BOLA` on `GET /rest/basket/<id>`: Bob received Alice's basket, a request with no login got 401; 5 public endpoints correctly marked public |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | `LIKELY_BOLA` on `GET /identity/api/v2/vehicle/<id>/location`: Bob's token read Alice's vehicle location, email and name; confirmed by hand with curl |
| [NoisyLab](examples/noisylab/) `GET /me` | Noise (`request_id`, `server_time`) learned and ignored; real per-user data (name, email) correctly left as a difference, not a false BOLA |
| NoisyLab `GET /orders/<id>` | `LIKELY_BOLA` found; noisy `served_at` field correctly hidden |
| NoisyLab `GET /profile/picture` | A field that is both user-specific and random (a signed URL) correctly causes no false BOLA |
| NoisyLab `GET /profile/picture/buggy` | Same shape, with the owner's ID leaking inside the noisy URL: missed before v0.4.0, now correctly `LIKELY_BOLA` |
| Automated tests | 34 passing |

**Honest limits.** Noise learning is proven on a genuinely noisy endpoint outside my original lab (NoisyLab). The VAmPI, Juice Shop and crAPI endpoints I checked had no noisy fields of their own, so they prove the comparison, not the noise learning. NoisyLab is my own API, so a noisy third-party app is still the strongest next test. Results are heuristics, and "Still safe" for a public endpoint means "not a BOLA", not "secure". See [Limits](#limits-and-roadmap).

---

## Install and run in 5 minutes

You need a computer with **Python 3.9 or newer** and Google Chrome. No other packages. A step-by-step version with screenshots is in the **[Beginner's guide (PDF)](docs/NoiseDiff_Beginner_Guide.pdf)**.

**1. Get the code**

Click **Code → Download ZIP** on this page, right-click the ZIP, choose **Extract All**, and open the extracted folder. Or with git:

```bash
git clone https://github.com/onlyrahimsec/noisediff.git
cd noisediff
```

**2. Open a terminal inside that folder**

On Windows, click the address bar of the folder, type `powershell` and press Enter. Typing `dir` should show `src`, `examples` and `README.md`. If you do not see them, you are in the wrong folder (the most common mistake).

**3. Start the web page**

Windows (PowerShell):
```powershell
$env:PYTHONPATH = "src"
python -m noisediff ui
```
Linux / macOS:
```bash
PYTHONPATH=src python3 -m noisediff ui
```
Or install it once with `pip install .` and run `noisediff ui`.

It prints a link with a secret token and opens your browser. Use that exact link.

**4. First test on the built-in lab (safe, on your computer only)**

In a second terminal, in the same folder:
```bash
python examples/lab_server.py
```
In the page choose **Compare** and fill the boxes:

| Box | Type this |
|---|---|
| Requests | `GET /api/orders/1042 HTTP/1.1` then `Host: 127.0.0.1:8099` |
| Owner token | `tokenA` |
| Other user token | `tokenB` |
| Scope: allowed hosts | `127.0.0.1` |
| Scheme | `http` |

The token boxes already show `Authorization: Bearer`, so paste only the token. Click **Run test**. You should see **LIKELY BROKEN ACCESS CONTROL (BOLA)** and noise fields ignored.

**5. Go further**

- A real finding on a deliberately vulnerable API (VAmPI, with Docker), HAR capture, and the retest: follow chapters 6 to 9 of the [Beginner's guide](docs/NoiseDiff_Beginner_Guide.pdf).
- Test noise learning yourself on [NoisyLab](examples/noisylab/), a small API with genuinely noisy fields.
- Command line, request files, all options: [docs/USAGE.md](docs/USAGE.md).
- Something went wrong? Chapter 10 of the guide lists the real errors I hit and their fixes.

<p align="center"><img src="docs/images/ui_empty.png" alt="The NoiseDiff page" width="60%"><br><sub>The NoiseDiff page: four numbered boxes.</sub></p>

## Safety by design

- **Scope guard first.** No allowed host, no requests.
- **No redirects followed**, a request budget and a delay between requests.
- **Values masked by default** in reports.
- **Credentials are never read from request files.** Each identity supplies its own.
- **Cache headers are never replayed**, so a server cannot answer `304` with an empty body.
- **HAR import is read-only by default.**
- **The web page listens on `127.0.0.1` only** and needs a per-run secret.

## Limits and roadmap

- It suggests, a human decides. Authorization logic based on roles or tenants still needs a person.
- Text/HTML comparison is coarser than JSON comparison.
- BOLA only. Not a scanner.
- Compound-field decomposition (v0.4.0) only understands URL-shaped strings (scheme, host, path, query). A composite value in another shape, such as a base64-encoded blob or a custom-delimited string, is still compared as one whole field.
- **Next:** test on a noisy third-party practice app; decide on a Burp Suite extension.

## Contributing

Run it on other practice apps and tell me what it caught or missed, share examples of noisy responses, report confusing messages, or translate the guide (a Bengali version is a natural next step). See [CONTRIBUTING.md](CONTRIBUTING.md). To report a problem in NoiseDiff itself, see [SECURITY.md](SECURITY.md). Run the tests with:

```bash
python -m unittest discover -s tests
```

## Author

**Md Rahim Rahman (Rahimsec)**, penetration tester, Bangladesh.
GitHub: [@onlyrahimsec](https://github.com/onlyrahimsec) · LinkedIn: [rahimsec](https://linkedin.com/in/rahimsec) · Built as part of the 90-day Career Crackerz challenge.

## License

MIT. The embedded fonts (Poppins, Space Grotesk, Fira Code) are under the SIL Open Font License.
