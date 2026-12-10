# Contributing to NoiseDiff

Thank you for helping. NoiseDiff is a small tool and every kind of help is welcome.

## The most useful help (no coding needed)

- **Run it on a practice app** (Juice Shop, crAPI, your own lab) and open an issue with what it caught and what it missed. Please do not post real credentials or real customer data.
- **Share noisy responses.** Examples of responses with timestamps, random IDs or shuffled lists help test the noise learning.
- **Report confusing steps or messages**, in the tool or in the [guide](docs/NoiseDiff_Beginner_Guide.pdf).
- **Translate the guide** (a Bengali version is planned).
- **Tell me about similar tools** I should link in the README.

## Code changes

1. Fork the repo and create a branch.
2. Keep it dependency-free (standard library only) and Python 3.9 compatible.
3. Add or update a test for what you change.
4. Run the tests:

        python -m unittest discover -s tests

5. Open a pull request and describe what changed and why.

## Safety rules (please keep them)

- No request may leave the allowed scope. Do not follow redirects.
- Never read credentials from saved requests; each identity supplies its own.
- Keep values masked by default.
- The web page must stay bound to `127.0.0.1` and keep its token, `Host` and `Origin` checks.

## Authorized testing only

Do not use or demonstrate NoiseDiff on systems without permission.
