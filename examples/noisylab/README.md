# NoisyLab

A tiny Flask API, built on purpose to have genuinely noisy responses, after
three real targets (VAmPI, the Juice Shop basket endpoint and four checked
crAPI endpoints) all turned out to be static on repeat.

## Run it

```
pip install flask
python app.py
```

Runs on `http://127.0.0.1:5000`. Two built-in users, no real login:

| User  | Token              |
|-------|--------------------|
| Alice | `alice-token-123`  |
| Bob   | `bob-token-456`    |

## Endpoints

- `GET /me` — stable per-user fields (`id`, `name`, `email`) plus two fields
  that change on **every** call, even for the same user: `request_id` and
  `server_time`. Tests whether noise learning catches real noise.
- `GET /orders/<id>` — a real bug: no ownership check, so any logged-in
  user can read any order. Order `1001` belongs to Alice, `2002` to Bob.
  Also has a noisy `served_at` timestamp. Tests whether a real BOLA is
  still found once noise is mixed in.
- `GET /profile/picture` — correctly scoped: each user only ever gets
  their own signed URL, but the signature changes every call. Tests the
  hard case: a field that is both user-specific and random.

## Test it with NoiseDiff

Paste request mode:

```
GET /me HTTP/1.1
Host: 127.0.0.1:5000

###

GET /orders/1001 HTTP/1.1
Host: 127.0.0.1:5000

###

GET /profile/picture HTTP/1.1
Host: 127.0.0.1:5000
```

Owner token: `alice-token-123`. Other user token: `bob-token-456`.
Scope: `127.0.0.1`. Scheme: `http`.

## What it showed

- `/me`: `request_id` and `server_time` were learned as noise from Alice's
  own repeated calls and ignored. `name`, `id` and `email` correctly came
  back as a difference (Bob's own data, not a leak) — not a false BOLA.
- `/orders/1001`: `LIKELY_BOLA`, with `served_at` correctly hidden as noise.
- `/profile/picture`: the signed URL was learned as noise (it changes on
  Alice's own repeated calls too), so it was excluded from the comparison.
  No false BOLA — but also nothing left to check that field with. If the
  URL's embedded user ID had leaked, NoiseDiff would not have seen it,
  because it drops a noisy field entirely rather than comparing parts of
  it. That is a real, newly found limit, not a strength.

Lab only. No real authentication, no real signing.
