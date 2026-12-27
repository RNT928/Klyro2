# Klyro Captcha and browser accounts

Klyro Captcha is Klyro's own browser check. It runs inside the Klyro backend
and ships with the website. It uses no cookies, no third-party scripts, and no
external network calls. The widget and the C++20 scoring engine live in this
repository.

The engine is a line-by-line port of a complete proof-of-work and browser-signal
design. It runs in one backend process with in-memory state. It does not use
Redis or any external attestation service.

The same feature adds account pages to the website:

- `/login` signs in with username and password.
- `/signup` creates an account, signs in, and shows the account view.
- The signed-in view shows username, display name, role, join date, a link to
  `/admin` for admin accounts, and a sign-out button.
- The session is stored in `localStorage` under `klyro_session`.
- The main page navigation shows **Sign in**, or the display name after sign-in.

Browser forms and the desktop client use `POST /api/v1/auth/web/login` and
`POST /api/v1/auth/web/signup`. Every login and signup route requires a valid
Klyro Captcha token for the `login` or `signup` action: the two web routes and
the direct routes `POST /api/v1/auth/login` and `POST /api/v1/auth/signup`.
This requirement is always on. The admin settings cannot turn it off. A
request without a token returns `403` with `{"error": "captcha_required"}`.

The admin sign-in card also uses `POST /api/v1/auth/web/login` and always
shows the Klyro Captcha check. The login card links to `/signup`.

## Widget

The server hosts the widget at `/klyro-captcha.js`. The global name is
`KlyroCaptcha`.

```html
<script src="https://your-klyro-host/klyro-captcha.js"></script>
<form>
  <div id="captcha"></div>
  <button type="submit">Sign in</button>
</form>
<script>
  KlyroCaptcha.configure({ serverUrl: "https://your-klyro-host" });
  const widgetId = KlyroCaptcha.render("captcha", {
    siteKey: "klyro-web",
    action: "login",
    callback: (token, result) => console.log(token, result.score),
  });
</script>
```

The widget runs on the same origin by default, so `configure` is optional
when the script is served by the same Klyro backend.

The widget runs proof of work in Web Workers made from `blob:` URLs. If the
page sets a Content-Security-Policy, add `worker-src 'self' blob:` to allow
them. Without it, the widget solves on the main thread instead.

### Auto-render

Elements with `data-klyro-captcha` render a widget when the script loads.
The attribute value is the site key, or use `data-site-key`. Optional
attributes are `data-action`, `data-cdata`, `data-lang`, `data-theme`,
`data-callback` (a global function name), `data-endpoint`,
`data-response-field`, and `data-response-field-name`.

```html
<div data-klyro-captcha="klyro-web" data-action="signup"></div>
```

### Hidden field

When the container is inside a `<form>`, the widget adds a hidden input named
`klyro_captcha_token` and fills it after verification. Change the name with
`responseFieldName`, or set `responseField: false` to manage the token
yourself. If the form already has an input with that name, the widget does not
add another one.

### Options

| Option | Meaning |
|---|---|
| `siteKey` | Site key from the admin page or `GET /api/v1/captcha/config`. |
| `action` | Action bound into the token (up to 32 characters). Use `login` or `signup` for web auth. |
| `cdata` | Optional text (up to 255 characters) signed into the token and returned by verify. |
| `lang` | Language code. Falls back to `data-lang`, `KlyroCaptcha.lang`, `<html lang>`, then the browser language. |
| `theme` | `light` (default) or `dark`. |
| `strings` | Override any of `label`, `verifying`, `verified`, `failed`, or `retry`. |
| `callback` | Called as `callback(token, result)` after a pass. |
| `onError` | Called with the failed result. |
| `errorCallback` | Called with the failed result, including errors before a result arrives. |
| `responseField` | Boolean. Default `true`. |
| `responseFieldName` | Hidden field name. Default `klyro_captcha_token`. |

### Global API

| Call | Result |
|---|---|
| `KlyroCaptcha.configure(options)` | Sets defaults: `serverUrl` and `lang`. |
| `KlyroCaptcha.render(target, options)` | Renders a checkbox widget. `target` is an element or an element ID. Returns the widget ID. |
| `KlyroCaptcha.getResponse(widgetId)` | Returns the current token, or `null`. |
| `KlyroCaptcha.reset(widgetId)` | Returns a widget to its first state and clears the token. |
| `KlyroCaptcha.destroy(widgetId)` | Removes the widget, its listeners, its timers, and its hidden input. |
| `KlyroCaptcha.execute(siteKey, { action, cdata })` | Runs an invisible check and resolves to the server result. |
| `KlyroCaptcha.invisible({ siteKey })` | Returns a session object with `execute(action, cdata)` and `destroy()`. |
| `KlyroCaptcha.languages()` | Returns the 36 supported language codes. |
| `KlyroCaptcha.getSignals()` | Returns the current environmental signals (debug helper). |
| `KlyroCaptcha.version` | Widget version string. |

Checkbox mode shows a Klyro card with an accessible checkbox button. A click
starts the check. Invisible mode shows a short note and runs when your code
calls `execute()` or when the auth page submits the form. `GET
/api/v1/captcha/config` returns `mode` so pages know which flow to use.

### Languages

The widget ships: `ar bg bn ca cs da de el en es fa fi fr he hi hu id it ja ko
ms nb nl pl pt pt-BR ro ru sk sv th tr uk vi zh-CN zh-TW`. Arabic, Hebrew, and
Persian use right-to-left layout. Region codes fall back to their base
language. `pt-BR`, `zh-CN`, and `zh-TW` have their own entries.

### Accessibility

The checkbox is a native button with `role="checkbox"`, `aria-checked`, and
`aria-busy`. It works with Enter and Space. Status text uses `role="alert"`
and visible labels, not color alone. Focus uses a visible outline. The card
is at least 64 pixels high. Reduced-motion mode removes transitions and slows
the spinner. There is no image or audio puzzle to fail.

## How a check works

1. The page fetches
   `GET /api/v1/captcha/challenge?siteKey=<key>&protocolVersions=1`. The server
   stores a challenge for 5 minutes and returns `protocolVersion` (`1`),
   `challengeId`, `prefix`, `difficulty`, `expiresAt`, `nonce`, `minAgeMs`, and
   `sig`. `sig` is an HMAC-SHA256 signature over the challenge fields.
2. The widget collects local signals: pointer movement, tremor, approach path,
   and click timing; trajectory length and overshoots; event timing variance;
   typing cadence, paste events, and script-written inputs; scroll, touch, and
   sensor counts; page visibility and focus; user agent, platform, languages,
   plugins, screen, time zone, touch points, automation flags,
   `navigator.webdriver`, WebGL and canvas data, audio fingerprint, and form
   interaction. It sends no raw IP address and no form field values.
3. The widget serializes the signals to `signalsJson`, computes
   `SHA-256(signalsJson)`, and searches for a numeric nonce where
   `SHA-256(prefix + ":" + signalsHash + ":" + nonce)` starts with
   `difficulty` zero hex digits.
4. The widget waits until `minAgeMs` has passed since it received the
   challenge, then posts `siteKey`, `action`, `cdata`, `signals`,
   `signalsJson`, `powSolution`, and `powTiming` to
   `POST /api/v1/captcha/verify` (checkbox) or `POST /api/v1/captcha/score`
   (invisible).
5. The server checks the challenge signature, binding, and proof of work. It
   runs the full detection pipeline, scores the signals, applies the floors,
   records a verdict, and issues a token only when every gate passes.

The server reads signals from the exact `signalsJson` string, not from the
separate `signals` copy. A request without `signalsJson` when `signalsHash` is
present is refused. `powTiming` is copied into `signals.temporal.pow` and is
used to spot proof-of-work timing that is too fast or too slow. The interaction
mode comes from the endpoint, never from the client: `/verify` is checkbox
mode, `/score` is invisible mode.

### Adaptive challenge cost

The base cost comes from the admin settings: `difficulty` (default `4`, about
65,536 hashes on average) and `minAgeMs` (default `1200` ms). The server then
raises the cost for suspected sources. Both values are signed into the
challenge.

| Condition | Effect |
|---|---|
| One or more strong verdicts (score `0.8` or more) in 15 minutes for this site key and address | `minAgeMs` at least `4000` |
| Three or more strong verdicts in 15 minutes | difficulty at least `5`, `minAgeMs` at least `8000` |
| Six or more strong verdicts in 15 minutes | difficulty at least `5`, `minAgeMs` at least `15000` |
| Datacenter address | `minAgeMs` at least `3000` |
| More than 10 challenges in 60 seconds for this site key and address | `minAgeMs` at least `6000` |
| More than 20 challenges in 60 seconds for this site key and address | `minAgeMs` at least `10000` |

Difficulty is capped at `5` (or the base setting when it is higher). The
minimum age is capped at `15000` ms.

## Preconditions for a token

A token is issued only when every condition below holds:

- The challenge exists, is unused, and is not expired.
- The site key matches the challenge.
- The keyed network identity matches the challenge (IPv4 `/24` or IPv6 `/56`).
- The submitted solution hash equals the recomputed hash and has the required
  zero prefix, and the solution was not used before.
- `powSolution.signalsHash` matches `SHA-256(signalsJson)`.
- `signals.meta.challengeNonce` matches the challenge nonce.
- At least `max(minAgeMs setting, challenge minAgeMs)` has passed on the server
  since the challenge was made.
- The signals score is below the threshold (default `0.5`).
- The request hostname is allowed (only when `KLYRO_CAPTCHA_ALLOWED_HOSTNAMES`
  is set).
- The per-device verification rate is not exceeded.
- Experimental blocking is not active for this verdict.

A missing proof of work adds a `bot` detection and withholds the token with
reason `pow_not_satisfied`. A failed proof of work also adds a `bot` detection;
the token is withheld for the same reason. A challenge is consumed once a
valid proof of work is submitted, even when a later gate fails. A hash failure,
wrong site key, wrong network, or expired challenge leaves the challenge
unused. If the score blocks, the challenge is already consumed, so the client
must request a new challenge.

When a gate withholds the token, the response carries a `reason`:
`rate_limited`, `pow_not_satisfied`, `hostname_not_allowed`, or
`experimental_detection`. A score at or above the threshold leaves `reason`
absent; the verdict is then unsuccessful because `success` is `false`.

## Signals and scoring

Detections are grouped into 11 weighted categories. Within each category, the
category score is the noisy-OR of its detections:
`1 - product(1 - score * confidence)`. The final score is the sum of each
category score times its weight, clamped to `0` through `1`.

| Category | Weight | Main evidence |
|---|---|---|
| `vision_ai` | 0.15 | Missing or direct pointer approach, no micro-tremor, no exploration, impossible proof-of-work timing, teleport clicks, act/think cadence bursts |
| `headless` | 0.15 | `navigator.webdriver`, zero plugins, no languages, missing window dimensions, viewport equal to window, pre-denied notifications, headless user agents, software WebGL renderers, Playwright or automation globals, missing `window.chrome` |
| `automation` | 0.08 | Slow script execution, unnaturally consistent event deltas, automation framework artifacts |
| `cdp` | 0.12 | Debugging protocol indicators, injected input shape, all-zero pointer move counts |
| `behavioral` | 0.18 | No movement, zero or slow interaction, too-fast or too-long interaction, straight or too-consistent movement, abnormal event rate, missing overshoots or direction changes |
| `fingerprint` | 0.08 | Canvas instability, missing audio support, many fingerprints from one IP, one fingerprint across many IPs |
| `rate_limit` | 0.01 | High request rate, per-minute verification limit, per-device verification limit |
| `datacenter` | 0.07 | Known datacenter IP ranges |
| `tor_vpn` | 0.01 | Reserved weight; no Tor or VPN list is bundled, so it stays `0` |
| `bot` | 0.13 | Proof-of-work failures, tampered signals, user agent and browser mismatches, header anomalies, declared bot user agents, form interaction checks (programmatic or too-early submit) |
| `declared_ai` | 0.02 | Declared AI agent user agents and headers |

Two floors apply after the weighted sum:

- **Dispositive floor**: any dispositive detection (for example
  `navigator.webdriver = true`) raises the final score to at least `0.9`.
- **Corroboration floor**: when at least two of `vision_ai`, `behavioral`,
  `automation`, and `cdp` reach a category score of `0.4` or more, the final
  score is raised to at least `0.6`.

`recommendation` uses the final score:

| Final score | Recommendation |
|---|---|
| below `0.3` | `allow` |
| `0.3` up to `0.6` | `challenge` |
| `0.6` or more | `block` |

When experimental blocking is active for the verdict, `recommendation` is
`block` even when the score is below the threshold.

The `/verify` response includes `detections`, a list of objects with
`category`, `score`, `confidence`, `reason`, and a stable `evidenceFamily`
label (for example `proof_of_work`). `categoryScores` holds the noisy-OR score
for all 11 categories. `/score` omits both lists.

### Experimental observations

Every verification also evaluates the experimental policy
`stealth-corroboration-v1` in `observe` mode. The `experimental` object in
both verify responses contains:

| Field | Meaning |
|---|---|
| `mode` | `observe`, or `block` when blocking is enabled and a rule would block |
| `policy` | `stealth-corroboration-v1` |
| `score` | Experimental score |
| `wouldBlock` | Whether the observations would block under this policy |
| `detections` | Experimental detections with `id` and `reason` |
| `corroboratingCategories` | Categories that agreed with the observations |
| `observations` | Per-observation status and details for `animation-consistency-v1`, `external-cdp-input-shape-v1`, `human-agent-handoff-v1`, `identity-coherence-v1`, and `regular-input-timing-v1` |

Observations never block by default. Set
`KLYRO_CAPTCHA_EXPERIMENTAL_BLOCKING=stealth-corroboration-v1` to let a
`wouldBlock` verdict with a score below the threshold fail with reason
`experimental_detection`.

## Public API

### GET /api/v1/captcha/config

Returns the browser-safe settings:

```json
{
  "enabled": true,
  "mode": "checkbox",
  "siteKey": "klyro-web",
  "loginEnabled": true,
  "signupEnabled": true,
  "scriptUrl": "/klyro-captcha.js",
  "widget": "KlyroCaptcha",
  "responseField": "klyro_captcha_token",
  "header": "X-Klyro-Captcha-Token"
}
```

### GET /api/v1/captcha/challenge

Query: `siteKey` (optional, defaults to the setting), `protocolVersions`
(optional comma-separated list; only version `1` is supported).

Response headers include `Cache-Control: no-store`.

```json
{
  "protocolVersion": 1,
  "challengeId": "32 hex characters",
  "prefix": "challengeId:timestampMs:difficulty",
  "difficulty": 4,
  "expiresAt": 1703357100000,
  "nonce": "32 hex characters",
  "minAgeMs": 1200,
  "sig": "64 hex characters"
}
```

Errors: `400 unsupported_protocol_version`, `429 rate_limited`,
`503 state_unavailable`.

Challenges are kept in memory, expire after 5 minutes, and are capped at
100,000. Challenge issuance is rate limited to 128 per address per 300
seconds; over that limit returns `503 state_unavailable`.

### POST /api/v1/captcha/verify and POST /api/v1/captcha/score

`/verify` is checkbox mode (`mode: "checkbox"`). `/score` is invisible mode
(`mode: "invisible"`). Both accept:

```json
{
  "siteKey": "klyro-web",
  "action": "login",
  "cdata": "",
  "signals": { "...": "signals object" },
  "signalsJson": "{...}",
  "powSolution": {
    "challengeId": "...",
    "nonce": 68455,
    "hash": "0000...",
    "signalsHash": "..."
  },
  "powTiming": { "duration": 230, "iterations": 41000, "difficulty": 4 }
}
```

`signalsJson` must be the exact string whose SHA-256 value is
`powSolution.signalsHash`. The server scores the parsed `signalsJson`, not the
separate `signals` copy. A missing or mismatched commitment adds a dispositive
tamper detection (`Signals tampered after PoW`) and withholds the token.
`action` is cut to 32 characters and `cdata` to 255 characters; control
characters are removed. Bad JSON or a missing signals object returns `400` with
`{"error": "Invalid signals"}`. A bad request body returns `400` with
`{"error": "Invalid request body"}`.

Pass response from `/verify` (`200`):

```json
{
  "success": true,
  "score": 0.0,
  "experimental": { "...": "see above" },
  "timestamp": 1703356800,
  "recommendation": "allow",
  "categoryScores": {
    "automation": 0.0, "behavioral": 0.0, "bot": 0.0, "cdp": 0.0,
    "datacenter": 0.0, "declared_ai": 0.0, "fingerprint": 0.0,
    "headless": 0.0, "rate_limit": 0.0, "tor_vpn": 0.0, "vision_ai": 0.0
  },
  "detections": [],
  "action": "login",
  "cdata": "",
  "hostname": "example.com",
  "mode": "checkbox",
  "token": "<base64url token>",
  "expiresAt": 1703357100000
}
```

`token` and `expiresAt` are present only when a token was minted. `reason` is
present only when a non-score gate withholds the token (see the list above).
`timestamp` is the server time in Unix seconds. `hostname` is the host from
the `Origin` header, else the `Referer` header, lowercased without a port.

Fail response from `/verify` (`200`):

```json
{
  "success": false,
  "score": 0.0728,
  "recommendation": "allow",
  "reason": "pow_not_satisfied",
  "detections": [
    {
      "category": "bot",
      "score": 0.7,
      "confidence": 0.8,
      "reason": "PoW verification failed: invalid_hash",
      "evidenceFamily": "proof_of_work"
    }
  ],
  "action": "login",
  "cdata": "",
  "hostname": "example.com",
  "mode": "checkbox"
}
```

`/score` returns the same pass and fail information without `timestamp`,
`categoryScores`, `detections`, `hostname`, `mode`, or `expiresAt`:

```json
{
  "success": true,
  "score": 0.0,
  "experimental": { "...": "see above" },
  "token": "<base64url token>",
  "action": "login",
  "cdata": "",
  "recommendation": "allow"
}
```

The proof-of-work verify reasons are `no_solution`, `challenge_not_found`,
`challenge_expired`, `site_key_mismatch`, `challenge_network_mismatch`,
`solution_already_used`, `invalid_hash`, `insufficient_difficulty`, and
`state_unavailable`. Withheld gate reasons are `rate_limited`,
`pow_not_satisfied`, `hostname_not_allowed`, and `experimental_detection`.

### Tokens

Tokens are unpadded base64url strings of compact JSON. There is no prefix. The
decoded object has these fields:

| Field | Meaning |
|---|---|
| `v` | Token version, `2` |
| `site_key` | Site key the token was minted for |
| `jti` | Token ID, 32 hex characters |
| `timestamp` | Issue time in Unix seconds |
| `score` | Verdict score, rounded to 3 decimals |
| `ip_hash` | Keyed address hash, 64 hex characters |
| `hostname` | Hostname from the request, or `""` |
| `action` | Bound action, or `""` |
| `cdata` | Bound extra text, or `""` |
| `sig` | HMAC-SHA256 signature, 64 hex characters |

The signature covers a newline-joined payload. The first line is
`klyro-token-v2`. The next lines are base64url(`site_key`), base64url(`jti`),
`timestamp`, the score with three decimals, base64url(`ip_hash`),
base64url(`hostname`), base64url(`action`), and base64url(`cdata`). The HMAC
key is the server signing secret. The address hash is
HMAC-SHA256(derived key, normalized address), where the derived key is
HMAC-SHA256(signing secret, `klyro:ip-binding:v2`).

A token lasts 5 minutes and works once. A token is bound to the site key,
action, `cdata`, hostname, and keyed IP hash. The engine claims the signature
in memory, and the backend also claims the token `jti` in the
`captcha_used_tokens` table so a restart cannot make a token usable again. The
signing secret stays in the database and is never returned by an admin
endpoint.

### POST /api/v1/captcha/token/verify

Request:

```json
{
  "token": "<base64url token>",
  "secret": "the verify secret",
  "remoteip": "203.0.113.10"
}
```

`secret` is required. A missing secret returns `401` with
`{"valid": false, "reason": "missing_secret"}`. A wrong secret returns `401`
with `{"valid": false, "reason": "invalid_secret"}`. `remoteip` is optional
(`remoteIp` is accepted too). When given, the token address hash must match
that address. The caller's socket address is never used for this check.

Response:

```json
{
  "valid": true,
  "site_key": "klyro-web",
  "timestamp": 1703356800,
  "score": 0.0,
  "ip_hash": "64 hex characters",
  "hostname": "example.com",
  "action": "login",
  "cdata": ""
}
```

Invalid tokens return `200` with `{"valid": false, "reason": "..."}`. Reasons
are `invalid_encoding`, `invalid_json`, `expired`, `missing_signature`,
`invalid_token`, `invalid_signature`, `ip_mismatch`, `token_already_used`, and
`state_unavailable`. A token stays unspent when the only failure is
`ip_mismatch` or a bad signature. A successful check spends the token.

### POST /api/v1/captcha/siteverify

Accepts JSON (`Content-Type: application/json`) or
`application/x-www-form-urlencoded` bodies. Bodies over 64 KiB return
`bad-request`. Form-encoded (or any non-JSON content type) bodies are parsed
as form data.

| Field | Required | Meaning |
|---|---|---|
| `secret` | yes | The verify secret. |
| `response` | yes | The token from the widget. |
| `remoteip` | no | Visitor address to match against the token binding. |
| `idempotency_key` | no | Retries with the same key and token return the first result instead of failing the single-use check. |

Success response (`200`):

```json
{
  "success": true,
  "challenge_ts": "2026-08-19T17:12:35.000Z",
  "hostname": "example.com",
  "action": "login",
  "cdata": "",
  "error-codes": [],
  "score": 0.0
}
```

Failure responses use `error-codes`: `missing-input-secret`,
`invalid-input-secret`, `missing-input-response`, `invalid-input-response`,
`bad-request`, and `timeout-or-duplicate`. Expired and already-used tokens map
to `timeout-or-duplicate`; other invalid tokens map to
`invalid-input-response`. Check `hostname` and `action` in your backend when a
token can come from more than one page or action.

Idempotency entries live in memory for 5 minutes and are capped at 10,000.
The key combines the `idempotency_key` with a hash of the token.

### Compatibility routes and widget aliases

These routes map to the same handlers:

| Route | Handler |
|---|---|
| `GET /api/pow/challenge` | Challenge |
| `POST /api/verify` | Verify (checkbox) |
| `POST /api/score` | Score (invisible) |
| `POST /api/token/verify` | Token verify |
| `POST /siteverify` | Siteverify |
| `POST /turnstile/v0/siteverify` | Siteverify |
| `POST /recaptcha/api/siteverify` | Siteverify with the reCAPTCHA score convention |

On `/recaptcha/api/siteverify`, the response `score` is `1 - klyro score`
(higher means more human) and `klyro_score` holds the original Klyro risk
score.

The widget script is also served at `/turnstile/v0/api.js`, `/1/api.js`, and
`/recaptcha/api.js`. When loaded from one of those paths, the script answers
to `window.turnstile`, `window.hcaptcha`, or `window.grecaptcha` and reads the
matching HTML attributes (`.cf-turnstile`, `.h-captcha`, `.g-recaptcha`) and
hidden response fields. `GET /api/v1` lists the routes under `captchaCompat`.

## Web auth integration

`POST /api/v1/auth/web/signup` accepts `username`, `password`, optional
`displayName`, and a captcha token. `POST /api/v1/auth/web/login` accepts
`username`, `password`, and a captcha token. The token may be sent as
`captchaToken` or `klyro_captcha_token` in the JSON body, or in the
`X-Klyro-Captcha-Token` header.

Success responses match the normal login response and include the user fields
and a session `token`. Web sign-up returns `201`; web login returns `200`.

A missing token returns `403` with `{"error": "captcha_required"}`. A bad
token returns `403` with
`{"error": "captcha_failed", "message": "...", "reason": "..."}`. The backend
checks that the token action equals `login` or `signup`, that the token
hostname equals the request hostname when both are non-empty (host taken from
`Origin`, else `Referer`, else `Host`, port removed), and that the token was
minted for the request address. A valid token is then spent in memory and in
`captcha_used_tokens`. Reasons include the token verify reasons plus
`action_mismatch` and `hostname_mismatch`.

The sign-up routes share the existing sign-up rate limit (5 attempts per
address per hour). The login routes share the existing login limit (10
attempts per minute). All four login and signup routes use the same token
check and return the same validation errors.

## Desktop client

`ApiClient::Login` and `ApiClient::Signup` in `client/src/Net/ApiClient.cpp`
read `GET /api/v1/captcha/config`. The server always reports the check as
required. The client uses
`GET /api/v1/captcha/challenge?siteKey=<key>&protocolVersions=1`,
hashes its signals JSON with SHA-256, solves the nonce in
`client/src/Net/ProofOfWork.cpp`, waits for `minAgeMs`, and posts
`POST /api/v1/captcha/verify`. It then sends `captchaToken` to
`POST /api/v1/auth/web/login` or `POST /api/v1/auth/web/signup`. Web sign-up
returns the session token, so the client does not sign in a second time.
Requests include `Origin` and a `KlyroClient/<version>` user agent so the token
host binding and request headers stay consistent. The client also sends the
number of keys pressed on the sign-in or sign-up form in
`behavioral.keyEvents`, with no pointer samples.

## Admin settings

`GET /api/v1/admin/captcha` requires an admin session. It returns the current
settings, setup details including the verify secret, stats, recent action
counts, and the latest 25 verdicts. `GET /api/v1/admin/captcha/verdicts?limit=`
returns up to 200 verdicts.

`PUT`, `POST`, or `PATCH /api/v1/admin/captcha` accepts a partial object:

| Field | Default | Limits |
|---|---|---|
| `enabled` | `true` | Always `true`. Login and signup protection is mandatory. |
| `mode` | `"checkbox"` | `checkbox` or `invisible` |
| `protectSignup` | `true` | Always `true`. Signup protection is mandatory. |
| `protectLogin` | `true` | Always `true`. Login protection is mandatory. |
| `difficulty` | `4` | Integer 2 through 6 |
| `minAgeMs` | `1200` | Integer 0 through 15000 |
| `threshold` | `0.5` | Number 0.05 through 0.95 |
| `siteKey` | `"klyro-web"` | 3 to 64 lowercase letters, numbers, `-`, `_`, or `.` |

Unknown fields and out-of-range values return `400`. `enabled`, `protectSignup`,
and `protectLogin` are accepted for compatibility, but the server keeps them
`true` and ignores `false`. Settings updates are audited. Changing the signing
secret, `difficulty`, `minAgeMs`, or `threshold`
rebuilds the in-memory engine; existing tokens stay valid because the signing
secret does not change, and challenges, token claims, rate counters, suspicion
hits, and fingerprint memory reset.

`POST /api/v1/admin/captcha/rotate-secret` generates a new 48-character verify
secret. Existing signed tokens stay valid until they expire. Backends that use
the old verify secret get `401` after a rotation. The admin console shows this
under `/admin/captcha`, with a live preview widget, setup examples, action
counts, and recent verdicts.

Recent verdicts store the action, mode, score, pass/fail, reason, the
detection list (`category`, `score`, `confidence`, `reason`, and
`evidenceFamily`), a keyed address hash, and the time. The admin page shows the
detection reasons.

## Environment variables

| Variable | Effect |
|---|---|
| `KLYRO_CAPTCHA_ALLOWED_HOSTNAMES` | Comma-separated hostnames. When set, verification only succeeds when the request hostname (`Origin`, else `Referer`, else `Host` for web auth) is in the list. Empty means any host. |
| `KLYRO_CAPTCHA_SITE_KEYS` | Comma-separated site keys the engine accepts. Keys outside the list, and keys past the per-address cap (8 per hour), share one overflow bucket. Empty means any key. |
| `KLYRO_CAPTCHA_EXPERIMENTAL_BLOCKING` | Set to `stealth-corroboration-v1` to let `wouldBlock` experimental observations block a verdict whose score is below the threshold. |
| `KLYRO_CAPTCHA_UNTRUSTED_PEER` | Set to `1`, `true`, `yes`, or `on` when the backend sits behind a proxy it does not trust. Forwarding headers then count as suspicious and trusted JA4 headers are ignored. Default treats the peer as trusted. |
| `TRUSTED_JA4_HEADERS` | Comma-separated header names the engine reads for a JA4 value when the peer is trusted. Empty means no JA4 check. |

## Data and limits

- The signing secret (32 random bytes, stored as hex) and verify secret (24
  random bytes, stored as 48 hex characters) are generated when migration
  `0018_captcha.sql` runs.
- The IP binding uses the request socket address, the same source as the rest
  of the backend. Forwarded address headers are not trusted by this feature.
  The keyed address hash uses HMAC-SHA256 with a key derived from the signing
  secret over the normalized address. It matches only on the same server
  secret.
- In-memory caps: challenges 100,000; used solutions 100,000 (10 minute TTL);
  claimed token signatures 100,000 (10 minute TTL); fingerprint entries
  100,000 (16 members each, 15 minute TTL); suspicion sources 50,000 (16 hits
  each, 15 minute window); rate limiter keys 100,000; admission entries
  100,000; idempotent siteverify entries 10,000 (5 minute TTL). A restart drops
  unsolved challenges, token claims, suspicion and rate counters, fingerprint
  memory, and cached idempotent replies.
- Admission limits on the captcha routes: 20,000 requests per minute globally,
  600 requests per minute per source address, and 60 challenge requests per
  minute per source address. Over a limit returns `429` with
  `{"error": "rate_limited"}`.
- Engine per-key limits: challenge issuance allows 20 per 60 seconds for one
  site key and address (higher costs apply past 10; past 20 the minimum age is
  at least 10,000 ms). Verification rate checks add `rate_limit` detections
  (high rate above 5 per minute, exceeded above 10 per minute). When the
  signals carry a widget instance ID, verification allows 10 per minute for the
  same site key, address, device fingerprint, and instance; past that limit
  the token is withheld with reason `rate_limited`.
- `captcha_verdicts` keeps the newest 2,500 rows. Raw IP addresses, form
  values, and signal objects are not stored in this table.
- `captcha_used_tokens` stores token `jti` values for one hour so a used token
  cannot be replayed, including after a restart.
- The widget has no CDN or remote asset. It sends no data to another origin.
- Klyro Captcha is mandatory for every login and signup route on the website,
  in the desktop client, and on the direct `/api/v1/auth/login` and
  `/api/v1/auth/signup` routes. The admin settings cannot turn it off. API key
  routes are not gated by it. Rate limits and bot detection still apply.
- The backend does not terminate TLS itself and passes no native JA3 or JA4
  value to the engine. JA4 can be supplied through `TRUSTED_JA4_HEADERS` when
  the peer is trusted. The engine does not fetch agent directories or call
  external attestation services.
- A single backend process owns the in-memory challenge store. Run one backend
  process per database when you rely on unsolved challenges.
