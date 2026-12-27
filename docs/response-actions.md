# Response actions and enforcement

The enforcement feature connects detections to actions. When a trigger fires,
Klyro can block an actor at the WAF, block IP addresses at the WAF, send a
webhook, or email your team. The admin console shows this feature under
**Enforcement** at `/admin/enforcement` and **Actors** at `/admin/actors`.
`/admin/response-actions` forwards to the Actions tab.

## Triggers and actions

| Trigger | Value | Notes |
|---|---|---|
| A confirmed rotating actor | `confirmed_rotating_actor` | An actor seen from 5 or more distinct addresses where at least half of its detections are automated or hostile. |
| A high-risk detection | `high_risk_detection` | A single detection at or above the score threshold. Default 80, range 1–100. |
| Any detection | `any_detection` | Every detection fires the action. |

| Action | Field | Notes |
|---|---|---|
| Block actor at WAF | `block_actor` | Rotating-actor trigger only. Creates a Klyro WAF actor rule. |
| Block IP | `block_ip` | Creates a Klyro WAF IP block. On the rotating-actor trigger it covers each address of the actor. |
| Webhook | `webhook` | `https://` URL. Klyro signs each request with HMAC-SHA256. |
| Email | `email` | Rotating-actor trigger only. Recorded in the local email outbox. |

Each action has a name, a description, an enabled toggle, one trigger, and one
or more actions. The API validates these rules:

- `block_actor` and `email` are refused on triggers other than
  `confirmed_rotating_actor`.
- Block actions need no external WAF. Klyro applies them with its built-in WAF.
- Webhook URLs must use `https://` and a public host. Loopback, private, and
  local hosts are refused. Set `KLYRO_WEBHOOK_ALLOW_PRIVATE=1` to allow `http://`
  and private hosts for local tests.
- At least one action is required.
- There are no plans. Every enabled action can be saved.

## Safety defaults

- **Klyro WAF is built in.** Klyro stores IP blocks and actor fingerprint rules
  in its own database and checks every request against them. It does not call
  AWS, Cloudflare, or any other WAF API.
- **Manual IP blocks always apply.** A manual block refuses matching requests
  with HTTP 403 and code `waf_blocked` in both Monitor and Enforce mode until it
  expires.
- **Monitor mode blocks nothing automatically.** In Monitor mode, automatic
  `block_actor` and `block_ip` runs are recorded with outcome `withheld`, and
  fingerprint rules have status `would_enforce`.
- **Enforce mode applies blocks and rules.** Automatic `block_ip` runs add the
  detection's keyed IP hash to the block list for 24 hours and record outcome
  `applied`. `block_actor` and ready confirmed rotating actors create an active
  actor rule with status `active`. Every request from a blocked address or with
  a matching actor fingerprint is refused with HTTP 403 and reason `ip_block` or
  `actor_rule`.
- **Emails are recorded, not sent.** No mail transport is configured. Each
  email run has outcome `recorded` and a row in `email_outbox`.

Map modes:

- `monitor` (default): record signals, apply manual IP blocks only.
- `enforce`: activate the clearance gate on token-enforced routes and apply
  Klyro WAF IP blocks and actor rules.

## Webhook payloads and headers

Headers on each request:

- `X-Klyro-Event`: `detection` or `rotating_actor_confirmed`.
- `X-Klyro-Delivery`: delivery id that starts with `dlv_`.
- `X-Klyro-Signature`: `sha256=<hex>` where the hex value is the
  HMAC-SHA256 of the raw request body with the action's webhook secret.

Detection payload:

```json
{
  "event": "detection",
  "detection_id": "decoy:12",
  "organization_id": "org_...",
  "ip": "<keyed ip hash>",
  "ja4": "<handshake or empty string>",
  "unified_score": 86
}
```

`detection_id` uses the form `decoy:ID`, `bot:ID`, or `edge:ID`.

Rotating-actor payload:

```json
{
  "event": "rotating_actor_confirmed",
  "actor_id": "9f1c0b7a3d2e4f55",
  "organization_id": "org_...",
  "ja4": "ja4_smoke_rot",
  "distinct_ip_count": 5,
  "aggregate_threat": 90,
  "detection_count": 5
}
```

A webhook secret is generated per action. The API returns `webhook_secret` once
when an action is created or when its webhook URL changes. List and get calls
do not include it.

## Klyro WAF

Klyro WAF is the built-in web application firewall. It needs no provider
account, key, or external connection. Each request is checked against Klyro WAF
before other routes run. A blocked request gets HTTP 403:

```json
{"error":"Blocked by Klyro WAF","code":"waf_blocked","reason":"ip_block"}
```

`reason` is `ip_block` or `actor_rule`.

- **IP blocks** match the client address or its keyed IP hash. Automatic blocks
  store the keyed IP hash. Manual blocks accept a valid IPv4 or IPv6 address and
  expire after the given hours (1–8760, default 24). The block list holds at
  most 10,000 active addresses. Expired blocks are removed by the background
  worker.
- **Actor rules** match the actor id derived from the request user agent and
  keyed IP hash. Rules have status `active` in Enforce mode and `would_enforce`
  in Monitor mode.
- `GET /api/v1/admin/waf-blocks` lists IP blocks.
- `POST /api/v1/admin/waf-blocks` adds a manual block with `address`,
  `duration_hours`, and `reason`.
- `DELETE /api/v1/admin/waf-blocks/:id` removes a block.
- `GET /api/v1/admin/enforcement/setup` returns the WAF mode, active block
  count, block list, and fingerprint rules.

## Actors

Actors are derived from `decoy_detections` and `edge_requests`. Test and owner
detections and `Klyro-Test/` or `WebDecoy-Test/` user agents are skipped.

- Non-browser user agents are keyed by the user-agent hash; browser-like user
  agents are keyed by the keyed IP hash.
- Verified agents are never offered for enforcement.
- An actor is **confirmed rotating** with 5 or more distinct IP hashes and at
  least 50% automated detections (score 20 or more, or a hostile threat
  category).
- An actor is **ready** when it is confirmed rotating with aggregate threat 60
  or more. Ready actors can become composite signature candidates.
- Handles look like `amber-otter-417`. The stable actor id is the first 16 hex
  characters of `sha256("klyro-actor:" + key)`.

The worker runs every 500 ms. It starts checkpoints for `decoy_detections`,
`bot_detections`, and `edge_requests` at the current maximum id, so only rows
added after startup are evaluated. Each rotating-actor action fires once per
actor.

## Clearance policy

The Policy tab manages token-enforced routes, tokenless clients, and machine
tokens.

- A token-enforced route has a pattern with `*` wildcards and a minimum trust
  grade: `any_valid_token`, `human_likely`, or `attested_human`.
- Real browsers earn a clearance token automatically. The clearance cookie is
  `klyro_edge_clearance` and the endpoint is `/api/v1/edge/clearance`.
- The **Attested human** grade needs an attester. None is configured, so this
  grade refuses everyone until one is added.
- Verified crawler categories pass the gate without a token. The allowlist
  keeps the same categories as the edge sensor verified crawler exceptions.
- Machine service tokens start with `klyro_svc_`. Send the token in the
  `X-Klyro-Service-Token` header. The token is shown once; only its prefix is
  listed. Revoked tokens are refused immediately.
- The Policy tab lists observed paths that no route or protected path covers.

## History and restore

The History tab reads `enforcement_audit`. Kinds are `mode`, `response_action`,
`waf`, `waf_block`, `route`, `allowlist`, `machine_token`, and `restore`.
Periods are `24h`, `7d`, and `30d`.

A history entry is restorable when it stores a policy snapshot. Restore puts
back the mode, the scoped routes with their trust grades, and the verified
crawler allowlist from before that change. Restore does not change signing keys,
machine credentials, WAF blocks, or the deny-list. Restore adds its own `restore`
entry, so the restore can be undone.

## Admin API routes

All routes require an admin session token. API keys never unlock these routes.
Requests without a token get `401`; non-admin users get `403`.

| Route | Method | Purpose |
|---|---|---|
| `/api/v1/admin/enforcement` | GET | Overview: mode, WAF status, counts, readiness, queue, composite rules |
| `/api/v1/admin/enforcement/mode` | GET, PUT, POST, PATCH | Read or set mode (`monitor` or `enforce`) |
| `/api/v1/admin/enforcement/setup` | GET | Setup data: WAF blocks, clearance, rules |
| `/api/v1/admin/enforcement/policy` | GET | Routes, grades, allowlist, machine tokens, unscoped paths |
| `/api/v1/admin/enforcement/policy/allowlist` | PUT, POST | Set `agentExceptions` categories |
| `/api/v1/admin/enforcement/routes` | POST | Add a route scope |
| `/api/v1/admin/enforcement/routes/:id` | PUT, PATCH, DELETE | Change or delete a route scope |
| `/api/v1/admin/enforcement/machine-tokens` | POST | Create a machine token (shown once) |
| `/api/v1/admin/enforcement/machine-tokens/:id` | DELETE | Revoke a machine token |
| `/api/v1/admin/enforcement/history` | GET | History with `kind`, `period`, and `limit` |
| `/api/v1/admin/enforcement/history/:id/restore` | POST | Restore the stored policy snapshot |
| `/api/v1/admin/response-actions` | GET, POST | List or create response actions |
| `/api/v1/admin/response-actions/:id` | GET, PUT, PATCH, DELETE | Read, update, or delete one response action |
| `/api/v1/admin/response-actions/runs` | GET | Runs with `outcome`, `trigger`, and `limit` |
| `/api/v1/admin/waf-blocks` | GET, POST | List IP blocks or add a manual IP block |
| `/api/v1/admin/waf-blocks/:id` | DELETE | Remove an IP block |
| `/api/v1/admin/actors` | GET | Actors with `slice` (`all`, `returning`, `rotating`, `ready`, `armed`) |
| `/api/v1/admin/actors/:id` | GET | Actor detail with footprints, user agents, and recent detections |

## Admin console

- **Enforcement > Overview**: mode form, tiles, readiness checks, Klyro WAF
  status, composite signatures, and the decision queue.
- **Enforcement > Policy**: token-enforced routes, unscoped paths, verified
  crawler allowlist, and machine service tokens.
- **Enforcement > Actions**: Response Actions list and editor. The editor
  disables actions that do not fit the chosen trigger. When opened from a
  detection or an actor, the trigger and score threshold are preselected and
  remain editable.
- **Enforcement > Setup**: Klyro WAF block list with the Block an address
  dialog, clearance token details, edge validator status, and fingerprint
  rules.
- **Enforcement > History**: filters, restore button, and undo.
- **Actors**: list with slices and counts. Actor detail shows the cross-IP
  footprint, user agents, recent detections, and a **Respond to actors like
  this** button.
- **Detection dialog**: a **Respond to detections like this** button and copy
  buttons for the keyed IP hash and user agent.

## Limitations

- Klyro WAF runs inside Klyro. It is not an external provider and does not
  replace a network-level firewall.
- Klyro stores keyed IP hashes, not raw IP addresses. ASN data is not available.
- No email transport is configured; email is recorded in the outbox only.
- No attestation provider is configured, so the `attested_human` grade refuses
  everyone.
