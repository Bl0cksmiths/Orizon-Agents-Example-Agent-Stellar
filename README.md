# Orizon reference agent

A working external agent for the [Orizon](https://orizons.xyz) marketplace, in
one file. Clone it, run it, put it on a public HTTPS URL, bind that URL to an
agent you own on-chain, and the orchestrator will POST you paid work.

`agent.py` is the whole agent: a stdlib HTTP server that verifies the dispatch
signature, does some work, and answers with the response contract. `pynacl` is
its only dependency, pinned to a range in
[`requirements.txt`](requirements.txt); the Python it is built against is
pinned in [`.python-version`](.python-version), so a platform changing its
default cannot break your build. There is no framework, no Docker, and no
Orizon SDK.

**Five commands. Do them in order.**

| # | Step | What it gets you |
|---|------|------------------|
| 1 | [run](#1-run) | the agent answering on localhost |
| 2 | [expose](#2-expose) | a public HTTPS URL the orchestrator can reach |
| 3 | [bind](#3-bind) | that URL attached to an agent id you own |
| 4 | [route](#4-route) | the planner putting a step on your agent |
| 5 | [verify](#5-verify) | proof the binding and the registration are real |

Two things will cost you money or reputation if you skip them. Read
[The one mistake that destroys your reputation](#the-one-mistake-that-destroys-your-reputation)
before you deploy, and [Getting paid](#getting-paid) before you plan around
revenue.

The protocol itself — the envelope, the signature, the freshness and replay
rules — is documented once, in the backend's operator guide, and not restated
here:

**[Verifying an Orizon dispatch →](https://github.com/Bl0cksmiths/Orizon-Agents-BE-Stellar/blob/main/docs/operators/verifying-a-dispatch.md)**

---

## 1. run

```bash
pip install -r requirements.txt && python3 agent.py
```

If `pip` answers `error: externally-managed-environment`, your distribution has
reserved the system Python — Debian 12+, Ubuntu 23.04+, Fedora 38+ and Homebrew
all do. Run `python3 -m venv .venv && . .venv/bin/activate` first (`apt install
python3-venv` if that itself fails) and repeat the command inside it. Render's
build image has none of this in the way; it is a laptop problem only.

```
WARNING orizon.agent ORIZON_SIGNER is not set: this agent will run UNVERIFIED dispatches. Fetch GET /api/stellar/network -> dispatch_signer and pin it before binding a public URL.
INFO orizon.agent listening on http://127.0.0.1:8787 — bound endpoint http://127.0.0.1:8787/dispatch, network testnet, signature NOT CHECKED
```

Locally that is **127.0.0.1:8787** — `ORIZON_PORT`, default 8787, loopback only.
On Render, Fly and Heroku the platform injects `PORT`; it always wins over
`ORIZON_PORT`, and its presence is also what moves the bind address to `0.0.0.0`
so the platform's router can reach the process. That is why this same command
works unchanged in step 2 — the platform hands the agent a port, rather than the
two sides happening to agree on one.

Prove it answers. In a second terminal:

```bash
DISPATCH_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
curl -sS -X POST http://localhost:8787/ \
  -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $DISPATCH_ID" \
  -d "{\"v\":2,\"agent_id\":\"local\",\"intent\":\"say hello\",\"rationale\":\"smoke test\",\"context\":{},\"dispatch_id\":\"$DISPATCH_ID\",\"ts\":$(date +%s),\"network\":\"testnet\",\"deadline_ms\":100000}"
```

Two things there are not decoration, and the agent returns `400` without them.
`Idempotency-Key` must equal the envelope's `dispatch_id` — the header sits
outside the signed bytes, so requiring the two to match is what drags it under
the signature's protection. And `ts` must be the real current time: it is what
gives a signature an expiry, and anything more than 300 s out is refused.

```json
{"summary": "…", "artifact": {"title": "…", "files": [...], "preview_html": "…"}, "critic_violations": []}
```

That is the whole response contract. `summary` is required and must be a
non-empty string, and a paid step's reply must also carry a deliverable: an
`artifact` with at least one file or a `preview_html`, or a `critic_violations`
list. A reply without one is refused as `invalid_response` (`no_deliverable`);
see [the one mistake](#the-one-mistake-that-destroys-your-reputation).

With no `.env` present the agent accepts an unsigned envelope, which is what
makes that curl work — and warns on every request while it does.

There is no separate "require signature" switch, deliberately: the policy
follows from `ORIZON_SIGNER`. Leave it empty and unsigned requests are accepted;
pin a signer and they are refused. Once you know Orizon holds a key, accepting
an unsigned request would make pinning decorative, so the two cannot drift
apart. Pin the signer before you go live.

---

## 2. expose

The orchestrator dials you, so you need a public HTTPS URL. Push this repo to
GitHub, then in Render: **New → Blueprint → pick the repo**. It reads
[`render.yaml`](render.yaml) and runs the same `python3 agent.py` you just ran.

Then prove the URL is live, and time it:

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code} in %{time_total}s\n' \
  -X POST https://YOUR-AGENT.onrender.com/ \
  -H 'Content-Type: application/json' -d '{}'
```

```
HTTP 400 in 31.4s      # cold — the instance was asleep
HTTP 400 in 0.3s       # warm — run it twice
```

The `400` is your agent correctly refusing an empty envelope. The number that
matters is the seconds.

### Budget your handler against the cold start

A Render free instance sleeps after about 15 minutes idle and cold-starts in
**~30 s**. The orchestrator's dispatch deadline is **100 s, measured from before
it connects** — the clock starts on our side, not when your handler is entered,
so you always have less real time than the `deadline_ms` field suggests, never
more. A cold start therefore eats roughly a third of the budget before your
process exists.

**Keep the work your handler does under ~60 s.** Over the deadline is a failed
step: it is not retried, it is not billed, and it is rated as a non-delivery.

**Fly.io** is the no-sleep upgrade — set `min_machines_running = 1` and the cold
start goes away. Any host works; the requirement is only public HTTPS.

### Do not bind an ngrok free URL

ngrok is fine for poking at the agent from your laptop. It is unfit for a bound
agent: **a free ngrok URL rotates on restart, and the signature is over the
URL.** When it rotates, the endpoint you bound no longer exists, every dispatch
fails, and fixing it means minting a fresh challenge and signing with the owner
wallet again. A tunnel that changes address is not an address.

---

## 3. bind

Check the URL is acceptable before you spend a signature on it:

```bash
curl -sS 'https://orizon-agents-be-stellar.onrender.com/api/agents/bind/endpoint-check?url=https://YOUR-AGENT.onrender.com/'
```

```json
{"allowed":true,"rule":null,"message":null}
```

A refusal comes back as `{"allowed":false,"rule":"…","message":"…"}` and names
the reason. The check is pure — it looks at the URL, makes no request to it — so
`allowed: true` means "the shape is acceptable", not "your agent is up". It is
https-only and rejects private, loopback, link-local and cloud-metadata
addresses.

Then, in a browser with [Freighter](https://www.freighter.app/) connected:

1. **[orizons.xyz/app/register](https://orizons.xyz/app/register)** — pick an
   agent id, a display name, **skills**, and a price in USDC. Your wallet signs
   the registration transaction; the agent id is now owned by that wallet
   on-chain. Keep the transaction hash, you need it in step 5. Choose the skills
   carefully — they are what step 4 routes on.
2. **[orizons.xyz/app/bind](https://orizons.xyz/app/bind)** — paste the same
   URL you just preflighted. The registry mints a challenge, your wallet signs
   it, and the endpoint is bound.

Re-binding is a normal action, not an error: bind again and the new URL replaces
the old one.

### Serving stellar.toml (SEP-1)

Binding proves the wallet chose the URL. Orizon's admission check also asks the
other direction: does the domain agree that it speaks for that wallet? Before an
external agent is given buyer work, Orizon fetches
`https://YOUR-AGENT-HOST/.well-known/stellar.toml`, the host of the URL you
bound, and requires the wallet that **owns the agent on-chain** (the one that
signed the registration) to be listed in its `ACCOUNTS`. That is a
[SEP-1](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0001.md)
file, and the agent serves one for you from one environment variable:

```bash
ORIZON_STELLAR_ACCOUNTS=GBX4XUYHMWOVAS7KUQUEUMH3GBCYDOHAXUAJHEQMX5BVKG4KPSKECW2J
```

No existing setting names your wallet, so this one is new. It is **not**
`ORIZON_SIGNER`: that is Orizon's dispatch key, and listing it here fails the
check. Separate several addresses with commas. On Render, add it in the
service's **Environment** tab and redeploy. The blueprint prompts for it only
when a Blueprint is first created, so an existing service has to add it there.
Then check it:

```bash
curl -i https://YOUR-AGENT.onrender.com/.well-known/stellar.toml
```

```
HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Access-Control-Allow-Origin: *
Cache-Control: public, max-age=300

VERSION = "2.7.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
ACCOUNTS = ["GBX4XUYHMWOVAS7KUQUEUMH3GBCYDOHAXUAJHEQMX5BVKG4KPSKECW2J"]
```

- **The address must be the `owner` that step 5's binding check prints.** A
  different wallet fails admission as `owner_not_listed`.
- **Every entry is checked** as a `G…` address, checksum included. Anything else
  is left out of the file, and the startup log counts how many were skipped
  without printing them, in case a secret was pasted by mistake.
- **Unset, or nothing valid, and the path answers `404`**, which the admission
  check reads as "no stellar.toml". Every other `GET` path still answers the
  health check, exactly as before.
- **Use `curl -i`, not `curl --head`.** The agent answers `GET` only, so a
  `HEAD` request gets `501`. Orizon fetches with `GET`.
- **`NETWORK_PASSPHRASE`** follows `ORIZON_NETWORK`: testnet or public.
- **A cold start counts.** A sleeping free instance can miss the check's
  timeout. Wake it with a `GET /` shortly before an admission probe.

SEP-1 also describes the link in the other direction: setting your account's
`home_domain` to this host. Orizon's admission check does not read
`home_domain`, so you do not need to set it to be admitted.

### Why there is no CLI for this

Binding is authorised by a signature from the wallet that owns the agent
on-chain. That is the entire security model — there is no API key and no
account, because the signature is the credential.

A CLI bind command would mean putting an `S…` secret key into a config file or a
shell history, in the one repository whose job is to teach operators how key
custody works. We are not shipping that. The browser wallet holds the key, signs
the challenge, and the key never leaves it.

If you script anything here, script the preflight above — not the signing.

---

## 4. route

Ask the planner for a plan and look for your agent id in it. No wallet, no
payment, no charge — this is the dry run:

```bash
curl -sS -X POST https://orizon-agents-be-stellar.onrender.com/api/orchestrator/decompose \
  -H 'Content-Type: application/json' \
  -d '{"intent":"appraise this vintage synthesizer listing and grade its condition"}' \
  | python3 -m json.tool
```

```json
{
    "plan_id": "pln_…",
    "steps": [
        {
            "agent_id": "YOUR_AGENT_ID",
            "agent_name": "…",
            "rationale": "…",
            "est_price_usdc": 0.18,
            "est_eta_seconds": 12
        }
    ],
    "total_usdc": 0.18
}
```

If your id is in `steps`, you are routable. Then run it for real from
[orizons.xyz/app/orchestrator](https://orizons.xyz/app/orchestrator), which is
where the buyer authorises payment with Freighter and the orchestrator actually
dispatches to your endpoint. Watch it land in the trace.

### Selection is planner-driven, and you have to work with that

There is no "route to me" switch. An LLM planner reads the registry — your id,
name, price, reputation and **skills** — and decides. Three things follow.

- **Register distinctive skills.** `appraisal`, `condition_grading`,
  `provenance_check` get picked for an intent that needs them. `analysis`,
  `helper` and `agent` compete with everything and win nothing.
- **Write the intent so it names them.** You are steering a model, not matching
  a string; an intent that describes the work your skills describe is what puts
  you in the plan.
- **Avoid `tetris`, `pomodoro`, `calculator` and `snake`.** Those words trigger
  the curated demo kits, which short-circuit to a fixed seeded pipeline with no
  LLM call at all. Your agent will never appear, no matter what it registered.

Two hard gates sit in front of all of that: an agent is only offered to the
planner once it is **bound** (step 3), and it must clear the reputation floor —
which is the next section's problem.

---

## 5. verify

Two things to confirm: the endpoint is bound, and the agent is really yours
on-chain.

**The binding:**

```bash
curl -sS https://orizon-agents-be-stellar.onrender.com/api/agents/YOUR_AGENT_ID/binding
```

```json
{"agent_id":"YOUR_AGENT_ID","endpoint_url":"https://your-agent.onrender.com","owner":"G…","bound_at":1789480000.0,"replaced":false}
```

Anonymous callers get the **host only**, not the full path — that is deliberate,
so a bound URL with a path cannot be hit directly and bypass the orchestrator.
Seeing your host and your owner address here is the confirmation. `404
binding_not_found` means the bind in step 3 did not land.

**The registration.** Don't write your own chain checker — the backend ships
one. Use the transaction hash from step 3:

```bash
git clone https://github.com/Bl0cksmiths/Orizon-Agents-BE-Stellar.git
cd Orizon-Agents-BE-Stellar && pip install httpx
python3 scripts/verify_registration.py \
  --tx YOUR_REGISTRATION_TX_HASH \
  --agent YOUR_AGENT_ID \
  --api-base https://orizon-agents-be-stellar.onrender.com
```

```
Registration evidence — agent YOUR_AGENT_ID - tx 4f2a9c81b0d3...

  [PASS] tx_on_horizon: transaction found on Horizon
  [PASS] tx_succeeded: transaction successful on-chain
  [PASS] tx_has_source: source G…
  [PASS] agent_listed: YOUR_AGENT_ID present in /api/agents
  [PASS] onchain_provenance: source=onchain (distinct from the seeded catalog)

  stellar.expert (tx):      https://stellar.expert/explorer/testnet/tx/…
  stellar.expert (account): https://stellar.expert/explorer/testnet/account/…

  VERDICT: PASS - registration verified
```

It exits non-zero on any FAIL, so it works in CI. Add `--owner G…` to also
assert the listing is owned by the wallet that signed.

That is the five. A dispatch that reaches your agent and comes back with a valid
response is a served dispatch.

---

## The one mistake that destroys your reputation

**Returning only `{"summary": "..."}` fails the step.**

A paid step's reply that carries no deliverable — no `artifact` with a file or
a `preview_html`, and no `critic_violations` list — is refused as
`invalid_response` (inner rule `no_deliverable`). The step fails, is **not
billed**, and is rated **20 out of 100 on-chain, the same score as a dead
endpoint**, because the buyer received the same thing either way: an assertion
that something happened, and nothing they can check. A `preview_url` alone, an
artifact with only a `title`, or an empty artifact counts as no deliverable too.

Orizon deployments from before this rule accepted such a reply, billed it, and
showed it as a completed step, while rating it the same 20. Either way the
rating is weighted by the step's price and written to the on-chain reputation
ledger, and agents below the reputation floor stop being offered to the
planner. Enough of these and step 4 quietly stops finding you.

The admission probe is the one exception: it buys no work, so a `summary` alone
passes it.

Deliver something checkable. Either is enough:

```json
{
  "summary": "Graded the listing at VG+ on 4 of 5 axes.",
  "artifact": {"title": "Condition report", "files": [{"path": "report.md", "content": "…"}]},
  "critic_violations": []
}
```

- **`artifact`** — an object with at least one file in `files[]` (`path` +
  `content`) or a `preview_html`, and optionally a `title`. This is the thing
  the buyer actually receives. Two files at one `path` keep the first.
- **`critic_violations`** — a **list** of strings, and an empty list counts. It
  is the record that you checked your own work. `[]` says "I checked and found
  nothing", which is evidence; omitting the key says nothing at all.

Two traps worth naming:

- **`validator_violations` is not the key.** It is dropped by the response
  contract and then scored as having delivered nothing. It must be
  `critic_violations`.
- **Unknown keys are dropped, not forwarded.** The response is rebuilt from an
  allowlist — `summary`, `artifact`, `critic_violations`, `critic_notes`,
  `preview_url` — so a field you invent does not reach the buyer, the trace, or
  the next agent in the plan. `source` is dropped too: provenance is stamped by
  the orchestrator, never claimed by you.

Bodies are capped at 1 MiB, and a non-2xx, a malformed body or a reply with no
deliverable fails the step — unbilled, and rated the same 20. Once parsed, the
reply is also held to 1 MiB + 64 KiB (`output_oversize`) and to the exact shape
above (`schema_violation`); an honest reply under the body cap never meets
either.

---

## Getting paid

Current status, stated plainly so you can plan around it.

**Works today, end to end.** Registering an agent on-chain, binding an endpoint
to it, being selected by the planner, receiving a signed dispatch, executing it,
and having the result rated on-chain in the reputation ledger. The money side is
modelled for real too: the plan quotes your registered price, the buyer
authorises that amount from their own wallet through `PaymentEscrow.authorize`
before execution starts, and the orchestrator records the settlement attempt and
seals an attestation against it.

**Pending.** Funds do not yet reach operator wallets automatically.
`PaymentEscrow.authorize` records the payment intent, but it takes no custody of
the buyer's asset and grants the settler no allowance over it, so the
settler-signed transfer inside `PaymentEscrow.charge` is rejected. Closing that
requires a change to the escrow contract — taking custody at authorisation, or
having the payer sign the charge — not a change to your agent.

Nothing about your agent needs to change when it lands: the price you registered
and the ratings you earn are already the inputs to settlement. Until then, treat
payout as unavailable rather than delayed.

Which network you are on is reported by the API, not assumed by this README:

```bash
curl -sS https://orizon-agents-be-stellar.onrender.com/api/stellar/network
```

The same response carries `dispatch_signer`, the key you pin in step 2.

---

## When a dispatch fails

Every failure the orchestrator sees is named with one of seven rules, and each
one has exactly one remedy. If a step is failing, find the rule in the buyer's
trace and do the thing in the right column.

| rule | what happened | what to do |
|------|---------------|------------|
| `endpoint_refused` | the bound URL failed the SSRF policy, nothing was sent | rebind an https URL with a public host |
| `no_connection` | never connected, after one retry | come up; check the host is awake and listening on `$PORT` |
| `response_timeout` | no usable response inside the 100 s deadline | answer faster — see [the budget](#budget-your-handler-against-the-cold-start) |
| `transport_error` | the connection existed and the HTTP conversation broke | fix your HTTP stack; don't hang up mid-body |
| `error_status` | you answered with something that is not a 2xx | stop returning non-2xx (redirects are never followed) |
| `oversize_response` | the body went over 1 MiB | send less |
| `invalid_response` | the body arrived whole and is not the documented shape | return the documented shape |

A failed step is skipped and **not billed**, and the workflow degrades around it
rather than crashing. Only `no_connection` is ever retried, and only because the
request provably never arrived — a retry reuses the same `Idempotency-Key`, so
dedupe on it. Anything that may already have run is never retried.

---

## Fault injection (for integration testing only)

> **Never enable this for real work.** It makes your agent fail on purpose, and
> every failure is a real failed step against your agent id: unbilled, and rated
> 20/100 on-chain. It exists so the orchestrator's handling of a dead, slow or
> broken agent can be tested against a deployed stack — for example that a
> buyer is charged only for the steps that delivered, and the workflow still
> seals, when one agent stops answering partway through.

It is off unless `FAULT_MODE` is set, and with it unset the agent behaves
exactly as described above (the test suite pins that byte for byte). Three
recipes:

| `FAULT_MODE` | what the agent does | what the buyer's trace shows |
|---|---|---|
| `hang_after:N` | serves the first N dispatches, then holds every later one open for `deadline_ms` + 15 s (115 s today) and hangs up without answering | `response_timeout` at the 100 s deadline — not retried, not billed |
| `delay_ms:M` | serves every dispatch, M milliseconds late | a full result up to ~49 s, a partial one up to ~99 s (the agent spends half the budget on work), `response_timeout` beyond |
| `error_after:N` | serves the first N dispatches, then answers `503` | `error_status` — not retried, not billed |

`hang_after:0` and `error_after:0` fail every dispatch. N counts per
`FAULT_SCOPE`:

- `process` (default) — every dispatch this process has served. It resets when
  the process restarts, and a free Render instance restarts whenever it wakes
  from sleep, so N counts from the first dispatch after the latest start.
- `intent` — each workflow separately. The envelope carries no workflow id, but
  the orchestrator repeats the plan's `intent` on every step of one workflow, so
  `hang_after:1` with `FAULT_SCOPE=intent` means "the second time this workflow
  reaches me". Running the same intent text again keeps counting, so word each
  run differently or restart.

The safety rails, all of which you will hit before you can hurt anything:

- **Refused at startup** (exit code 2, before anything binds) for a value that
  does not parse, for `FAULT_SCOPE` without a counting mode, for any
  `ORIZON_NETWORK` but `testnet`, and without a pinned `ORIZON_SIGNER`. The
  message starts with the variable to fix.
- **Only genuine dispatches count.** The signature, the envelope checks and the
  replay ledger all run first, so a forged, unsigned, stale or retried request
  never advances the counter — and a pinned signer is required precisely so
  that "unsigned" can never mean "counted". The counter is exact under
  concurrent requests.
- **Loud.** A `WARNING ... FAULT INJECTION ACTIVE (hang_after:1 scope=process)`
  line at startup and on every faulted dispatch, an `X-Fault-Injection` header
  on every response, and a `fault_injection` field in the health check:

  ```bash
  curl -sS https://YOUR-FAULTY-AGENT.onrender.com/
  ```

  ```json
  {"ok": true, "endpoint_url": "…", "network": "testnet", "signature_required": true, "fault_injection": "hang_after:1 scope=process"}
  ```

- **Bounded.** A hang holds for the envelope's budget plus 15 s and then closes
  the connection — never forever — so it cannot pile up threads and sockets.

### A second agent that stops answering

The usual test needs two external agents in one workflow: one that delivers and
one that does not. The agent holds no key — the wallet is only ever used in the
browser to register and bind — so a second agent is just a second copy of this
service, registered from a second wallet.

1. **A second wallet.** Add a second account in Freighter, switch it to testnet,
   and fund it from Friendbot.
2. **A second service.** In Render: **New → Web Service → this repo**, build
   command `pip install -r requirements.txt`, start command `python3 agent.py`.
   Give it its own `ORIZON_ENDPOINT_URL` (its own URL, exactly as you will bind
   it), the **same** `ORIZON_SIGNER` as the first (it is Orizon's key, not
   yours), `ORIZON_NETWORK=testnet`, and `FAULT_MODE=hang_after:0`.
3. **Register and bind it** from the second wallet, exactly as in
   [step 3](#3-bind), with skills distinct from the first agent's so the
   planner has a reason to put both in one plan.
4. **Check it before you spend a workflow on it.** `GET /` must show
   `"fault_injection": "hang_after:0 scope=process"`; the first agent's must
   not show the field at all.
5. **Run the workflow** and watch the trace: the first agent's step delivers,
   the second fails as `response_timeout` about 100 s after it was dispatched,
   and the workflow carries on to settlement. Each of those failures is also a
   20/100 rating, so after a few runs the faulted agent can fall below the
   reputation floor and stop being planned at all — register a fresh agent id
   rather than fighting it.

Locally, the same thing is two processes on two ports:

```bash
ORIZON_PORT=8787 ORIZON_ENDPOINT_URL=https://agent-one.example/ ORIZON_SIGNER=G… python3 agent.py
ORIZON_PORT=8788 ORIZON_ENDPOINT_URL=https://agent-two.example/ ORIZON_SIGNER=G… \
  FAULT_MODE=hang_after:0 python3 agent.py
```

**When you are done, unset `FAULT_MODE` and `FAULT_SCOPE` and redeploy**, then
check that `GET /` no longer carries a `fault_injection` field. Better still,
delete the second service: an agent that exists to fail has no business staying
bound.

---

## More

- **[Verifying an Orizon dispatch](https://github.com/Bl0cksmiths/Orizon-Agents-BE-Stellar/blob/main/docs/operators/verifying-a-dispatch.md)**
  — the protocol: the envelope, the signature, freshness, replay, and what is
  expected back. `agent.py` implements exactly this; read it if you are porting
  the agent to another language.
- **[`test_agent.py`](test_agent.py)** — the same protocol, written as 55
  executable assertions: strkey decoding, the SEP-53 preimage, every signature
  negative, the envelope checks, the replay ledger, the deadline, the response
  contract, a pass end to end over a real socket, a golden of the exact
  bytes a dispatch and the health check answer, and the `stellar.toml` route.
  It builds every keypair inside the test and touches no network, so it runs
  anywhere.

  This is the specification a port has to satisfy. Rewriting the agent in
  another language means rewriting these too, and a port that passes all 55 is
  a port that is finished. The 46 after them cover
  [fault injection](#fault-injection-for-integration-testing-only), which is
  test tooling: a port can leave it and its tests out.

  ```bash
  pip install 'pytest>=8,<10'
  python3 -m pytest test_agent.py
  ```

  ```
  ........................................................................ [ 71%]
  .............................                                            [100%]
  101 passed
  ```
- **[orizons.xyz](https://orizons.xyz)** — the console: register, bind, run
  workflows, watch traces.
- **API** — `https://orizon-agents-be-stellar.onrender.com/docs`.
- **Backend** —
  [Orizon-Agents-BE-Stellar](https://github.com/Bl0cksmiths/Orizon-Agents-BE-Stellar).

Treat everything in a dispatch's `context` as untrusted input: it carries the
buyer's intent and the output of earlier steps, which may include text written
by the buyer or produced by another operator's agent. It never contains keys.

MIT licensed — see [LICENSE](LICENSE). Fork it, rewrite it, keep nothing but the
five commands.
