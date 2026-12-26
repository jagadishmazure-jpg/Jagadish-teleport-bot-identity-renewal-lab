# Teleport Bot Identity Renewal Lab

By Aventure Cloud.

> **Fictional, offline simulation.** Every user, host, credential, and
> resource here is invented. This lab simulates one idea inspired by
> identity-based infrastructure access (the problem space Teleport works
> in). It is **not** Teleport, does not use Teleport code or APIs, does not
> connect to any real system, and is **not production software**. Nothing
> is deployed.

## Recruiter summary

Machines need identities too, but a bot with a permanent token is just credential sprawl with a cron job. This lab simulates bot identities that must renew before expiry: renewal rotates the token, revoked or already-expired bots cannot renew, and renewal can never widen the bot's roles.

Proof from a real local run: **20 tests pass**, the demo exits 0, and the
evaluation gate prints `EVALUATION GATE: PASS`. These are regression
checks on synthetic scenarios, not real-world performance or security
claims.

## How it works

1. `enroll` creates a fictional bot with capped TTL, fixed roles, and a versioned token.
2. `needs_renewal` flags bots inside the renewal window; `renew` extends expiry and rotates the token so the old one dies.
3. `verify_token` checks token, expiry, and revocation at use time; role escalation on renewal is refused.

## Security gates tested (bypass / reject / absent)

- Renewal before expiry succeeds and the old token stops working (rotation).
- Revoked bot renewal denied; revoked bot token denied at use time.
- Already-expired bot cannot renew; it must re-enrol (no resurrection).
- Absent/unknown bot renewal denied; unknown token denied.
- Renewal requesting wider roles denied (escalation); narrowing roles allowed.
- TTL above the cap and empty roles rejected at enrolment and renewal.

Every gate is tested three ways where it applies: the allowed path, a
rejected path, an absent/missing input path, and a bypass attempt (for
example tampering, casing tricks, self-approval, or a claimed approval
flag that the code deliberately ignores).

## How to run

Offline, Python standard library only, no network, no deployment:

```bash
python3 -m pytest -q                 # 20 tests
python3 scripts/demo.py              # end-to-end fictional scenario
python3 scripts/evaluation_gate.py   # prints EVALUATION GATE: PASS
```

Requires Python 3.11+ and pytest for the tests. The lab code itself has
zero third-party dependencies.

## Honest limits

- Simulation, not production: in-memory state only, no persistence, no
  network, no real cryptography, no real identity provider.
- Tokens are deterministic simulation strings, not signed certificates; no join tokens, attestation, or workload identity proofing are simulated.
- A green test suite here proves the simulated rules behave as written;
  it does not prove any real deployment is secure.

## Built vs planned

| Item | Status |
| --- | --- |
| Simulated core logic with fail-closed gates | Built |
| 20 tests (allowed / reject / absent / bypass) | Built |
| Demo script and evaluation gate script | Built |
| Real Teleport / IdP / cloud integration | Planned, not built |
| Persistence, networking, production hardening | Planned, not built |
