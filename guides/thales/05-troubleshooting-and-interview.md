# Troubleshooting and Interview Prep: Failure Modes, Runbooks and Talking About Keys

> Part 24 of the SOC & SIEM Fundamentals series, in the [Thales](README.md) section. This guide assumes [Implementation](04-implementation.md) — the Meridian Pay estate (`meridianpay.example`) is now live, and things break. Part A is a runbook for the fourteen failure modes that account for most key-management incidents. Parts B and C prepare you to talk about all of it in an interview.
>
> **Last verified: 2026-12.** Product-specific details tagged **(verify current)** — role names, policy names, recovery mechanics — must be checked against current vendor documentation. Generic diagnostic method does not expire; product specifics do.

**In one line:** key management breaks in a dozen recognisable ways, almost all of them identity, time or custody problems wearing a cryptography costume — learn to tell them apart, then learn to explain them.

## What you'll learn

- A diagnostic order separating network, authentication, authorisation and key-availability faults.
- Fourteen failure modes (F1–F14): symptom → causes → confirm → fix → SOC signal, with a quick-reference table, example error strings, and two worked diagnostic walkthroughs.
- Thirty-two interview questions in three tiers, with model answers.
- Two STAR practice stories from Meridian Pay (labelled practice scenarios).

## Part A. Failure modes F1–F14

**Diagnostic order (every time):** (1) reachable (network, port, TLS)? (2) authenticated (certificate, credential, clock)? (3) authorised for this key/operation (policy, role, domain/partition)? (4) key exists here, usable? Most "crypto failures" resolve at steps 1–3 — don't skip to 4 because the error mentions a key.

**Quick-reference: symptom → cause → fix.** Error strings are illustrative: PKCS#11 `CKR_*` codes are standard Cryptoki codes (OASIS PKCS#11), KMIP result reasons are standard KMIP enumerations, TLS alerts are standard TLS descriptions. Strings marked (verify current) are product-specific — confirm against your version's docs.

| # | Symptom (example error) | Likely cause | Fix (first move) |
|---|---|---|---|
| F1 | Connect timeout; TLS `certificate_expired`; `CKR_TOKEN_NOT_PRESENT` | Path/firewall, service down, expired cert, clock skew | Test TCP/TLS from client; read the real TLS error; compare clocks |
| F2 | `CKR_KEY_HANDLE_INVALID`; `CKR_OBJECT_HANDLE_INVALID`; KMIP `Item Not Found` | Partition unsynchronised, stale handle, wrong domain | Compare partition inventory; fresh session; re-clone if missing |
| F3 | KMIP `Permission Denied`; key-manager authorisation denial (verify current) | Role remap dropped the grant after upgrade | Diff effective permissions vs pre-change export; re-grant minimum |
| F4 | DB won't open; `CKR_USER_NOT_LOGGED_IN` (PKCS#11 path); EKM provider master-key error (SQL Server, verify current) | F1/F3, expired DB-host cert, wrong key version | Diagnostic order from DB host over its PKCS#11/EKM path; test key-use as service account |
| F5 | "Replication degraded" (verify current); nodes disagree | Inter-site partition, version mismatch, skew | Check replication both nodes; canary key A→B; converge, don't force |
| F6 | `CKR_PIN_INCORRECT` burst, then `CKR_PIN_LOCKED` | Stale-password retries or guessing (D1) | Stop/fix offending client first, then authorised unlock |
| F7 | `CKR_WRAPPED_KEY_INVALID`; KMIP `Cryptographic Failure` | Wrong/lost backup key, wrong domain, version gap | Verify checksums, custodians, versions; test-restore isolated |
| F8 | Sign timeouts at peak; client operation timeout (verify current) | HSM saturation, too few sessions, remote latency | Check queue depth/HA balance; add sessions; rebalance |
| F9 | TLS `certificate_expired` on UI/API/KMIP | Unowned long-lived cert, renewed on one node only | Renew node-by-node; 30/14/7-day expiry alerts |
| F10 | No error — events stop arriving; forwarder queue full (verify current) | Forwarder down, forwarding disabled, parser drift | Split arriving-unparsed vs absent; test event; D3 if disabled |
| F11 | Partition unavailable; `CKR_DEVICE_ERROR`; tamper event (verify current) | Tamper/zeroization: attack, environment, fault | Preserve evidence; ceremony restore from backup HSM |
| F12 | TLS `bad_certificate`; token "not yet valid" (verify current) | NTP failure, VM drift | Compare clocks to trusted source; restore authenticated NTP |
| F13 | Key access broken across workloads right after an upgrade (mixed F1/F3/F4 shapes) | Connector/client version mismatch, licence feature block, permission drift, cert expiry surfaced by restart | Run guide 04 §7 post-upgrade checklist; compatibility matrix; rollback criteria |
| F14 | Keys/policies differ between nodes or HSM members after an upgrade | Staged upgrade halted mid-way, replication/partition sync not converged, version pairing broken | Halt staging; compare inventories; re-synchronise/re-clone under change control |


### F1. Application can't reach the HSM / key manager

- **Symptom:** client errors such as connection timeouts, TLS handshake failures, or "service unavailable" from database EKM providers, PKCS#11 clients or KMIP clients.
  - *Example errors (illustrative):* TCP connect timeout; TLS alert `certificate_expired`; PKCS#11 `CKR_TOKEN_NOT_PRESENT` (standard Cryptoki code: no token in the slot — device/path problem, not a key problem).
- **Likely causes (ordered):** firewall/path change; service down/rebooting; expired certificate breaking TLS; NTP skew beyond mTLS tolerance; wrong endpoint after change (KMIP clients: port 5696; database clients use their PKCS#11/key-agent or EKM provider path, not KMIP — test the path the failing workload actually uses).
- **Confirm:** TCP reachability from the client; read the real TLS error (expiry/skew announce themselves); appliance/cluster health; compare clocks.
- **Fix:** restore path/service; renew certificates via change control; correct NTP. Never disable certificate verification "temporarily" — that trades an outage for a silent hole.
- **SOC signal:** client-side error logs spike; key-manager audit shows connection failures from one source. A single-host F1 is an operations ticket; simultaneous F1 across hosts is an incident.

### F2. "Key not found" after HA failover

- **Symptom:** after an HSM HA failover or key-manager node switch, clients report missing keys or invalid object handles.
  - *Example errors (illustrative):* PKCS#11 `CKR_KEY_HANDLE_INVALID` / `CKR_OBJECT_HANDLE_INVALID` (standard codes: the handle does not refer to an object in this session/token); KMIP result reason `Item Not Found` (standard KMIP enumeration).
- **Likely causes:** partitions unsynchronised (key never cloned across); stale cached object handle; client in the wrong partition/domain; key created inside the replication window before failover.
- **Confirm:** compare active partition/domain inventory with expected; check HA sync status; restart the client session and retry.
- **Fix:** re-synchronise/re-clone under change control; re-point the client; if the key never replicated, restore from backup (guide 04 §5) and review the race.
- **SOC signal:** key-not-found errors clustered immediately after a failover event. Correlate with HA state-change logs before treating as tampering — but do check D3 for a key deletion that replication carried everywhere.

### F3. Permission denied after an upgrade or policy migration

- **Symptom:** previously working service accounts are denied key use after a platform upgrade or policy migration; applications fail with authorisation errors while authentication succeeds.
  - *Example errors (illustrative):* KMIP result reason `Permission Denied` (standard KMIP enumeration — an authorisation refusal); key-manager authorisation-denial wording in the audit record (verify current); session/login permission errors on the PKCS#11 path. Match the error shape to the cause: a grant problem produces authorisation refusals, not key-attribute errors.
  - *Not this failure:* read the error before chasing causes:

    | Error | Means | Chase |
    |---|---|---|
    | `Permission Denied` | Who you are can't do this (grant/role missing) | Role mappings, group membership, domain scope |
    | `CKR_KEY_FUNCTION_NOT_PERMITTED` | This key can't do this (its usage attributes forbid it — e.g. a sign-only key asked to decrypt) | Usage mask, wrong key selected |

    Chasing role mappings for the second code wastes the window; chasing key attributes for the first wastes it the other way.
- **Likely causes:** role/group remapping dropped the grant; policy re-scoped to another domain; upstream group change. (Separate sub-case: usage-mask/policy narrowed the operations a key allows — that one surfaces as `CKR_KEY_FUNCTION_NOT_PERMITTED`.)
- **Confirm:** diff effective permissions against the pre-change export (guide 04 §7); read the denial reason in the audit record; verify group membership.
- **Fix:** re-grant minimum rights via change control; fix the role mapping; add the account/key pair to post-upgrade smoke tests.
- **SOC signal:** D3-adjacent — a burst of authorisation denials for production service accounts. Denials for *human* admin identities outside a change window stay D3 territory; treat the two differently.

### F4. Database won't open after restart (TDE master key unreachable)

- **Symptom:** Oracle or SQL Server fails to open an encrypted database after a restart, reporting it cannot access the external master key.
  - *Example errors (illustrative):* on the Oracle path — PKCS#11 `CKR_USER_NOT_LOGGED_IN` (standard code: operation needs a logged-in session) and key-agent/PKCS#11 client errors; on the SQL Server path — EKM provider errors reporting it cannot access the TDE protector (wording verify current); database-side 'cannot access master key' wording (verify current). **Not** KMIP result reasons: neither database path speaks KMIP to the key manager (Oracle uses PKCS#11/key-agent, SQL Server uses its EKM provider — both CADP/NAE-based, reaching CTM's NAE interface on port 9000, verify current; test that port first in a TDE connectivity failure), so KMIP strings such as `Authentication Not Successful` will never appear in a TDE incident — reserve them for KMIP clients (backup, storage).
- **Likely causes:** F1 (key manager/HSM unreachable from the database host); F3 (database service account lost key-use rights); expired client certificate on the database host; key-manager cluster unavailable; wrong key version referenced after rotation.
- **Confirm:** diagnostic order from the DB host **over the path that database actually uses** (PKCS#11/key-agent for Oracle, EKM provider for SQL Server): reachability of that path, TLS/certificate, test key-use as the service account, then key state/version. Testing the KMIP port during a TDE failure tests a door the database never knocks on.
- **Fix:** restore the failing layer (re-grant under emergency change if authorisation drifted; correct the key-version reference if wrong). No fallback to local keystores without a recorded risk decision.
- **SOC signal:** database-down alert plus key-manager denials or connection failures from the database host. This is the highest-blast-radius failure in this guide: key availability *is* database availability.

> **SOC angle:** F4 is why key-manager availability belongs in the SOC's critical-asset list with the same severity as the databases it serves. A key-manager outage alert that pages nobody will be discovered by the database team instead.

### F5. Cluster node out of sync / replication lag

- **Symptom:** nodes disagree about keys, policies or users; changes made on one node appear late or never on the other; cluster health shows degraded replication.
  - *Example error (illustrative):* cluster health showing replication lag/degraded state (product-specific wording, verify current); the canary test — a key created on node A not appearing on node B — is the portable symptom.
- **Likely causes:** inter-site partition; node down beyond the replication window; clock skew; mid-upgrade version mismatch; resource exhaustion.
- **Confirm:** replication status on both nodes; canary test (key on A, time appearance on B); network and clocks.
- **Fix:** restore connectivity and let replication converge; for true divergence, follow the vendor reconciliation procedure (verify current) after a backup. Never force-sync over newer production keys without evidence of authority.
- **SOC signal:** audit records from the two nodes diverge; D3 correlation must consider both nodes' logs or it will miss changes made on the quieter one.

### F6. HSM locked out after repeated failed logins

- **Symptom:** a role (Crypto Officer, Crypto User) refuses authentication after a burst of failures; applications using that role stop. Note the scope precisely: a **role lockout** locks that role's authentication (the blast radius is everything using that role — for a web tier's Crypto User, that can be all signing); it is not the whole partition locking, and other roles/partitions keep working. State which one you have before reporting impact.
  - *Example errors (illustrative):* PKCS#11 `CKR_PIN_INCORRECT` repeated, then `CKR_PIN_LOCKED` (standard codes: wrong PIN, then PIN locked after repeated failures — the lockout working as designed).
- **Likely causes:** credential guessing; stale-password application retries after rotation (common case); bad monitoring probe; HA reconnect storms.
- **Confirm:** audit log source/role/timing; registered client or not; recent rotation? This is D1 firing — triage as such.
- **Fix:** stop the offending client and fix its credential first, then unlock the role via the authorised procedure (typically a Security Officer / Crypto Officer action; mechanics verify current). Rotating again without fixing the client just re-locks.
- **SOC signal:** D1. A lockout is a security feature working as designed; the incident is whatever caused the failures. Never treat "unlock it quickly" as the whole response.

> **Common misconception:** "Lockouts are an availability bug; raise the threshold." The threshold is what converts online guessing from a viable attack into noise. Fix the client, keep the threshold, and alert at D1's lower count so you hear about it before the lockout.

### F7. Backup restore fails

- **Symptom:** a restore drill or real recovery fails: backup will not decrypt, keys missing after restore, or version incompatibility.
  - *Example errors (illustrative):* PKCS#11 `CKR_WRAPPED_KEY_INVALID` / `CKR_UNWRAPPING_KEY_HANDLE_INVALID` (standard codes: the wrapped blob or unwrapping key is not usable); KMIP result reason `Cryptographic Failure`.
- **Likely causes:** backup key lost/wrong/escrowed by departed officers; wrong restore domain; source newer than target; corrupted/partial backup.
- **Confirm:** checksums; backup-key identity and custodians; version alignment; test-restore into an isolated domain and inventory.
- **Fix:** retrieve the backup key via dual-control escrow; restore to the correct domain; align versions. F7 in a drill is the drill succeeding; in a disaster it is catastrophe — hence quarterly drills (guide 04).
- **SOC signal:** restore-drill failures are control failures — report them with the same seriousness as a detection gap, because they convert every future key-loss incident into data loss.

### F8. Signing latency / throughput limits under load

- **Symptom:** TLS handshake latency rises, code-signing queues back up, or PKCS#11 operations time out at peak load while working fine off-peak.
  - *Example error (illustrative):* client-side operation timeouts with PKCS#11 calls returning `CKR_FUNCTION_FAILED` under load (standard, non-specific — pair with queue-depth evidence; wording verify current).
- **Likely causes:** HSM throughput saturated (asymmetric ops are expensive); too few client sessions; remote-HSM latency; HA imbalance; untested key sizes/mechanisms.
- **Confirm:** client latency + HSM queue depth; peak vs off-peak; HA utilisation; load-test with production key types.
- **Fix:** rebalance HA clients; add client sessions/concurrency; place clients near an HSM; revisit algorithms (e.g. elliptic-curve keys where policy allows); scale the HSM tier if numbers demand. Session caching/connection reuse are free wins.
- **SOC signal:** latency anomalies can mask or mimic abuse — a signing-volume spike is also a code-signing misuse signal (guide 03, UC3). Baseline signing volume per identity so F8 triage and abuse detection share one dataset.

### F9. Certificates expire on the key manager's own interfaces

- **Symptom:** admin UI, API or KMIP clients fail TLS validation; browsers warn; automation breaks at a round-number date.
  - *Example error (illustrative):* TLS alert `certificate_expired` from browsers, API clients and KMIP clients simultaneously; certificate inspection shows a past `notAfter` date on one or more nodes.
- **Likely causes:** long-lived certificates with no renewal owner; renewed on one node only; clients pinning the old certificate.
- **Confirm:** expiry on every interface/node; client trust stores; inventory for other near-expiry items (shares F1's root cause).
- **Fix:** renew via change control, node by node, verifying trust replication; assign owners and 30/14/7-day alerts estate-wide. The key manager's own certificates deserve the discipline it enforces for others.
- **SOC signal:** TLS failure bursts from many clients at once, plus certificate-expiry alerts if you built them. If the SOC learns about F9 from user complaints, the monitoring gap is the finding.

### F10. Audit log stops arriving in the SIEM

- **Symptom:** key-manager or HSM events cease in the SIEM while the platform appears healthy; silence monitoring (guide 04, §8(d)) fires.
  - *Example signal (illustrative):* silence-monitoring alert with zero events from one source while raw collector volume from other sources continues; forwarder 'queue full' wording (verify current). Absence is the error string here.
- **Likely causes:** forwarder down/queue full; destination changed or disabled (change or D3 tampering); post-upgrade format drift breaking the parser; log-channel path/TLS failure.
- **Confirm:** raw ingestion volume (arriving-unparsed vs absent splits the diagnosis); collector health; forwarding config vs change record; generated test event.
- **Fix:** restore forwarder/path; repair parser and re-validate the field mapping (guide 04 §8(c)); forwarding disabled outside change control = D3 incident, not a ticket.
- **SOC signal:** the silence alert itself (SOC-FW-012 pattern). Every hour of F10 is an hour in which D1–D3 cannot fire; record the blind window in the incident timeline.

### F11. Tamper event / zeroization

- **Symptom:** an HSM reports a tamper event and zeroizes — keys in the affected boundary are destroyed by design; partitions become unavailable.
  - *Example errors (illustrative):* PKCS#11 `CKR_DEVICE_ERROR` / `CKR_TOKEN_NOT_RECOGNIZED` from clients (standard codes); appliance tamper-event wording in the audit log (verify current). Treat any such string as top severity until scoped.
- **Likely causes:** physical attack/mishandling; environmental trigger (power, temperature, movement); device fault. Cause matters for investigation; recovery is the same.
- **Confirm:** preserve device/evidence; read tamper/audit log via the auditor role; scope from inventory records, not the device.
- **Fix:** not "just reboot" — zeroized keys are gone. Rebuild per vendor procedure (verify current), restore partitions from the backup HSM under ceremony (guide 04 §4–§5), re-establish HA, re-verify workloads. Unexplained cause → treat restored keys as compromised; schedule re-keying.
- **SOC signal:** tamper events are top-severity alerts by definition. Correlate with physical-access logs and the change calendar (planned moves should be pre-announced); an unexplained tamper event is a security incident until proven otherwise.

### F12. Clock drift breaking mTLS and log correlation

- **Symptom:** intermittent authentication failures that come and go; logs that cannot be correlated across systems; tokens rejected as expired or not-yet-valid.
  - *Example errors (illustrative):* TLS alert `bad_certificate` or intermittent `certificate_expired` that comes and goes; token validation rejecting credentials as not-yet-valid (wording verify current). Intermittence is the fingerprint of skew.
- **Likely causes:** NTP failure/misconfiguration; VM drift after host maintenance; one device outside the time policy.
- **Confirm:** clocks vs a trusted source across client/nodes/HSMs; NTP health/last-sync; SIEM correlation offsets.
- **Fix:** restore authenticated NTP; alert on drift in seconds, not minutes; add clock checks to upgrade/ceremony pre-checks; re-baseline time-sensitive detections.
- **SOC signal:** drift shows up first as correlation pain — D1's 10-minute window and failures-then-success logic both assume clocks agree. Monitor time as a security dependency, not an IT nicety.

### F13. Upgrade broke key access

- **Symptom:** immediately after a key-manager or HSM upgrade, key access fails across one or more workloads — databases won't open, KMIP clients are refused, signing stops — while the upgraded platform reports itself healthy.
  - *Example errors (illustrative):* a mixture of F1/F3/F4 shapes arriving together: authorisation denials for service accounts, TLS `certificate_expired` on a restarted client, connector errors reporting an unsupported server/client version pairing (wording verify current), or a feature refusal tied to licence state (verify current). The *timing* — everything broke at the upgrade — is the fingerprint.
- **Likely causes (ordered):** connector/client version left outside the new compatibility matrix; permission drift from role/policy migration (F3 at estate scale); a certificate that expired during the window and was first exercised by the restart (F9); licence expiry or re-counting blocking a feature; clock skew exposed by restarts (F12).
- **Confirm:** run the post-upgrade verification checklist (guide 04 §7) line by line — logins, key-operation test, KMIP connect, database test-open, audit forwarding, HA status, permission diff, certificate scan. Check the compatibility matrix for every failing client. The checklist converts "the upgrade broke encryption" into a named failing layer.
- **Fix:** fix the named layer under the upgrade change record (re-grant, renew, re-pair versions, renew licence). If key access itself is broken and the cause is not identified inside the rollback decision window, execute the pre-agreed rollback (guide 04 §7): restore the pre-upgrade backup per vendor procedure (verify current) and reconcile keys/policies created since. Do not improvise a downgrade of HSM firmware — downgrade may be restricted (verify current).
- **SOC signal:** a change-window cluster of D1/D3-adjacent denials and client errors across hosts. Correlate with the change record first; anything outside the window's scope (new admin identities, exports) is still D2/D3.

### F14. Post-upgrade HA desync

- **Symptom:** after a staged upgrade, cluster nodes or HSM HA members disagree: a key usable via node A is missing via node B, partitions differ between HSM members, clients fail intermittently depending on which member they land on.
  - *Example errors (illustrative):* F2 shapes (`CKR_KEY_HANDLE_INVALID`, KMIP `Item Not Found`) alternating with success on retry; replication/partition-sync status showing degraded or version-mismatched members (wording verify current).
- **Likely causes:** staged upgrade halted or rushed between members; replication not converged before the next member was upgraded; firmware/client version pairing broken mid-stage; partition re-clone skipped after a member rebuild.
- **Confirm:** replication status on both CTM nodes and partition inventories on both HSM members, side by side; canary test (create on A, use via B, and reverse); version pairing of every member and client. Intermittence that follows the member is the discriminator against F3 (which fails everywhere).
- **Fix:** **halt the staged upgrade** — do not upgrade the remaining member into a desync. Let replication converge if it is merely behind; re-synchronise or re-clone partitions under change control if inventories diverge (guide 04 §5). Never force-sync over newer production keys without evidence of which side is authoritative; take a backup before any reconciliation.
- **SOC signal:** F2/F5 signals clustered inside the upgrade window, with audit records diverging between nodes. D3 correlation must read both nodes' logs during the desync or it will miss changes made on the quieter one.

### Worked diagnostic walkthrough A: "DB won't open after Sunday patching"

After Sunday patching, Monday's restart fails: Oracle cannot access the external TDE master key (F4). Walk the diagnostic order from the database host:

1. **Reachable?** From the database host, the Oracle key path answers: TCP to the key manager succeeds, the PKCS#11 library loads and the token/partition is visible. (Oracle reaches its TDE master key through the PKCS#11/key-agent path, SQL Server through its EKM provider — neither uses KMIP, so the KMIP port is not tested here; it would answer or not without telling you anything about this failure.) F1's network branch is eliminated in minutes.
2. **Authenticated?** The TLS handshake fails: the key manager rejects the database host's client certificate with a `certificate_expired` alert. Inspection shows the certificate's `notAfter` passed on Saturday — inside the patch window, before the restart that first exercised it. The key-manager audit log shows TLS handshake failures from the database host's client identity, *not* authorisation denials, which is the discriminator against F3.
3. **Authorised?** Not reached — no key-use test is meaningful until authentication passes. The service account's grants, checked against the pre-patch export, are unchanged.
4. **Key exists/usable?** Confirmed healthy via another registered client; the key was never the problem.

**Root cause:** a client certificate with no renewal owner expired during the patch window, and the restart was the first event to need it. **Fix:** renew the certificate under emergency change, re-register the client, restart the database, verify a test key-use. **Prevention:** certificate inventory with 30/14/7-day alerts (F9 discipline for clients); no patch window opens if an involved certificate expires within the window plus 7 days.

### Worked diagnostic walkthrough B: "55 HSM login failures at 03:00"

D1 fires: 55 failed logins against a Crypto User role, 03:00–03:09. Check the pattern arithmetic first, because the count *is* evidence: one failure every 10 seconds from 03:00:00 to 03:09:00 inclusive is 55 events (540 seconds ÷ 10, plus the event at 03:00:00) — a metronome, not a human. Two hypotheses — retry storm (F6's common case) or guessing (T1110) — demand opposite first moves, so discriminate first:

| Signal | Retry storm (operational) | Guessing (attack) |
|---|---|---|
| Source | Registered application host, e.g. web tier 203.0.113.20 | Unknown/unregistered source, e.g. 203.0.113.99 |
| Pattern | Steady interval (a retry timer), one role, one identity | Irregular or accelerating, varied identities/roles |
| Timing | Starts minutes after a credential rotation or deploy | No matching change record |
| Outcome | No success; stops when the client is stopped | Success after failures (T1078), or probing continues |

Here, the audit log shows one registered web-tier host (203.0.113.20) failing every 10 seconds from 03:00, twenty minutes after a rotation whose runbook restarted the key manager but not this client — a stale-password retry storm. **Response:** stop the client, fix its credential (unlocking first just re-locks), confirm no success followed, then unlock the role via the authorised procedure. Had the source been unregistered, or a success followed the failures, the same evidence becomes an incident: preserve logs, treat the partition's keys as targeted, hunt the success's first operations. Lesson: D1 says *that* authentication is failing; source, pattern, change correlation and outcome say *why*.

> **Interview angle:** "An HSM fires 55 login failures at 03:00, one every ten seconds. Walk me through it." — D1 triage: identify source and role from the audit log; check whether the source is a registered client and whether a rotation just happened (F6's common case) versus an unknown source (guessing). Stop the offending client, preserve logs, check for a subsequent success (T1078), and unlock only through the authorised procedure. Availability and investigation proceed together.

You now know how the estate fails. Part B turns that knowledge into interview answers.

## Part B. Interview bank: 32 questions in three tiers

Answer aloud before reading each model answer — they are gists, not scripts. **Final count: 42 questions** (Q1–Q42) — Q31–Q32 cover upgrades and rollback, Q33–Q42 add mTLS, KMIP log literacy, key biography, BYOK key-state incidents, stolen client certificates, custody proof, KCV/TR-31, audit-log exhaustion, quantum readiness and the TDE rotation companion. Deeper practice: the [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook).

### Tier 1 — Fundamentals (Q1–Q10)

**Q1. Explain envelope encryption to a non-technical manager.**
Model answer: Data is encrypted with a data-encryption key (DEK) — say a fresh 256-bit AES key per table or per object; that DEK is itself encrypted ("wrapped") by a key-encryption key (KEK) in protected storage, and only the wrapped DEK (a few dozen bytes) is stored beside the data. The numbers show why: rotating the KEK means re-wrapping, say, 10,000 wrapped DEKs — about 400 KB of wrapped-key material (10,000 × 40 bytes for a wrapped 256-bit DEK under AES Key Wrap) and 10,000 unwrap/wrap operations against the manager/HSM — instead of re-encrypting 2 TB of data. Compromise of one DEK exposes one object; the KEK never leaves the HSM/key manager. It underpins TDE and cloud KMS design.
*What the interviewer is really testing:* whether you can translate a core concept without jargon, and whether you know why hierarchies exist (rotation cost).

**Q2. Hashing versus encryption — what's the difference?**
Model answer: Encryption reverses with the key; hashing is a one-way fingerprint, no key, no reverse. Hashes prove integrity and store password verifiers (salted, slow KDF); encryption protects confidentiality.
*What the interviewer is really testing:* precision with primitives and their purposes.

**Q3. Symmetric versus asymmetric encryption: when is each used?**
Model answer: Symmetric (AES) is fast, encrypting bulk data with a shared key. Asymmetric (RSA, elliptic curve) is slow but solves key exchange and signatures. Systems combine them: asymmetric wraps/establishes the symmetric key; symmetric does the bulk work.
*What the interviewer is really testing:* hybrid-encryption understanding, the foundation of TLS and envelope designs.

**Q4. What does a digital signature prove, and what does it not prove?**
Model answer: It proves the private-key holder signed this exact content, unchanged since. It does not prove the signer is trustworthy, the content safe, or the signing time (that needs trusted timestamping). Custody is inseparable from signature value.
*What the interviewer is really testing:* whether you overclaim non-repudiation.

**Q5. Walk me through TLS: where is the private key used?**
Model answer: In TLS 1.3 the server signs the handshake transcript with its certificate private key; session keys come from ephemeral exchange (forward secrecy). The private key only signs — exactly the operation an HSM protects.
*What the interviewer is really testing:* handshake mechanics and the HSM's role in it.

**Q6. What is a certificate chain of trust, and why keep the root offline?**
Model answer: Leaf ← issuing CA ← root CA; verifiers trust the root and check the chain. A leaked root key makes every certificate under it forgeable, so it stays offline in an HSM under M-of-N control, exposed only at ceremonies.
*What the interviewer is really testing:* PKI hierarchy and risk concentration.

**Q7. What does FIPS 140-3 Level 3 mean in plain English?**
Model answer: Plain words first: the box destroys its keys if attacked, knows which person is operating it, and was tested by a lab in exactly this configuration. Formally, Level 3 requires identity-based authentication (the module knows *which* operator, not just a role) and tamper response: the module detects physical attack attempts and responds by zeroizing its critical security parameters. Concrete example: a probe or drill attack, or environmental tamper sensors tripping, causes the HSM to erase its keys rather than surrender them — the device survives as hardware, the secrets do not (F11). Level 3 is the payment/PKI target; Level 4 adds a complete tamper envelope, environmental-failure protection and multi-factor authentication. Read the certificate precisely: an overall Level 3 certificate can still list exceptions (areas marked not-applicable), and the validation attaches to a specific module and firmware in its approved mode — not to a product family, and not "Level 3 in every area" by slogan. The certificate, not the brochure, is the proof.
*What the interviewer is really testing:* whether you cite certifications precisely or as marketing.

**Q8. Describe the key lifecycle.**
Model answer: Generate → distribute/register → activate/use → rotate → suspend/revoke → archive (decryption-only) → destroy. Every transition is an authorised, auditable event; cryptoperiods bound each version's use.
*What the interviewer is really testing:* lifecycle thinking versus "we have a key" thinking.

**Q9. What are split knowledge and dual control?**
Model answer: Split knowledge divides a secret so nobody knows the whole; dual control requires two (or M-of-N) people per operation. Together: no single insider creates, exports or destroys a crown-jewel key alone. Ceremonies exercise both.
*What the interviewer is really testing:* separation-of-duties fluency.

**Q10. Why does randomness matter so much in cryptography?**
Model answer: Keys are only as strong as their unpredictability — weak randomness makes them guessable regardless of algorithm. Production uses validated DRBGs seeded from a validated entropy source (entropy sources are validated, e.g. under SP 800-90B — "certified entropy" is not a thing); HSMs provide that validated entropy inside the boundary.
*What the interviewer is really testing:* whether you know algorithms are public and entropy is the secret's foundation.

### Tier 2 — HSM and key-manager specifics (Q11–Q20)

**Q11. What problem does an HSM solve that encrypting a key file does not?**
Model answer: An encrypted key file still becomes plaintext in host memory — scrapable, copyable, insider-accessible. An HSM keeps keys inside a tamper-resistant boundary: applications get operation results, never keys. "Use, don't hold."
*What the interviewer is really testing:* the core HSM value proposition, crisply stated.

**Q12. Key manager versus HSM — do I need both?**
Model answer: Complementary tiers: the HSM is the root of trust doing protected operations; the key manager is the control plane (lifecycle, policy, inventory, integrations). Anchoring the manager in an HSM gives scale plus hardware custody.
*What the interviewer is really testing:* tiered architecture understanding.

**Q13. PKCS#11 versus KMIP?**
Model answer: PKCS#11 is a local API (library → token/HSM; slots, sessions, handles). KMIP is an OASIS network protocol for clients requesting key operations from a server (storage, databases, backup). API shape versus client–server protocol.
*What the interviewer is really testing:* interface literacy across the two dominant standards.

**Q14. BYOK versus HYOK?**
Model answer: BYOK flow: (1) generate the key in your HSM; (2) wrap it under the cloud KMS's import wrapping key; (3) import — the KMS now holds and uses the material, and you keep lifecycle control (disable/delete, audit). HYOK/external-key flow: (1) the key stays in your infrastructure; (2) key wrap/unwrap operations call out to your key manager/HSM over a network path, while data-plane encryption runs locally in the cloud under the unwrapped DEK (often cached); (3) custody of the master key stays yours, but your link's availability is now in the critical path of key operations and cache misses — not of every cryptographic operation. Neither stops the provider seeing plaintext it processes.
*What the interviewer is really testing:* cloud key-custody nuance and misconception resistance.

**Q15. What is a partition, and why one application per partition?**
Model answer: A logical HSM inside the device, with its own keys, roles and policies. Per-application partitions limit blast radius — one compromised credential cannot reach another app's keys — and align audit/ceremonies per purpose.
*What the interviewer is really testing:* multi-tenancy and least-privilege design.

**Q16. What makes a key "non-extractable", and why monitor extractability changes?**
Model answer: A non-extractable key cannot be wrapped out at all — `C_WrapKey` must fail; use stays inside the boundary. HSM-to-HSM cloning inside a domain is a separate mechanism, controlled by partition policy. The theft-preparation signals are therefore policy changes, new extractable keys, and wrap attempts — a high-value detection (D2), and an earlier warning than any export itself.
*What the interviewer is really testing:* detection thinking applied to key attributes.

**Q17. HA group versus backup — again, but for HSMs specifically?**
Model answer: HA clones partitions across HSMs for failover, replicating live state including deletions. Backup clones to an offline device at a point in time, beyond replication's reach. Availability ≠ recoverability; only restore drills prove the second.
*What the interviewer is really testing:* the most common HSM misconception, in product terms.

**Q18. How do applications authenticate to an HSM or key manager?**
Model answer: A registered client identity with a mutual-TLS certificate, plus partition role credentials (password or quorum, by variant — verify current). Authorisation then scopes which keys/operations that identity may use. Registration with a certificate is mandatory for KMIP clients (and agent families such as CTE) in current releases; NAE follows its interface mode, and REST callers are users/service accounts (scope verify current).
*What the interviewer is really testing:* authentication versus authorisation separation.

**Q19. What's in a key-ceremony evidence pack?**
Model answer: The pack contains: (1) the annotated, signed ceremony script with each step initialled; (2) attendance record — officers, quorum holders, witnesses, roles; (3) device serial numbers and firmware versions read against the script; (4) audit-log exports from before and after, each hashed so ceremony events can be isolated; (5) verification results — e.g. the test-message signature and the public-key fingerprint it verified against; (6) seal numbers, storage locations and custodians for all backup material; (7) the authorising change record and any deviation notes. An absent auditor can thus re-perform who did what, witnessed by whom, and confirm the key produced is the key inventoried.
*What the interviewer is really testing:* whether ceremonies are real to you or a buzzword.

**Q20. General-purpose HSM versus payment HSM?**
Model answer: General-purpose HSMs expose PKCS#11-style APIs for TLS/PKI/signing. Payment HSMs implement a payment host command set (PIN translation, card issuance, key blocks) under PCI HSM rules. Different workloads and audit scopes — keep them separate.
*What the interviewer is really testing:* knowing the payment world is its own discipline.

### Tier 3 — Scenario questions (Q21–Q32)

**Q21. Fifty-five HSM login failures at 03:00, one every ten seconds — walk me through it.**
Model answer: From the audit log: source, role, timing; is the source a registered client, did a rotation just occur, did success follow (valid-account use)? Stop a stale-credential client, preserve evidence, unlock only via the authorised procedure — investigation and recovery in parallel.
*What the interviewer is really testing:* D1/F6 triage under pressure, without skipping the attack hypothesis.

**Q22. How do you rotate a TDE master key without downtime?**
Model answer: (1) The database runs the rekey — Oracle `ADMINISTER KEY MANAGEMENT SET KEY`, SQL Server a new EKM asymmetric key plus `ALTER DATABASE ENCRYPTION KEY` — which creates a **new master-key object** in the external key manager (not a manager-side version bump; connector surfacing verify current). Confirm it is replicated and backed up. (2) The database re-wraps its DEKs under the new key — a metadata operation on the wrapped keys; the data pages are not re-encrypted. (3) Verify: restart a non-production copy (or schedule the production restart test) and confirm the database opens and queries decrypt. (4) Retain the old key in decrypt-only state until nothing references it — old backups may still need it. (5) Retire and eventually destroy the old key on the retention schedule. Data is untouched, so databases keep running; rehearse in shadow first. Watch the manager's records for the new-key creation and unwrap events. This rotates custody — re-keying DEKs is the heavier operation for suspected compromise.
*What the interviewer is really testing:* re-wrap versus re-key, applied.

**Q23. Ransomware encrypts your backup server. What do you ask the key team?**
Model answer: Were keys stored at rest on the host, or held externally (key manager/HSM) with only a per-job DEK in host memory during backup jobs? Was a job running during the compromise window — if so, that job's DEK is treated as exposed, so rotate and re-encrypt the affected backups. Can its client registration be revoked now? Any key-export or out-of-schedule retrieval evidence in the window? When was the last successful restore drill, and how long did it take?
*What the interviewer is really testing:* the Night Shift pattern — custody questions before recovery promises.

**Q24. A database won't open after a key-manager upgrade. First checks?**
Model answer: Work the order: reachability, certificate validity, clock agreement, then service-account key-use rights, then key state/version. Permission drift after policy migration is usual — diff against the pre-upgrade export.
*What the interviewer is really testing:* F3/F4 diagnostic order.

**Q25. An admin disables syslog forwarding on the key manager "for maintenance". Response?**
Model answer: D3 until change control proves otherwise: verify the record, identify the actor, establish the SIEM blind window. Restore forwarding, hunt the window for other admin actions. Unannounced SOC-blinding is a process incident even if benign.
*What the interviewer is really testing:* defence-impairment thinking (T1685, Disable or Modify Tools) and evidence discipline.

**Q26. You inherit an estate with TLS keys as files on web servers. Plan?**
Model answer: Inventory keys/certificates; generate fresh HSM keys and re-issue certificates (don't import file-lived keys); cut over per service with rollback; hunt backups/images for stray copies; monitor signing volume per identity afterwards.
*What the interviewer is really testing:* migration judgement — retire, don't promote, exposed keys.

**Q27. How would you detect key theft from a key manager?**
Model answer: Alert on preparation and act: extractability/policy changes, exports, backup downloads — correlated with tickets and the ceremony calendar (D2). Add D3 (admin changes granting export rights), D1 (credential attacks), silence monitoring beneath all.
*What the interviewer is really testing:* detection design across the attacker journey.

**Q28. The HSM reports a tamper event and zeroizes. What now?**
Model answer: Preserve device/evidence; scope from inventory; rebuild under ceremony, restore partitions from the backup device, re-verify workloads. Unexplained tamper → restored keys treated as compromised, re-keying scheduled. No reboot shortcut: zeroized keys are gone.
*What the interviewer is really testing:* F11 recovery realism.

**Q29. A cloud team wants BYOK "so the provider can't access our data". Correct them.**
Model answer: BYOK controls origin/lifecycle (you generate, can disable, get audit), but the cloud KMS holds/uses the key and the service handles plaintext. It is a custody/compliance control, not a boundary against the provider. HYOK shifts custody further, with availability trade-offs.
*What the interviewer is really testing:* honest cloud-security communication.

**Q30. Design monitoring for a new key-manager deployment. What do you build first?**
Model answer: Onboarding first: five sources over TCP+TLS, field mapping validated on real samples, silence monitoring. Then D1–D3 with change-calendar correlation, certificate-expiry and clock-drift alerts. Prove each detection with a test event pre-go-live; re-validate parsing after upgrades.
*What the interviewer is really testing:* whether monitoring is an acceptance criterion or an afterthought.

**Q31. Walk me through upgrading a clustered key manager and its HSMs without an outage.**
Model answer: Prepare first: release notes, compatibility matrix for every connector/client and for Luna firmware/client pairings, a fresh backup with the backup key confirmed in escrow, licence check, and a pre-upgrade export of effective permissions, certificates and inventories — plus rollback criteria agreed before the window. Then stage it: upgrade one CTM node while the other carries production; verify replication with a canary key in both directions and run workload smoke tests (database test-open, KMIP connect, directory login) before touching the second node. For the HSMs, upgrade the standby HA member first, check partition sync before and after, have the PED quorum holders present, then repeat on the other member — remembering firmware downgrade may be restricted, so the still-running member and the backup HSM are the safety net. Finish with the post-upgrade checklist: logins, key operations, KMIP, audit forwarding to the SIEM, HA status, permission diff, certificate scan.
*What the interviewer is really testing:* staged-change discipline and whether verification is workload-level, not just platform-level.

**Q32. Mid-upgrade, key access breaks. Roll back or push forward — how do you decide?**
Model answer: Decide against the criteria written before the window, not against hope. First localise with the checklist: is it one layer (a dropped grant, an expired certificate, a version pairing) with a known fix? Then forward-fix under the change record — rollback has its own cost. Is key access itself broken with the cause unknown, or replication not converging? Then roll back early: generically that means restoring the pre-upgrade backup per the vendor procedure and reconciling keys/policies created since the backup point — which is why the decision point sits early, before production writes much new state onto a half-upgraded cluster. For HSM firmware, assume downgrade may be restricted: the decision is usually forward-fix on the upgraded member while the other HA member carries production. Either way, state the evidence, the trigger met, and who authorised the call.
*What the interviewer is really testing:* rollback as a pre-planned, evidence-triggered decision — and knowing rollback is a restore with reconciliation, not an undo button.

**Q33. Explain TLS vs mutual TLS, and why does a key manager need mTLS?** (Tier 1)
Model answer: TLS: the server proves its identity and the channel is encrypted. mTLS: the client also proves possession of its private key. Encryption alone doesn't stop an unknown host from *asking* for keys over an encrypted connection. The certificate is public; the private key is the secret. Identity first, then authorisation (groups and policy decide what that identity may do).

**Q34. In KMIP logs, what's the difference between `Get` and `Get Attributes`, and why does it matter for alerting?** (Tier 1/2)
Model answer: `Get` hands over key material — custody changes. `Get Attributes` returns metadata only — verification or reconnaissance. Treating them as one event over-alerts on routine checks and understates real retrieval. Baseline `Get` against the job schedule; a broad `Locate` plus `Get Attributes` sweep from one client looks like mapping the estate.

**Q35. An auditor asks for the full biography of one key. What do you produce?** (Tier 1/2)
Model answer: Generation record (ceremony, who, where); state transitions with timestamps (SP 800-57 states); every use by identity from manager and HSM audit; attribute and policy changes; destruction certificate and retention justification. If any piece is missing, say so — that gap *is* the finding.

**Q36. A cloud admin disabled the BYOK key at 14:00. Which logs show it, and would our rules catch it?** (Tier 3)
Model answer: The cloud audit log — `DisableKey`/`ScheduleKeyDeletion` on AWS, the Key Vault key-state operations on Azure. Access-focused detections (this repo's SOC-AZ-002) cover access and policy changes, not key-state changes: a named gap needing its own rule. Correlate with CCKM records — was it done from the manager or directly in the console? Impact: workloads fail to decrypt as data keys need unwrapping. First move: re-enable under change control, then investigate the identity.

**Q37. A KMIP client certificate is stolen but the host looks clean. What do you do?** (Tier 3)
Model answer: Revoke that client's registration and certificate — other clients are unaffected. Pull its `Get`/`Locate` history and look for activity from unexpected source IPs. Rotate the keys it could reach, and re-encrypt where material was retrieved. Check for attribute or exportability changes it made. Re-issue with a new key pair, and find out how the private key leaked.

**Q38. How would you prove to an auditor that a TLS private key never left the HSM?** (Tier 2)
Model answer: Key attributes — `CKA_LOCAL=true` (generated on the token), `CKA_NEVER_EXTRACTABLE=true`, `CKA_ALWAYS_SENSITIVE=true` — plus the generation ceremony record, partition policy forbidding wrapping/cloning outside the domain, and an audit log showing no wrap or export. Caveat: an imported key can never make this claim; `CKA_NEVER_EXTRACTABLE` stays false forever.

**Q39. What's a key check value, and what's TR-31 for?** (Tier 2, payments)
Model answer: A KCV is a short fingerprint — encrypt zeros under the key, keep the first 6 hex digits — confirming a component or key was entered correctly without revealing it; custodians and the counterparty compare KCVs. TR-31 (now ANSI X9.143) binds a key's permitted use to it cryptographically, so a PIN key cannot be misused as a data key. Ceremonies use split knowledge: no one ever holds a full key.

**Q40. The HSM audit log is nearly full and the SIEM stopped receiving events. What are the risks and what do you do?** (Tier 3)
Model answer: Silence is the first finding (F10). A full log either stops recording or stops the HSM, depending on configuration — know which behaviour yours has before it happens. The Auditor role exports and archives the log and its integrity is verified. Record the blind window in the incident timeline, and check D3 for whether forwarding was disabled deliberately.

**Q41. What does "quantum-ready" mean for HSMs and key management?** (Tier 2)
Model answer: Harvest-now-decrypt-later threatens long-lived confidential data today. FIPS 203/204/205 are the replacement algorithms. Crypto-agility starts with a key inventory of RSA and ECC usage. "Quantum-ready" firmware is not the same as CMVP-validated PQC — check the certificate. Symmetric keys (AES-256) are largely fine; asymmetric key exchange is the priority.

**Q42. How does TDE master-key rotation actually happen for Oracle or SQL Server with an external key manager?** (Tier 3 — the Q22 companion)
Model answer: The database runs the rekey command, which creates a new master-key object externally; DEKs are re-wrapped and data is not re-encrypted; the old master key stays available for backups. Test a restart against the new key in non-production first, and watch the manager's records for the new-key creation and unwrap events. (Full walk-through: Q22.)

## Part C. Tell it as a story: two STAR practice scenarios

> **Honesty note:** both stories are **practice scenarios** from the fictional Meridian Pay estate — rehearsal for STAR structure (Situation, Task, Action, Result), not claims of real experience. Tell your own stories in interviews.

### Story 1 — The upgrade that locked the database (F3/F4)

- **Situation:** During a key-manager upgrade window at Meridian Pay, the production Oracle database failed to open after its scheduled restart, reporting it could not access the external TDE master key.
- **Task:** As the engineer on the change, I owned restoring database availability without weakening key custody, and explaining the failure to the change board.
- **Action:** Diagnostic order: reachability, TLS and certificate were clean, but the audit record showed an authorisation denial. Diffing effective permissions against the pre-upgrade export exposed a role remap that had dropped the grant. I re-granted minimum rights under emergency change, smoke-tested, and the database opened — then made the permission diff and per-workload smoke tests mandatory upgrade steps.
- **Result:** Database availability was restored inside the window's extension, no fallback to local keystores was needed, and the same failure class was caught in rehearsal at the next upgrade. The lasting fix was procedural: authorisation is tested per workload, not assumed from platform health.

### Story 2 — The 03:00 lockout that wasn't an attack (D1/F6)

- **Situation:** Detection D1 fired at 03:00: repeated failed logins against a Crypto User role, followed by a lockout of that role — which stopped the web tier's signing operations at `www.meridianpay.example` (203.0.113.20), because the tier signs through that role. (A role lockout, not a partition lockout: other roles and partitions were unaffected, and reporting the scope correctly kept the impact assessment honest.)
- **Task:** As the responding analyst, I had to determine whether this was credential guessing or an operational fault, while restoring service.
- **Action:** The audit log showed one registered web-tier host failing steadily since that night's credential rotation — stale-password retries, not guessing. I stopped the client, updated its credential via change control, confirmed no success followed the failures, then had the role unlocked through the authorised procedure. I preserved the audit extract and tuned D1 to page earlier on privileged roles.
- **Result:** Service was restored with evidence that no unauthorised access occurred, the rotation runbook gained a "restart dependent clients" step, and the SOC kept the lockout threshold unchanged — the control had worked; the process around it improved.

## Key takeaways

- Diagnose in order — reachability, authentication, authorisation, key existence; most "crypto failures" resolve before cryptography.
- Identity drift (F3), certificate expiry (F1/F9) and clock skew (F12) out-cause algorithms; upgrades surface all three at once (F13), and a rushed staged upgrade adds desync (F14) — the post-upgrade checklist is the antidote.
- Lockouts (F6) and zeroization (F11) are features; the incident is their cause, recovery is procedural.
- F7 in a drill is success; in a disaster, catastrophe. Drill quarterly.
- Silence (F10) is a detection protecting every other rule.
- Strong interview answers name tiers, state trade-offs, and link operations to D1–D3.

## Things that change

- **Mechanics:** lockout/unlock, HA sync, cluster reconciliation, cross-version restore, tamper recovery — model/firmware-specific (verify current; Luna 7, CipherTrust Manager 2.x at verification — current LTS line 2.23.x, feature releases to 2.24, with 2.11 the first LTS on scheduled patches until Q4 2026; vendor release information at verification). Luna 8 (vendor-announced August 2026) had FIPS 140-3 Level 3 assessment in progress, not validated, at verification — Meridian Pay's estate stays on validated Luna 7 (verify current).
- **Names/variants:** role/policy terminology; password (A700/A750/A790) vs PED (S700/S750/S790); FIPS 140-3 L3 is firmware-specific — CMVP #4684 (Luna K7) covers the 7.8.4/7.8.5 firmware line at verification, and Backup HSMs sit under #4962, the Luna G7 Cryptographic Module (firmware 7.7.3, interim validation, sunset 2027-02-06 at verification) (verify current).
- **Interfaces:** CTM's interfaces are web (GUI + REST API together; `ksctl` rides it), SSH, NAE, KMIP (5696) and SNMP (ports verify current — see guide 04 §3A); TLS 1.2 minimum; registration mechanics changed across 2.x (verify current).
- **ATT&CK:** pinned to v20 (T1110, T1078, T1098, T1485, and T1685 Disable or Modify Tools for logging impairment; T1552.004/T1588.004 appear in guide 04 only as downstream context for D2. T1484 is AD Group Policy/trust modification and is not used for key-manager policy changes).

## Interview angles

> **Interview angle:** "Tell me about a time a security control caused an outage." — Use Story 1's shape: name the control (key-use authorisation), the diagnostic order you followed, the evidence that separated cause from symptom, and the procedural fix. Interviewers test ownership and method, not heroics.

> **Interview angle:** "How do you distinguish an attack from a misconfiguration at 03:00?" — Source identity (registered client or not), pattern (steady retries versus varied guessing), timing against change records, and whether success followed failure. State what would change your mind.

> **Interview angle:** "What's the first thing you'd monitor on a key manager?" — Authentication failures and lockouts (D1), because they precede both attacks and outages; then export/extractability changes (D2) and admin changes outside change control (D3); silence monitoring underneath all three.

## Further reading (official)

- Thales CipherTrust Manager documentation — use the **version-pinned** set for your deployed LTS release (documentation for 2.11 LTS and later is published in Thales's current documentation portal rather than under a "latest" alias; locate the pinned set for your version — clustering, backup/restore, records) (verify current).
- Thales Luna HSM 7 documentation: <https://thalesdocs.com/gphsm/luna/7/> — HA groups, audit logging, roles, tamper behaviour (verify current).
- NIST SP 800-57 Part 1, *Recommendation for Key Management* — lifecycle and incident considerations behind Part A.
- NIST CMVP validated modules search: <https://csrc.nist.gov/projects/cryptographic-module-validation-program> — certification records.
- This repo: [Implementation](04-implementation.md) · [Detection Rules Explained](../07-detection-rules-explained.md) · [Rules Index](../../RULES_INDEX.md) · [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) (sister repo)
