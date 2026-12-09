# Troubleshooting and Interview Prep: Failure Modes, Runbooks and Talking About Keys

> Part 13 of the SOC & SIEM Fundamentals series, in the [Thales](README.md) section. This guide assumes [Implementation](04-implementation.md) — the Meridian Pay estate (`meridianpay.example`) is now live, and things break. Part A is a runbook for the twelve failure modes that account for most key-management incidents. Parts B and C prepare you to talk about all of it in an interview.
>
> **Last verified: 2026-12.** Product-specific details tagged **(verify current)** — role names, policy names, recovery mechanics — must be checked against current vendor documentation. Generic diagnostic method does not expire; product specifics do.

**In one line:** key management breaks in a dozen recognisable ways, almost all of them identity, time or custody problems wearing a cryptography costume — learn to tell them apart, then learn to explain them.

## What you'll learn

- A diagnostic order separating network, authentication, authorisation and key-availability faults.
- Twelve failure modes (F1–F12): symptom → causes → confirm → fix → SOC signal.
- Thirty interview questions in three tiers, with model answers.
- Two STAR practice stories from Meridian Pay (labelled practice scenarios).

## Part A. Failure modes F1–F12

**Diagnostic order (every time):** (1) reachable (network, port, TLS)? (2) authenticated (certificate, credential, clock)? (3) authorised for this key/operation (policy, role, domain/partition)? (4) key exists here, usable? Most "crypto failures" resolve at steps 1–3 — don't skip to 4 because the error mentions a key.

### F1. Application can't reach the HSM / key manager

- **Symptom:** client errors such as connection timeouts, TLS handshake failures, or "service unavailable" from database EKM providers, PKCS#11 clients or KMIP clients.
- **Likely causes (ordered):** firewall/path change; service down/rebooting; expired certificate breaking TLS; NTP skew beyond mTLS tolerance; wrong endpoint after change (KMIP port 5696, verify current).
- **Confirm:** TCP reachability from the client; read the real TLS error (expiry/skew announce themselves); appliance/cluster health; compare clocks.
- **Fix:** restore path/service; renew certificates via change control; correct NTP. Never disable certificate verification "temporarily" — that trades an outage for a silent hole.
- **SOC signal:** client-side error logs spike; key-manager audit shows connection failures from one source. A single-host F1 is an operations ticket; simultaneous F1 across hosts is an incident.

### F2. "Key not found" after HA failover

- **Symptom:** after an HSM HA failover or key-manager node switch, clients report missing keys or invalid object handles.
- **Likely causes:** partitions unsynchronised (key never cloned across); stale cached object handle; client in the wrong partition/domain; key created inside the replication window before failover.
- **Confirm:** compare active partition/domain inventory with expected; check HA sync status; restart the client session and retry.
- **Fix:** re-synchronise/re-clone under change control; re-point the client; if the key never replicated, restore from backup (guide 04 §5) and review the race.
- **SOC signal:** key-not-found errors clustered immediately after a failover event. Correlate with HA state-change logs before treating as tampering — but do check D3 for a key deletion that replication carried everywhere.

### F3. Permission denied after an upgrade or policy migration

- **Symptom:** previously working service accounts are denied key use after a platform upgrade or policy migration; applications fail with authorisation errors while authentication succeeds.
- **Likely causes:** role/group remapping dropped the grant; policy re-scoped to another domain; usage-mask/policy narrowed operations; upstream group change.
- **Confirm:** diff effective permissions against the pre-change export (guide 04 §7); read the denial reason in the audit record; verify group membership.
- **Fix:** re-grant minimum rights via change control; fix the role mapping; add the account/key pair to post-upgrade smoke tests.
- **SOC signal:** D3-adjacent — a burst of authorisation denials for production service accounts. Denials for *human* admin identities outside a change window stay D3 territory; treat the two differently.

### F4. Database won't open after restart (TDE master key unreachable)

- **Symptom:** Oracle or SQL Server fails to open an encrypted database after a restart, reporting it cannot access the external master key.
- **Likely causes:** F1 (key manager/HSM unreachable from the database host); F3 (database service account lost key-use rights); expired client certificate on the database host; key-manager cluster unavailable; wrong key version referenced after rotation.
- **Confirm:** diagnostic order from the DB host: reachability, TLS/certificate, test key-use as the service account, then key state/version.
- **Fix:** restore the failing layer (re-grant under emergency change if authorisation drifted; correct the key-version reference if wrong). No fallback to local keystores without a recorded risk decision.
- **SOC signal:** database-down alert plus key-manager denials or connection failures from the database host. This is the highest-blast-radius failure in this guide: key availability *is* database availability.

> **SOC angle:** F4 is why key-manager availability belongs in the SOC's critical-asset list with the same severity as the databases it serves. A key-manager outage alert that pages nobody will be discovered by the database team instead.

### F5. Cluster node out of sync / replication lag

- **Symptom:** nodes disagree about keys, policies or users; changes made on one node appear late or never on the other; cluster health shows degraded replication.
- **Likely causes:** inter-site partition; node down beyond the replication window; clock skew; mid-upgrade version mismatch; resource exhaustion.
- **Confirm:** replication status on both nodes; canary test (key on A, time appearance on B); network and clocks.
- **Fix:** restore connectivity and let replication converge; for true divergence, follow the vendor reconciliation procedure (verify current) after a backup. Never force-sync over newer production keys without evidence of authority.
- **SOC signal:** audit records from the two nodes diverge; D3 correlation must consider both nodes' logs or it will miss changes made on the quieter one.

### F6. HSM locked out after repeated failed logins

- **Symptom:** a role (Crypto Officer, Crypto User) or partition refuses authentication after a burst of failures; applications using that role stop.
- **Likely causes:** credential guessing; stale-password application retries after rotation (common case); bad monitoring probe; HA reconnect storms.
- **Confirm:** audit log source/role/timing; registered client or not; recent rotation? This is D1 firing — triage as such.
- **Fix:** stop the offending client and fix its credential first, then unlock via the authorised procedure (mechanics verify current). Rotating again without fixing the client just re-locks.
- **SOC signal:** D1. A lockout is a security feature working as designed; the incident is whatever caused the failures. Never treat "unlock it quickly" as the whole response.

> **Common misconception:** "Lockouts are an availability bug; raise the threshold." The threshold is what converts online guessing from a viable attack into noise. Fix the client, keep the threshold, and alert at D1's lower count so you hear about it before the lockout.

### F7. Backup restore fails

- **Symptom:** a restore drill or real recovery fails: backup will not decrypt, keys missing after restore, or version incompatibility.
- **Likely causes:** backup key lost/wrong/escrowed by departed officers; wrong restore domain; source newer than target; corrupted/partial backup.
- **Confirm:** checksums; backup-key identity and custodians; version alignment; test-restore into an isolated domain and inventory.
- **Fix:** retrieve the backup key via dual-control escrow; restore to the correct domain; align versions. F7 in a drill is the drill succeeding; in a disaster it is catastrophe — hence quarterly drills (guide 04).
- **SOC signal:** restore-drill failures are control failures — report them with the same seriousness as a detection gap, because they convert every future key-loss incident into data loss.

### F8. Signing latency / throughput limits under load

- **Symptom:** TLS handshake latency rises, code-signing queues back up, or PKCS#11 operations time out at peak load while working fine off-peak.
- **Likely causes:** HSM throughput saturated (asymmetric ops are expensive); too few client sessions; remote-HSM latency; HA imbalance; untested key sizes/mechanisms.
- **Confirm:** client latency + HSM queue depth; peak vs off-peak; HA utilisation; load-test with production key types.
- **Fix:** rebalance HA clients; add client sessions/concurrency; place clients near an HSM; revisit algorithms (e.g. elliptic-curve keys where policy allows); scale the HSM tier if numbers demand. Session caching/connection reuse are free wins.
- **SOC signal:** latency anomalies can mask or mimic abuse — a signing-volume spike is also a code-signing misuse signal (guide 03, UC3). Baseline signing volume per identity so F8 triage and abuse detection share one dataset.

### F9. Certificates expire on the key manager's own interfaces

- **Symptom:** admin UI, API or KMIP clients fail TLS validation; browsers warn; automation breaks at a round-number date.
- **Likely causes:** long-lived certificates with no renewal owner; renewed on one node only; clients pinning the old certificate.
- **Confirm:** expiry on every interface/node; client trust stores; inventory for other near-expiry items (shares F1's root cause).
- **Fix:** renew via change control, node by node, verifying trust replication; assign owners and 30/14/7-day alerts estate-wide. The key manager's own certificates deserve the discipline it enforces for others.
- **SOC signal:** TLS failure bursts from many clients at once, plus certificate-expiry alerts if you built them. If the SOC learns about F9 from user complaints, the monitoring gap is the finding.

### F10. Audit log stops arriving in the SIEM

- **Symptom:** key-manager or HSM events cease in the SIEM while the platform appears healthy; silence monitoring (guide 04, §8(d)) fires.
- **Likely causes:** forwarder down/queue full; destination changed or disabled (change or D3 tampering); post-upgrade format drift breaking the parser; log-channel path/TLS failure.
- **Confirm:** raw ingestion volume (arriving-unparsed vs absent splits the diagnosis); collector health; forwarding config vs change record; generated test event.
- **Fix:** restore forwarder/path; repair parser and re-validate the field mapping (guide 04 §8(c)); forwarding disabled outside change control = D3 incident, not a ticket.
- **SOC signal:** the silence alert itself (SOC-FW-012 pattern). Every hour of F10 is an hour in which D1–D3 cannot fire; record the blind window in the incident timeline.

### F11. Tamper event / zeroization

- **Symptom:** an HSM reports a tamper event and zeroizes — keys in the affected boundary are destroyed by design; partitions become unavailable.
- **Likely causes:** physical attack/mishandling; environmental trigger (power, temperature, movement); device fault. Cause matters for investigation; recovery is the same.
- **Confirm:** preserve device/evidence; read tamper/audit log via the auditor role; scope from inventory records, not the device.
- **Fix:** not "just reboot" — zeroized keys are gone. Rebuild per vendor procedure (verify current), restore partitions from the backup HSM under ceremony (guide 04 §4–§5), re-establish HA, re-verify workloads. Unexplained cause → treat restored keys as compromised; schedule re-keying.
- **SOC signal:** tamper events are top-severity alerts by definition. Correlate with physical-access logs and the change calendar (planned moves should be pre-announced); an unexplained tamper event is a security incident until proven otherwise.

### F12. Clock drift breaking mTLS and log correlation

- **Symptom:** intermittent authentication failures that come and go; logs that cannot be correlated across systems; tokens rejected as expired or not-yet-valid.
- **Likely causes:** NTP failure/misconfiguration; VM drift after host maintenance; one device outside the time policy.
- **Confirm:** clocks vs a trusted source across client/nodes/HSMs; NTP health/last-sync; SIEM correlation offsets.
- **Fix:** restore authenticated NTP; alert on drift in seconds, not minutes; add clock checks to upgrade/ceremony pre-checks; re-baseline time-sensitive detections.
- **SOC signal:** drift shows up first as correlation pain — D1's 10-minute window and failures-then-success logic both assume clocks agree. Monitor time as a security dependency, not an IT nicety.

> **Interview angle:** "An HSM fires 50 login failures at 03:00. Walk me through it." — D1 triage: identify source and role from the audit log; check whether the source is a registered client and whether a rotation just happened (F6's common case) versus an unknown source (guessing). Stop the offending client, preserve logs, check for a subsequent success (T1078), and unlock only through the authorised procedure. Availability and investigation proceed together.

You now know how the estate fails. Part B turns that knowledge into interview answers.

## Part B. Interview bank: 30 questions in three tiers

Answer aloud before reading each model answer — they are gists, not scripts. Deeper practice: the [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook).

### Tier 1 — Fundamentals (Q1–Q10)

**Q1. Explain envelope encryption to a non-technical manager.**
Model answer: Data is encrypted with a data key; that key is itself encrypted ("wrapped") by a wrapping key in protected storage. Rotating the wrapper is cheap — only small wrapped keys change, not the data. It underpins TDE and cloud KMS design.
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
Model answer: Independent validation requiring identity-based authentication and tamper response (attack detection + zeroization). Level 3 is the payment/PKI target. Always check the CMVP certificate for your exact firmware.
*What the interviewer is really testing:* whether you cite certifications precisely or as marketing.

**Q8. Describe the key lifecycle.**
Model answer: Generate → distribute/register → activate/use → rotate → suspend/revoke → archive (decryption-only) → destroy. Every transition is an authorised, auditable event; cryptoperiods bound each version's use.
*What the interviewer is really testing:* lifecycle thinking versus "we have a key" thinking.

**Q9. What are split knowledge and dual control?**
Model answer: Split knowledge divides a secret so nobody knows the whole; dual control requires two (or M-of-N) people per operation. Together: no single insider creates, exports or destroys a crown-jewel key alone. Ceremonies exercise both.
*What the interviewer is really testing:* separation-of-duties fluency.

**Q10. Why does randomness matter so much in cryptography?**
Model answer: Keys are only as strong as their unpredictability — weak randomness makes them guessable regardless of algorithm. Production uses validated DRBGs seeded from hardware entropy; HSMs provide certified entropy inside the boundary.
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
Model answer: BYOK: you generate the key and import it into the cloud KMS, which then holds/uses it. HYOK/external-key: the cloud calls out to your infrastructure, so material stays yours — at an availability cost. Neither stops the provider seeing plaintext it processes.
*What the interviewer is really testing:* cloud key-custody nuance and misconception resistance.

**Q15. What is a partition, and why one application per partition?**
Model answer: A logical HSM inside the device, with its own keys, roles and policies. Per-application partitions limit blast radius — one compromised credential cannot reach another app's keys — and align audit/ceremonies per purpose.
*What the interviewer is really testing:* multi-tenancy and least-privilege design.

**Q16. What makes a key "non-extractable", and why monitor extractability changes?**
Model answer: Key policy forbids plaintext export; use stays inside the boundary (or strict wrapping). Changing that attribute prepares key theft, so it is a high-value detection (D2) — earlier warning than the export itself.
*What the interviewer is really testing:* detection thinking applied to key attributes.

**Q17. HA group versus backup — again, but for HSMs specifically?**
Model answer: HA clones partitions across HSMs for failover, replicating live state including deletions. Backup clones to an offline device at a point in time, beyond replication's reach. Availability ≠ recoverability; only restore drills prove the second.
*What the interviewer is really testing:* the most common HSM misconception, in product terms.

**Q18. How do applications authenticate to an HSM or key manager?**
Model answer: A registered client identity with a mutual-TLS certificate, plus partition role credentials (password or quorum, by variant — verify current). Authorisation then scopes which keys/operations that identity may use. Registration is mandatory in current releases.
*What the interviewer is really testing:* authentication versus authorisation separation.

**Q19. What's in a key-ceremony evidence pack?**
Model answer: Annotated signed script, attendance/roles, device serials and firmware, hashed before/after audit exports, verification results (e.g. test signature), seal numbers and custodians — enough for an auditor to re-perform who did what, witnessed by whom.
*What the interviewer is really testing:* whether ceremonies are real to you or a buzzword.

**Q20. General-purpose HSM versus payment HSM?**
Model answer: General-purpose HSMs expose PKCS#11-style APIs for TLS/PKI/signing. Payment HSMs implement a payment host command set (PIN translation, card issuance, key blocks) under PCI HSM rules. Different workloads and audit scopes — keep them separate.
*What the interviewer is really testing:* knowing the payment world is its own discipline.

### Tier 3 — Scenario questions (Q21–Q30)

**Q21. Fifty HSM login failures at 03:00 — walk me through it.**
Model answer: From the audit log: source, role, timing; is the source a registered client, did a rotation just occur, did success follow (valid-account use)? Stop a stale-credential client, preserve evidence, unlock only via the authorised procedure — investigation and recovery in parallel.
*What the interviewer is really testing:* D1/F6 triage under pressure, without skipping the attack hypothesis.

**Q22. How do you rotate a TDE master key without downtime?**
Model answer: Create the new master-key version, re-wrap the database DEKs under it (metadata only, no bulk re-encryption), retain the old version for decryption until unreferenced. Data is untouched, so databases keep running. Rehearse in shadow first.
*What the interviewer is really testing:* re-wrap versus re-key, applied.

**Q23. Ransomware encrypts your backup server. What do you ask the key team?**
Model answer: Were keys on the host or external (key manager/HSM)? Can its client registration be revoked now? Any key-export evidence in the window? When was the last successful restore drill, and how long did it take?
*What the interviewer is really testing:* the Night Shift pattern — custody questions before recovery promises.

**Q24. A database won't open after a key-manager upgrade. First checks?**
Model answer: Work the order: reachability, certificate validity, clock agreement, then service-account key-use rights, then key state/version. Permission drift after policy migration is usual — diff against the pre-upgrade export.
*What the interviewer is really testing:* F3/F4 diagnostic order.

**Q25. An admin disables syslog forwarding on the key manager "for maintenance". Response?**
Model answer: D3 until change control proves otherwise: verify the record, identify the actor, establish the SIEM blind window. Restore forwarding, hunt the window for other admin actions. Unannounced SOC-blinding is a process incident even if benign.
*What the interviewer is really testing:* defence-impairment thinking (T1685 family) and evidence discipline.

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

## Part C. Tell it as a story: two STAR practice scenarios

> **Honesty note:** both stories are **practice scenarios** from the fictional Meridian Pay estate — rehearsal for STAR structure (Situation, Task, Action, Result), not claims of real experience. Tell your own stories in interviews.

### Story 1 — The upgrade that locked the database (F3/F4)

- **Situation:** During a key-manager upgrade window at Meridian Pay, the production Oracle database failed to open after its scheduled restart, reporting it could not access the external TDE master key.
- **Task:** As the engineer on the change, I owned restoring database availability without weakening key custody, and explaining the failure to the change board.
- **Action:** Diagnostic order: reachability, TLS and certificate were clean, but the audit record showed an authorisation denial. Diffing effective permissions against the pre-upgrade export exposed a role remap that had dropped the grant. I re-granted minimum rights under emergency change, smoke-tested, and the database opened — then made the permission diff and per-workload smoke tests mandatory upgrade steps.
- **Result:** Database availability was restored inside the window's extension, no fallback to local keystores was needed, and the same failure class was caught in rehearsal at the next upgrade. The lasting fix was procedural: authorisation is tested per workload, not assumed from platform health.

### Story 2 — The 03:00 lockout that wasn't an attack (D1/F6)

- **Situation:** Detection D1 fired at 03:00: repeated failed logins against a Crypto User role, followed by a partition lockout affecting the web tier's signing operations at `www.meridianpay.example` (203.0.113.20).
- **Task:** As the responding analyst, I had to determine whether this was credential guessing or an operational fault, while restoring service.
- **Action:** The audit log showed one registered web-tier host failing steadily since that night's credential rotation — stale-password retries, not guessing. I stopped the client, updated its credential via change control, confirmed no success followed the failures, then had the partition unlocked through the authorised procedure. I preserved the audit extract and tuned D1 to page earlier on privileged roles.
- **Result:** Service was restored with evidence that no unauthorised access occurred, the rotation runbook gained a "restart dependent clients" step, and the SOC kept the lockout threshold unchanged — the control had worked; the process around it improved.

## Key takeaways

- Diagnose in order — reachability, authentication, authorisation, key existence; most "crypto failures" resolve before cryptography.
- Identity drift (F3), certificate expiry (F1/F9) and clock skew (F12) out-cause algorithms.
- Lockouts (F6) and zeroization (F11) are features; the incident is their cause, recovery is procedural.
- F7 in a drill is success; in a disaster, catastrophe. Drill quarterly.
- Silence (F10) is a detection protecting every other rule.
- Strong interview answers name tiers, state trade-offs, and link operations to D1–D3.

## Things that change

- **Mechanics:** lockout/unlock, HA sync, cluster reconciliation, cross-version restore, tamper recovery — model/firmware-specific (verify current; Luna 7, CipherTrust Manager 2.x at verification).
- **Names/variants:** role/policy terminology; password (A700/A750/A790) vs PED (S700/S750/S790); FIPS 140-3 L3 (CMVP #4684) is firmware-specific.
- **Interfaces:** KMIP 5696, TLS 1.2 minimum; registration mechanics changed across 2.x (verify current).
- **ATT&CK:** pinned to v20 (T1110, T1078, T1552.004, T1098, T1484, T1485, T1685 family).

## Interview angles

> **Interview angle:** "Tell me about a time a security control caused an outage." — Use Story 1's shape: name the control (key-use authorisation), the diagnostic order you followed, the evidence that separated cause from symptom, and the procedural fix. Interviewers test ownership and method, not heroics.

> **Interview angle:** "How do you distinguish an attack from a misconfiguration at 03:00?" — Source identity (registered client or not), pattern (steady retries versus varied guessing), timing against change records, and whether success followed failure. State what would change your mind.

> **Interview angle:** "What's the first thing you'd monitor on a key manager?" — Authentication failures and lockouts (D1), because they precede both attacks and outages; then export/extractability changes (D2) and admin changes outside change control (D3); silence monitoring underneath all three.

## Further reading (official)

- Thales CipherTrust Manager documentation: <https://thalesdocs.com/ctp/cm/latest/> — clustering, backup/restore, records (verify current).
- Thales Luna HSM 7 documentation: <https://thalesdocs.com/gphsm/luna/7/> — HA groups, audit logging, roles, tamper behaviour (verify current).
- NIST SP 800-57 Part 1, *Recommendation for Key Management* — lifecycle and incident considerations behind Part A.
- NIST CMVP validated modules search: <https://csrc.nist.gov/projects/cryptographic-module-validation-program> — certification records.
- This repo: [Implementation](04-implementation.md) · [Detection Rules Explained](../07-detection-rules-explained.md) · [Rules Index](../../RULES_INDEX.md) · [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) (sister repo)
