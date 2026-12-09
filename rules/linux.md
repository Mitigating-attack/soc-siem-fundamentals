# Rule Pack — Linux

> Part 8 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Linux audit events below use `auditd` terminology; SSH and sudo events come from the system log (`/var/log/auth.log` or `/var/log/secure`).

## 1. SSH brute force that succeeded

- **Detects:** Many failed SSH password attempts for one account, followed by a successful login from the same source address.
- **Why it matters:** Internet-facing SSH is scanned and attacked constantly. A success after a burst of failures means the attacker guessed the password — and now has a shell on the server.
- **Log source & key fields:** System log (`auth.log` / `secure`). `Failed password for <user> from <source_ip>` then `Accepted password for <user> from <source_ip>`. Group by source address; threshold e.g. 10 failures in 5 minutes, success within 10.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** A user with a wrong password in a script, or a monitoring tool with stale credentials. Check whether the source is a known admin host and whether the login came from the user's usual country.

## 2. SSH password spraying across many users

- **Detects:** Failed SSH logins for many different usernames from one source address, with few failures per user.
- **Why it matters:** Spraying stays under per-account lockout limits by trying one password against many accounts. Only counting *distinct usernames per source* catches it.
- **Log source & key fields:** System log. `Failed password for invalid user <user> from <source_ip>` — note the words "invalid user", which appear when the username doesn't exist. Count distinct usernames per source address in a window (e.g. 10+ users in 10 minutes).
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** Vulnerability scanners and asset-discovery tools try common usernames. Allowlist known scanner addresses.

## 3. Successful SSH login from a new or unusual source

- **Detects:** A successful SSH login from an address, country, or network that has never logged into this server before — especially for privileged accounts like `root`.
- **Why it matters:** Attackers log in from infrastructure the organisation has never seen. Even without a brute-force burst, a first-seen source for a privileged account is worth an alert.
- **Log source & key fields:** System log. `Accepted password` or `Accepted publickey for <user> from <source_ip>`, enriched with GeoIP and with the account's login history (first-seen logic). Root logins deserve their own rule.
- **MITRE ATT&CK:** T1078 — Valid Accounts; T1021.004 — Remote Services: SSH.
- **False positives:** Administrators travelling, new VPN exit nodes, and cloud bastion hosts. Maintain a list of approved bastion and VPN egress addresses.

## 4. First-time or unusual sudo use

- **Detects:** A user running `sudo` for the first time, or running `sudo` to a shell or an unusual command (`sudo -i`, `sudo su`, `sudo bash`, `sudo vim` followed by shell escape).
- **Why it matters:** `sudo` is the Linux privilege-escalation path. Attackers who get a low-privilege shell almost always try `sudo` next; a sudo shell is effectively root.
- **Log source & key fields:** System log (sudo events) or `auditd`. Sudo log line: `sudo: <user> : TTY=... ; PWD=... ; USER=root ; COMMAND=<command>`. Key signals: `COMMAND` containing a shell, a text editor, or a known escape binary.
- **MITRE ATT&CK:** T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching.
- **False positives:** Administrators' normal work. Alert on first-seen users and on shell/editor commands rather than on every sudo invocation.

## 5. New user or group created

- **Detects:** A new local user or group being created — the Linux equivalent of the Windows backdoor account.
- **Why it matters:** Attackers create their own account to keep access after the original entry point is closed. On Linux this is often done with `useradd` or by editing `/etc/passwd` directly.
- **Log source & key fields:** `auditd` events `ADD_USER`, `ADD_GROUP`, `USER_MGMT`; or the system log lines from `useradd`/`groupadd`. Fields: the new username, the account that created it, the command used.
- **MITRE ATT&CK:** T1136.001 — Create Account: Local Account.
- **False positives:** Legitimate provisioning by configuration management (Ansible, Puppet, Chef) and by administrators. Allowlist the automation accounts and alert on interactive creation.

## 6. SSH authorized_keys file modified

- **Detects:** A change to any user's `~/.ssh/authorized_keys` file — the file that lists the public keys allowed to log in as that user.
- **Why it matters:** Adding an attacker's key to `authorized_keys` gives them passwordless, persistent SSH access that survives password changes. It is one of the quietest persistence methods on Linux.
- **Log source & key fields:** `auditd` file-watch rules on `authorized_keys` paths (`PATH` events with `nametype=CREATE`/`MODIFY` on `~/.ssh/authorized_keys`, especially `/root/.ssh/authorized_keys`). Fields: the file path, the process that wrote it, the user.
- **MITRE ATT&CK:** T1098.004 — Account Manipulation: SSH Authorized Keys.
- **False positives:** Legitimate key rotation by administrators and by automation. Alert on interactive writes and on writes by processes that are not the approved key-management tool.

## 7. New cron job or timer created (persistence)

- **Detects:** A new cron job, a change to `/etc/cron.d/`, or a new systemd timer — persistence that runs code on a schedule.
- **Why it matters:** Cron is the Linux equivalent of a Windows scheduled task: quiet, legitimate-looking, and it survives reboots. Attackers use it to re-launch malware and to phone home on a schedule.
- **Log source & key fields:** `auditd` watches on `/etc/crontab`, `/etc/cron.d/`, `/var/spool/cron/`; cron daemon logs; `systemctl` changes for timers. Fields: the file changed, the command the job runs, the user.
- **MITRE ATT&CK:** T1053.003 — Scheduled Task/Job: Cron.
- **False positives:** Applications and administrators create cron jobs routinely. Focus on jobs whose command downloads something, runs from `/tmp`, or was created by a user who doesn't normally create them.

## 8. New systemd service created (persistence)

- **Detects:** A new systemd service unit file (`.service`) being created or enabled — persistence that starts code at boot with the service's privileges.
- **Why it matters:** A malicious service is harder to notice than a cron job because it looks like part of the system. It also runs with whatever privileges the unit file grants, often root.
- **Log source & key fields:** `auditd` watches on `/etc/systemd/system/` and `/usr/lib/systemd/system/`; `systemctl enable` events in the system log. Fields: the unit name, the `ExecStart` command, the user.
- **MITRE ATT&CK:** T1543.002 — Create or Modify System Process: Systemd Service.
- **False positives:** Software installs and configuration management create services constantly. Alert on services whose `ExecStart` points at a script in `/tmp` or a user's home directory, or with random-looking names.

## 9. Kernel module loaded

- **Detects:** A kernel module being loaded — code running inside the kernel, the deepest level of the system.
- **Why it matters:** Rootkits hide by loading a malicious kernel module. A module load on a production server is rare and high-impact; it can hide processes, files, and network connections from every other tool.
- **Log source & key fields:** `auditd` syscall monitoring for `init_module` / `finit_module`; kernel log messages about module loading. Fields: the module name, the process that loaded it, the user.
- **MITRE ATT&CK:** T1547.006 — Boot or Logon Autostart Execution: Kernel Modules and Extensions.
- **False positives:** Legitimate drivers load at boot and when hardware is attached. Alert on module loads after boot, from unusual paths, or by non-root users.

## 10. Password or shadow file read

- **Detects:** A process reading `/etc/passwd` or `/etc/shadow` — the files that hold account data and password hashes.
- **Why it matters:** `/etc/shadow` holds password hashes. Any read of it by a process that isn't part of normal authentication is a credential-theft attempt, usually the first step toward cracking passwords offline.
- **Log source & key fields:** `auditd` file watches on `/etc/passwd` and `/etc/shadow` (`PATH` events with `nametype=NORMAL`, `open` syscall). Fields: the file, the process (`exe`), the user, whether the read succeeded.
- **MITRE ATT&CK:** T1003.008 — OS Credential Dumping: /etc/passwd and /etc/shadow.
- **False positives:** Legitimate authentication services (`sshd`, `login`, `sudo`) read these files constantly. Allowlist the known services and alert on everything else — especially scripts, shells, and unknown binaries.

## 11. Shell history cleared or timestamps altered

- **Detects:** A user clearing their shell history (`history -c`, deleting `~/.bash_history`) or changing file timestamps (timestomping) — anti-forensics behaviour.
- **Why it matters:** Attackers clean up after themselves. Clearing history or backdating files doesn't stop the attack, but it destroys the evidence investigators need. The cleanup itself is often the first sign that something happened.
- **Log source & key fields:** `auditd` watches on history files (`~/.bash_history`, `~/.zsh_history`) and syscalls `utimensat` / `futimens` (timestomping); shell history in the system log where available. Fields: the file, the command, the user.
- **MITRE ATT&CK:** T1070.003 — Indicator Removal: Clear Command History; T1070.006 — Indicator Removal: Timestomp.
- **False positives:** Users occasionally clear their own history for privacy. On servers, though, history clearing is rare — treat it as suspicious by default and confirm with the user.

## 12. Audit daemon stopped or disabled

- **Detects:** The `auditd` service being stopped, disabled, or reconfigured — the Linux equivalent of clearing the Windows event log.
- **Why it matters:** If `auditd` is off, the events every other rule in this pack depends on stop being generated. Attackers disable auditing before doing the things they don't want recorded.
- **Log source & key fields:** `auditd` events `DAEMON_END`, `DAEMON_CONFIG`, `CONFIG_CHANGE`; system log lines for `auditd` service stop; `systemctl stop auditd`. Note: the stop event itself is written before the daemon exits, so it survives if logs are forwarded in real time.
- **MITRE ATT&CK:** T1685.001 — Impair Defenses: Disable Windows Event Logging (the Linux equivalent — auditd is the Linux auditing service; MITRE's technique name is Windows-focused but the behaviour is the same).
- **False positives:** Legitimate maintenance by administrators. Require a change ticket; anything outside a maintenance window is high severity.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: SSH Brute Force (Linux)
logsource: {product: linux, service: sshd}
detection:
  failed: {message|contains: 'Failed password'}
  condition: failed | count() by src_ip > 20 in 5m
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
