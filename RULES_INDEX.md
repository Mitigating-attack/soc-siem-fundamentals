# Rules Index

Stable, citable IDs for every explained detection in this repository. Cite a rule as e.g. `SOC-WIN-007` in tickets, reports, and pull requests; IDs never change when titles are edited. MITRE ATT&CK IDs pin **ATT&CK v20** throughout (ATT&CK v19 revoked the T1562 Impair Defenses family into Defense Impairment, TA0112, and v20 carries the new IDs: T1070.001 → T1685.005, T1070.002 → T1685.006, T1562.001 → T1685, T1562.002 → T1685.001, T1562.004 → T1686, T1562.007 → T1686.001, T1562.008 → T1685.002, T1562.012 → T1685.004; packs, index and Sigma files all carry the v20 IDs).
**Total: 156 platform-neutral detections across 11 packs, plus 44 platform implementations in 4 dialect packs (counted separately — translations, not new detections).**

## Windows (`rules/windows.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-WIN-001 | Brute-force logon that succeeded | T1110.001 |
| SOC-WIN-002 | Password spraying across many accounts | T1110.003 |
| SOC-WIN-003 | Logon with explicit credentials (RunAs / Pass-the-Hash indicator) | T1078, T1550.002 |
| SOC-WIN-004 | Logon with special privileges assigned | T1078.002 |
| SOC-WIN-005 | Suspicious process creation (LOLBins) | T1218, T1059.001 |
| SOC-WIN-006 | PowerShell script-block logging | T1059.001 |
| SOC-WIN-007 | LSASS process access (credential dumping) | T1003.001 |
| SOC-WIN-008 | New service installed | T1543.003 |
| SOC-WIN-009 | Scheduled task created or updated | T1053.005 |
| SOC-WIN-010 | New account created and added to an admin group | T1136.001 |
| SOC-WIN-011 | Account lockout burst | T1110.003, T1110.001 |
| SOC-WIN-012 | Security audit log cleared | T1685.005 |
| SOC-WIN-013 | Audit policy changed | T1685.001 |
| SOC-WIN-014 | New external device connected | T1091 |
| SOC-WIN-015 | Unapproved remote-access tool installed or run | T1219 |

## Linux (`rules/linux.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-LIN-001 | SSH brute force that succeeded | T1110.001 |
| SOC-LIN-002 | SSH password spraying across many users | T1110.003 |
| SOC-LIN-003 | Successful SSH login from a new or unusual source | T1078, T1021.004 |
| SOC-LIN-004 | First-time or unusual sudo use | T1548.003 |
| SOC-LIN-005 | New user or group created | T1136.001 |
| SOC-LIN-006 | SSH authorized_keys file modified | T1098.004 |
| SOC-LIN-007 | New cron job or timer created (persistence) | T1053.003 |
| SOC-LIN-008 | New systemd service created (persistence) | T1543.002 |
| SOC-LIN-009 | Kernel module loaded | T1547.006 |
| SOC-LIN-010 | Password or shadow file read | T1003.008 |
| SOC-LIN-011 | Shell history cleared or timestamps altered | T1070.003, T1070.006 |
| SOC-LIN-012 | Audit daemon stopped or disabled | T1685.004 |

## Firewall & Network (`rules/firewall-network.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-FW-001 | Port scanning (many ports, one source) | T1046 |
| SOC-FW-002 | Host sweep (one port, many hosts) | T1046 |
| SOC-FW-003 | Inbound connection attempts to management ports | T1133 |
| SOC-FW-004 | Outbound connection to a known-bad address | T1090.002, T1071 |
| SOC-FW-005 | Large outbound data transfer (possible exfiltration) | T1048.003, T1041 |
| SOC-FW-006 | SMB or RDP exposed to the internet | T1133, T1021.002 |
| SOC-FW-007 | Firewall rule or policy changed | T1686 |
| SOC-FW-008 | Firewall administrator login from an unusual source | T1078 |
| SOC-FW-009 | DNS tunnelling indicators | T1048.003, T1071.004 |
| SOC-FW-010 | Beaconing (regular callbacks to an external host) | T1071.001 |
| SOC-FW-011 | VPN login anomalies | T1110.001, T1078 |
| SOC-FW-012 | Firewall or collector stops sending logs | T1685 |
| SOC-FW-013 | Security management console acted on without an admin login | T1190, T1133 |

## WAF & Web Application (`rules/waf-web-application.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-WAF-001 | SQL injection attempts | T1190 |
| SOC-WAF-002 | Cross-site scripting (XSS) attempts | T1190 |
| SOC-WAF-003 | Path traversal / local file inclusion | T1190, T1083 |
| SOC-WAF-004 | Server-side request forgery (SSRF) | T1190, T1552.005 |
| SOC-WAF-005 | Command injection | T1190, T1059.004 |
| SOC-WAF-006 | XXE (XML external entity) injection | T1190 |
| SOC-WAF-007 | Malicious file upload | T1105, T1204.002 |
| SOC-WAF-008 | Credential stuffing on login endpoints | T1110.004 |
| SOC-WAF-009 | Automated scanning and probing | T1595.002, T1595.003 |
| SOC-WAF-010 | API abuse (BOLA / broken object-level authorization) | T1005, T1190 |
| SOC-WAF-011 | Sensitive file probing | T1083, T1005 |
| SOC-WAF-012 | WAF rule disabled or switched to detection-only mode | T1686 |
| SOC-WAF-013 | Development server exposed to an untrusted network | T1190, T1059.007 |

## Microsoft Entra ID (`rules/entra-id.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-ENTRA-001 | Impossible travel | T1078 |
| SOC-ENTRA-002 | Password spraying against Entra ID | T1110.003 |
| SOC-ENTRA-003 | Brute-force attack on a single account | T1110.001 |
| SOC-ENTRA-004 | MFA fatigue (repeated MFA prompts, then approval) | T1621 |
| SOC-ENTRA-005 | Sign-in using legacy authentication | T1078 |
| SOC-ENTRA-006 | Sign-in with leaked credentials (Identity Protection) | T1078.004 |
| SOC-ENTRA-007 | Token replay or unusual token use | T1550.001, T1528 |
| SOC-ENTRA-008 | Consent grant to a malicious application (OAuth phishing) | T1528 |
| SOC-ENTRA-009 | New application registration or service-principal credential added | T1136.003, T1098.001 |
| SOC-ENTRA-010 | Privileged role assigned outside the normal process | T1098.003 |
| SOC-ENTRA-011 | Guest user invited or guest sign-in anomalies | T1078.004 |
| SOC-ENTRA-012 | Mailbox forwarding rule created | T1114.003 |
| SOC-ENTRA-013 | Conditional Access policy changed or disabled | T1484 |
| SOC-ENTRA-014 | Device-code authentication abused | T1078 |
| SOC-ENTRA-015 | SSO ticket replay (same ticket, two sources) | T1550.003, T1078 |

## Microsoft Azure (`rules/azure.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-AZ-001 | New role assignment (RBAC) granted | T1098.003 |
| SOC-AZ-002 | Key Vault secrets accessed or access policy changed | T1555 |
| SOC-AZ-003 | Storage blob or container made public | T1530 |
| SOC-AZ-004 | Disk snapshot created or exported | T1530 |
| SOC-AZ-005 | Large or unusual virtual machine created (possible crypto mining) | T1496.001 |
| SOC-AZ-006 | Network security group opened to the internet | T1686.001 |
| SOC-AZ-007 | Run Command executed on a virtual machine | T1059.009 |
| SOC-AZ-008 | Automation account or Logic App runbook changed | T1059.009 |
| SOC-AZ-009 | Defender for Cloud protections disabled | T1685 |
| SOC-AZ-010 | Subscription or management-group changes | T1484 |
| SOC-AZ-011 | Public IP address assigned to a resource | T1133 |
| SOC-AZ-012 | Service principal sign-in from an unusual location | T1078.004 |

## Active Directory (`rules/active-directory.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-AD-001 | Kerberoasting (service ticket requested with weak encryption) | T1558.003 |
| SOC-AD-002 | AS-REP roasting (pre-authentication disabled) | T1558.004 |
| SOC-AD-003 | Golden ticket (forged Kerberos ticket-granting ticket) | T1558.001 |
| SOC-AD-004 | DCShadow (rogue domain controller) | T1207 |
| SOC-AD-005 | DCSync (replicating directory data) | T1003.006 |
| SOC-AD-006 | New account created, then added to a privileged group | T1136.001, T1098 |
| SOC-AD-007 | Privileged group membership changed | T1098 |
| SOC-AD-008 | Group Policy Object (GPO) changed | T1484.001 |
| SOC-AD-009 | AdminSDHolder / protected-group tampering | T1098 |
| SOC-AD-010 | SID History injected (event 4765) | T1134.005 |
| SOC-AD-011 | Password spray against the domain | T1110.003 |
| SOC-AD-012 | NTLM relay indicators (unusual NTLM authentication) | T1557.001 |
| SOC-AD-013 | Domain controller security log cleared | T1685.005 |
| SOC-AD-014 | New domain controller promoted | T1207 |

## Web Application (`rules/web-application.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-WEB-001 | Multiple failed logins, then a success (account takeover) | T1110.001 |
| SOC-WEB-002 | Login from a new device or location | T1078 |
| SOC-WEB-003 | Password reset abuse | T1110.001, T1078 |
| SOC-WEB-004 | Session hijacking indicators (session used from two places) | T1550.004 |
| SOC-WEB-005 | Admin panel accessed from an unusual source | T1078 |
| SOC-WEB-006 | Excessive data access (one user reading far more than normal) | T1213, T1005 |
| SOC-WEB-007 | Sensitive settings changed (security configuration) | T1484 |
| SOC-WEB-008 | API key or token created by a user | T1098.001 |
| SOC-WEB-009 | Unusual API error rate (probing) | T1595.002 |
| SOC-WEB-010 | Content or data modified in bulk | T1565.001 |
| SOC-WEB-011 | File download of sensitive reports by a new user | T1213 |
| SOC-WEB-012 | Payment or checkout anomalies | T1110.004, T1005 |
| SOC-WEB-013 | Account created, then immediately privileged | T1136.001, T1098 |
| SOC-WEB-014 | Application error logs showing exploitation attempts | T1190 |
| SOC-WEB-015 | Mail-server web exploitation (OWA / Exchange-style attacks) | T1190 |

## Email & Phishing (`rules/email-phishing.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-EMAIL-001 | SPF hard fail on inbound mail | T1566, T1036 |
| SOC-EMAIL-002 | DKIM fail or signature misalignment | T1566, T1036 |
| SOC-EMAIL-003 | DMARC fail — neither SPF nor DKIM aligns with the visible From | T1566, T1585.002 |
| SOC-EMAIL-004 | Lookalike sender domain | T1583.001, T1566 |
| SOC-EMAIL-005 | Display-name spoofing of an executive or colleague | T1566, T1036, T1598.003 |
| SOC-EMAIL-006 | Reply-To mismatch | T1566, T1036 |
| SOC-EMAIL-007 | Dangerous attachment types | T1566.001, T1204.002, T1036.007 |
| SOC-EMAIL-008 | Macro-enabled Office attachment from an external sender | T1566.001, T1204.002, T1059.005 |
| SOC-EMAIL-009 | Password-protected archive attachment | T1566.001, T1027, T1204.002 |
| SOC-EMAIL-010 | Link to a newly registered domain | T1566.002, T1583.001, T1204.001 |
| SOC-EMAIL-011 | URL shortener or multi-hop redirect chain | T1566.002, T1204.001, T1027 |
| SOC-EMAIL-012 | Credential-harvest page indicators | T1566.002, T1056.003, T1204.001 |
| SOC-EMAIL-013 | BEC payment-request language | T1566, T1657, T1036 |
| SOC-EMAIL-014 | Mailbox forwarding rule created (Exchange / Entra) | T1114.003, T1098.002 |
| SOC-EMAIL-015 | Mass-mailing from a single account | T1586.002, T1566, T1078.004 |
| SOC-EMAIL-016 | Email security gateway attacked through crafted message headers | T1190 |

## Email & Phishing: India Lures (`rules/email-phishing-india-lures.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-INPHISH-001 | KYC-update threat with action link/call | T1566, T1036 |
| SOC-INPHISH-002 | UPI collect-request / PIN-to-receive pattern | T1566, T1657 |
| SOC-INPHISH-003 | Electricity-disconnect deadline lure | T1566, T1036 |
| SOC-INPHISH-004 | Courier/customs parcel hook + payment/action | T1566, T1036 |
| SOC-INPHISH-005 | Tax-refund lure with urgency + action | T1566, T1657 |
| SOC-INPHISH-006 | Job/task earning lure asking for a fee | T1566, T1657 |
| SOC-INPHISH-007 | APK / screen-share install in a support context | T1566.001, T1204.002, T1219 |
| SOC-INPHISH-008 | OTP/PIN solicitation | T1566, T1621 |
| SOC-INPHISH-009 | Brand claimed, URL host not official | T1566.002, T1036 |
| SOC-INPHISH-010 | Institution claimed, sender is a personal mobile number | T1566, T1036 |
| SOC-INPHISH-011 | Law-enforcement impersonation with arrest threat (digital arrest) | T1566, T1036, T1657 |
| SOC-INPHISH-012 | SIM-swap verification pretext | T1566, T1036, T1621 |
| SOC-INPHISH-013 | Rewards-points / card-limit lure | T1566.002, T1036, T1598.003 |
| SOC-INPHISH-014 | Wrong-transfer refund request | T1566, T1657 |
| SOC-INPHISH-015 | Bank/card details solicited by link or callback | T1566.002, T1598.003, T1657 |
| SOC-INPHISH-016 | E-challan payment lure | T1566.002, T1036, T1657 |

## EDR & Ransomware Early Warnings (`rules/edr-ransomware.md`)

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-EDR-001 | Shadow copy deletion | T1490 |
| SOC-EDR-002 | Mass file rename or extension change | T1486 |
| SOC-EDR-003 | High-entropy file-write burst (encryption behaviour) | T1486 |
| SOC-EDR-004 | Backup-agent tampering or backup-job deletion | T1490, T1685 |
| SOC-EDR-005 | Antivirus or EDR service stopped | T1685 |
| SOC-EDR-006 | EDR tampering via vulnerable-driver load (BYOVD indicator) | T1685, T1068 |
| SOC-EDR-007 | LSASS access from an unsigned or unusual process | T1003.001 |
| SOC-EDR-008 | Process injection indicators | T1055, T1055.001, T1055.002, T1055.012 |
| SOC-EDR-009 | LOLBin abuse patterns | T1218, T1105 |
| SOC-EDR-010 | Ransom-note file creation | T1486 |
| SOC-EDR-011 | Desktop wallpaper changed to a ransom message | T1491.001 |
| SOC-EDR-012 | Boot-configuration tampering (recovery disabled) | T1490, T1547.009 |
| SOC-EDR-013 | Backup catalog and recovery-data deletion | T1490 |
| SOC-EDR-014 | Pre-encryption file discovery (mass enumeration) | T1083 |
| SOC-EDR-015 | Mass writes to network shares from one host | T1486, T1021.002 |

## Google SecOps (`rules/google-secops.md`) — platform implementations

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-GSEC-001 | Brute force followed by successful logon | T1110.001 |
| SOC-GSEC-002 | Password spraying across many accounts | T1110.003 |
| SOC-GSEC-003 | Impossible travel | T1078 |
| SOC-GSEC-004 | MFA fatigue (push bombing) | T1621 |
| SOC-GSEC-005 | LSASS memory access | T1003.001 |
| SOC-GSEC-006 | Shadow copy deletion | T1490 |
| SOC-GSEC-007 | Audit log cleared | T1685.005 |
| SOC-GSEC-008 | New member added to a privileged group | T1098.007 |
| SOC-GSEC-009 | DNS tunnelling indicators | T1071.004, T1048.003 |
| SOC-GSEC-010 | Beaconing to a rare external destination | T1071.001, T1571 |
| SOC-GSEC-011 | Mailbox forwarding rule created | T1114.003 |
| SOC-GSEC-012 | Large outbound data transfer | T1048, T1567 |
| SOC-GSEC-013 | Threat-intelligence indicator match | T1071 |
| SOC-GSEC-014 | Risk accumulation: repeated low-severity anomalies for one user | T1078 |

## IBM QRadar (`rules/ibm-qradar.md`) — platform implementations

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-QRADAR-001 | Brute force followed by successful logon (U1) | T1110.001 |
| SOC-QRADAR-002 | Shadow-copy deletion (U2) | T1490 |
| SOC-QRADAR-003 | Outbound connection to a known-bad IP (U3) | T1071 |
| SOC-QRADAR-004 | Password spraying across many accounts | T1110.003 |
| SOC-QRADAR-005 | MFA fatigue (push-bombing) | T1621 |
| SOC-QRADAR-006 | LSASS credential access | T1003.001 |
| SOC-QRADAR-007 | Audit log cleared | T1685.005 |
| SOC-QRADAR-008 | Privileged group membership added | T1098.007 |
| SOC-QRADAR-009 | DNS tunnelling indicators | T1071.004 |
| SOC-QRADAR-010 | Large outbound data transfer | T1048 |

## FortiSIEM (`rules/fortisiem.md`) — platform implementations

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-FORTI-001 | Brute force followed by successful logon (U1) | T1110.001 |
| SOC-FORTI-002 | Shadow-copy deletion (U2) | T1490 |
| SOC-FORTI-003 | Threat-intelligence IP match (U3) | T1071 |
| SOC-FORTI-004 | Password spraying across many accounts | T1110.003 |
| SOC-FORTI-005 | MFA fatigue (push bombing) | T1621 |
| SOC-FORTI-006 | LSASS memory access | T1003.001 |
| SOC-FORTI-007 | Audit log cleared | T1685.005 |
| SOC-FORTI-008 | New member added to a privileged group | T1098.007 |
| SOC-FORTI-009 | DNS tunnelling indicators | T1071.004 |
| SOC-FORTI-010 | Large outbound data transfer | T1048 |

## Wazuh (`rules/wazuh.md`) — platform implementations

| ID | Rule | MITRE ATT&CK |
|----|------|--------------|
| SOC-WAZUH-001 | Brute-force logon that succeeded (U1) | T1110.001 |
| SOC-WAZUH-002 | Shadow-copy deletion (U2) | T1490 |
| SOC-WAZUH-003 | Outbound connection to a known-bad IP (U3) | T1071 |
| SOC-WAZUH-004 | Password spraying across many accounts | T1110.003 |
| SOC-WAZUH-005 | LSASS process access (credential dumping) | T1003.001 |
| SOC-WAZUH-006 | Security audit log cleared | T1685.005 |
| SOC-WAZUH-007 | Member added to a privileged group | T1098.007 |
| SOC-WAZUH-008 | DNS tunnelling indicators | T1071.004 |
| SOC-WAZUH-009 | Large outbound data transfer (possible exfiltration) | T1048.003 |
| SOC-WAZUH-010 | SSH authorized_keys modified (FIM showcase) | T1098.004 |
