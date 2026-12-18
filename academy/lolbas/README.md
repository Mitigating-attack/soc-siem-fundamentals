# LOLBAS — Living Off The Land: SOC Detection Series

Attackers increasingly skip dropping malware and instead abuse signed, trusted Windows binaries already on the host — certutil, rundll32, mshta, BITSAdmin and friends. This 4-episode series teaches SOC analysts to define, detect, hunt and triage that abuse: the genuine job of each binary, how attackers bend it, which telemetry proves it, and how to separate admin work from intrusion.

All hosts, users, IPs and domains are synthetic. MITRE ATT&CK IDs, event IDs and binary behaviour are checked against primary sources (LOLBAS project, MITRE, Microsoft documentation).

## Episodes

| Ep | Title | Focus | Slides |
|---|---|---|---|
| [1](ep1-foundations/) | What Is LOLBAS? — Foundations | Catalog entries, genuine jobs of certutil/rundll32/mshta/regsvr32, five-factor alert model, 10 normal-vs-abnormal pairs, 2 hunts, triage | 38 |
| [2](ep2-proxy-execution/) | rundll32, regsvr32 & mshta Abuse | Proxy execution per binary (incl. msbuild, wmic), Sysmon 1/3/7 + 4688/4104 telemetry, 2 hunts, interview traps | 40 |
| [3](ep3-download-credential-theft/) | certutil, BITSAdmin & LSASS Dumping | Download/decode staging, alternate data streams, LSASS/SAM/NTDS credential theft, 2 hunts | 40 |
| [4](ep4-persist-destroy-hunt/) | Persist, Destroy, Hunt | schtasks/sc/Run-key persistence, shadow-copy & log destruction, App Control/ASR prevention, 3 SIEM hunts, tuning | 40 |

## Per episode

Each episode folder contains the deck as **PDF** (read on GitHub) and **PPTX** (editable), the printable **guide PDF**, and the episode thumbnail.
