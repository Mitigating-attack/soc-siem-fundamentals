# Rule Pack — Microsoft Azure (Cloud)

> Part 12 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are the Azure Activity Log (the control-plane audit trail), Azure Resource Manager events, and Microsoft Defender for Cloud alerts, usually ingested into the SIEM via API polling. **Azure Activity Log** records who did what to which resource — creations, deletions, configuration changes, and permission grants.

## 1. New role assignment (RBAC) granted

- **Detects:** A user, group, or service principal being given a role on a subscription, resource group, or resource — especially Owner or Contributor.
- **Why it matters:** A role assignment is a permanent grant of power. An attacker who can assign roles can give themselves access to everything, and the assignment persists after the original compromise is cleaned up.
- **Log source & key fields:** Azure Activity Log. Operation `Microsoft.Authorization/roleAssignments/write`, fields: the role name, the principal receiving it, the scope, the actor.
- **MITRE ATT&CK:** T1098.003 — Account Manipulation: Additional Cloud Roles.
- **False positives:** Legitimate onboarding and project setup. Require a change ticket; alert on assignments to service principals, on Owner roles, and on assignments outside business hours.

## 2. Key Vault secrets accessed or access policy changed

- **Detects:** Secrets, keys, or certificates being read from Azure Key Vault, or the vault's access policy being changed to allow a new principal.
- **Why it matters:** Key Vault holds the organisation's secrets — database passwords, API keys, certificates. Reading them is the cloud equivalent of opening the safe; changing the access policy is handing someone the combination.
- **Log source & key fields:** Key Vault diagnostic logs + Activity Log. Operations: `SecretGet`, `KeyGet`, `CertificateGet`, and `Microsoft.KeyVault/vaults/write` (policy changes). Fields: the vault name, the secret name, the caller, the source address.
- **MITRE ATT&CK:** T1555 — Credentials from Password Stores.
- **False positives:** Applications read secrets constantly as part of normal operation. Baseline which applications read which secrets, and alert on first-seen callers or on human accounts reading secrets directly.

## 3. Storage blob or container made public

- **Detects:** A storage account, blob container, or file share having its access level changed to public, or a shared-access signature (SAS) being created with broad permissions.
- **Why it matters:** Public storage is the most common cloud data leak. A single misconfigured container can expose customer data, backups, or source code to the entire internet.
- **Log source & key fields:** Azure Activity Log. Operations: `Microsoft.Storage/storageAccounts/blobServices/containers/write` (public access level), SAS token creation events. Fields: the storage account, the container, the new access level, the actor.
- **MITRE ATT&CK:** T1530 — Data from Cloud Storage.
- **False positives:** Legitimate public content — website assets, public downloads. Those containers should be documented; anything else going public is an alert.

## 4. Disk snapshot created or exported

- **Detects:** A snapshot of a virtual machine's disk being created, or a snapshot being exported — the cloud way of copying a whole machine's data out.
- **Why it matters:** A disk snapshot contains everything on the machine: files, databases, credentials. Exporting one is a quiet, complete data theft that doesn't look like a download.
- **Log source & key fields:** Azure Activity Log. Operations: `Microsoft.Compute/snapshots/write` and snapshot export / SAS URI generation. Fields: the disk name, the snapshot name, the actor, the destination.
- **MITRE ATT&CK:** T1530 — Data from Cloud Storage.
- **False positives:** Legitimate backups and disaster-recovery processes create snapshots routinely. Allowlist the backup service principal; alert on interactive snapshot creation and on exports.

## 5. Large or unusual virtual machine created (possible crypto mining)

- **Detects:** A virtual machine being created with a large size, in an unusual region, or in numbers far above the norm — the pattern of an attacker spinning up machines to mine cryptocurrency on the organisation's bill.
- **Why it matters:** Crypto mining is the most common motive for cloud account compromise. It is usually discovered from the bill, weeks later; a detection on creation catches it in minutes.
- **Log source & key fields:** Azure Activity Log. Operation `Microsoft.Compute/virtualMachines/write`, fields: the VM size, the region, the actor. Correlate with cost anomalies if available.
- **MITRE ATT&CK:** T1496.001 — Resource Hijacking: Compute Hijacking.
- **False positives:** Legitimate scaling events and new project launches. Baseline normal VM sizes and regions per subscription; alert on first-seen regions and on GPU-capable sizes.

## 6. Network security group opened to the internet

- **Detects:** A network security group (NSG) rule being changed to allow inbound traffic from anywhere (`0.0.0.0/0`) — especially to management ports (22, 3389) or databases.
- **Why it matters:** An NSG is the cloud firewall. Opening it to the world exposes the resource directly to internet scanning, and it is often the first thing an attacker changes after gaining access.
- **Log source & key fields:** Azure Activity Log. Operation `Microsoft.Network/networkSecurityGroups/write` (including security rule changes). Fields: the NSG name, the rule, the source prefix, the destination port, the actor.
- **MITRE ATT&CK:** T1686.001 — Disable or Modify System Firewall: Cloud Firewall.
- **False positives:** Legitimate changes during deployments. Require a change ticket; alert on rules opening management ports, and on any rule with source `*` or `0.0.0.0/0`.

## 7. Run Command executed on a virtual machine

- **Detects:** Azure's Run Command feature being used to execute a command on a VM — a legitimate management tool that runs code with high privileges without needing SSH or RDP.
- **Why it matters:** Run Command is a perfect attacker tool: it executes code on a VM through the cloud control plane, bypassing network firewalls and endpoint monitoring that watches SSH and RDP. It leaves almost no trace on the VM itself.
- **Log source & key fields:** Azure Activity Log. Operation `Microsoft.Compute/virtualMachines/runCommand/action`, fields: the VM name, the command (where logged), the actor, the source address.
- **MITRE ATT&CK:** T1059.009 — Command and Scripting Interpreter: Cloud API.
- **False positives:** Legitimate administration and automation use Run Command routinely. Allowlist the automation accounts; alert on interactive use, especially by accounts that don't normally manage VMs.

## 8. Automation account or Logic App runbook changed

- **Detects:** A runbook, Logic App, or automation job being created or modified — code that runs automatically in the cloud, often with a managed identity that has broad permissions.
- **Why it matters:** Automation runs with privileges and on schedules, making it an ideal persistence mechanism: an attacker who plants a runbook gets code execution on a timer, with the automation account's permissions, and it looks like legitimate infrastructure.
- **Log source & key fields:** Azure Activity Log. Operations on `Microsoft.Automation/automationAccounts/runbooks/write` and `Microsoft.Logic/workflows/write`. Fields: the runbook/workflow name, the actor, the change.
- **MITRE ATT&CK:** T1059.009 — Command and Scripting Interpreter: Cloud API.
- **False positives:** Developers and platform teams change runbooks constantly. Require a change ticket; alert on runbooks created by accounts outside the platform team, or with commands that download external content.

## 9. Defender for Cloud protections disabled

- **Detects:** Microsoft Defender for Cloud being turned off for a subscription, a security policy being weakened, or an alert being suppressed.
- **Why it matters:** Defender for Cloud is the cloud's own watchdog. Turning it off is the first thing an attacker does after gaining access, because it removes the alerts that would catch everything else.
- **Log source & key fields:** Azure Activity Log + Defender for Cloud audit. Operations on security policies and Defender plan settings; alert suppression events. Fields: the subscription, the policy, the actor.
- **MITRE ATT&CK:** T1685 — Disable or Modify Tools (turning off the cloud's own security tooling; the revoked Impair Defenses family covered this before ATT&CK v19).
- **False positives:** Legitimate plan changes during cost reviews or migrations. Require a change ticket and a second approver for security-plan changes; anything else is high severity.

## 10. Subscription or management-group changes

- **Detects:** Changes to the subscription or management-group hierarchy — new subscriptions, moved resources, changed policies, or new management-group assignments.
- **Why it matters:** The management hierarchy is the control plane's control plane. Changes here can move resources outside the policies that protect them, or create a new subscription the SOC isn't watching.
- **Log source & key fields:** Azure Activity Log. Operations on `Microsoft.Management/managementGroups/write` and subscription-level policy assignments. Fields: the scope, the change, the actor.
- **MITRE ATT&CK:** T1484 — Domain or Tenant Policy Modification.
- **False positives:** Legitimate reorganisations by the cloud platform team. Require a change ticket; alert on changes by accounts outside the platform team.

## 11. Public IP address assigned to a resource

- **Detects:** A public IP address being assigned to a VM, load balancer, or other resource — making it directly reachable from the internet.
- **Why it matters:** A resource with a public IP is exposed to the whole internet. Combined with a weak service or an open port, it is an invitation to attack.
- **Log source & key fields:** Azure Activity Log. Operation `Microsoft.Network/publicIPAddresses/write`, fields: the resource, the address, the actor. Correlate with NSG rules to see what the address actually exposes.
- **MITRE ATT&CK:** T1133 — External Remote Services.
- **False positives:** Legitimate public-facing services (websites, APIs) need public IPs. Those should be documented in the asset inventory; anything else getting a public IP is an alert.

## 12. Service principal sign-in from an unusual location

- **Detects:** A service principal (an application's identity) signing in from a country, network, or time it has never used before.
- **Why it matters:** Service principals usually sign in from fixed places — the application's servers, on a schedule. A service principal signing in from a new country means its credentials were stolen and are being used elsewhere.
- **Log source & key fields:** Entra sign-in logs (service principal sign-ins) joined to the Activity Log. Fields: the application ID, `ipAddress`, location, time. Compare against the application's known login pattern.
- **MITRE ATT&CK:** T1078.004 — Valid Accounts: Cloud Accounts.
- **False positives:** Applications moving between cloud regions or failover events. Baseline the application's normal regions; alert on first-seen countries.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Privileged Azure Role Assignment
logsource: {product: azure, service: activitylogs}
detection:
  role_assign: {operationName: 'Microsoft.Authorization/roleAssignments/write'}
  condition: role_assign
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
