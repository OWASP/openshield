---
name: azure-attack-techniques-mitre
description: "Defensive reference for MITRE ATT&CK cloud techniques as they appear in Azure. For each technique: what the attacker does, which misconfiguration enables it, how to detect it, and how to fix it."
domain: cybersecurity
subdomain: cloud-security
tags:
- mitre-attack
- azure
- detection
- remediation
- storage
- identity
- managed-identity
- logging
version: '1.0'
author: openshield
license: Apache-2.0
---

# Azure attack techniques (MITRE ATT&CK) from the defender's side

Use this to explain how an attacker could use a finding, and what to do about it. Each entry
gives the technique, the weakness that enables it, how to detect it and how to close it.

## T1078.004 Valid Accounts: Cloud Accounts
- What happens: an attacker signs in with a stolen or guessed Entra ID credential, token or service principal secret.
- Enabled by: no MFA, legacy authentication allowed, long-lived service principal secrets, no Conditional Access.
- Detect: Entra sign-in logs with impossible travel, new locations, or sign-ins that bypass MFA; Sentinel or Defender for Identity alerts.
- Fix: require MFA for all users, block legacy authentication, use certificates or managed identities instead of secrets, rotate secrets, apply Conditional Access.

## T1530 Data from Cloud Storage
- What happens: data is read from a storage account that is reachable by the wrong people.
- Enabled by: public blob access, anonymous containers, shared access signature (SAS) tokens with no expiry, shared key access left on, storage firewall set to allow all networks.
- Detect: storage analytics logs showing anonymous reads, unusual egress, access from unfamiliar IP ranges.
- Fix: disable public blob access at the account level, set the firewall default to deny, use private endpoints, disable shared key access where possible, issue short-lived user-delegation SAS only.

## T1552.005 Unsecured Credentials: Cloud Instance Metadata API
- What happens: code running on a VM or container calls the instance metadata service (169.254.169.254) and obtains a managed identity token.
- Enabled by: an application flaw that lets an attacker make server-side requests, or a compromised workload; over-privileged managed identities make the token valuable.
- Detect: unexpected token requests, sign-ins from the managed identity at unusual times or from unusual places.
- Fix: give each managed identity the least privilege it needs, scope roles to a resource group or resource rather than the subscription, restrict outbound traffic, and patch the workload.

## T1098 Account Manipulation and T1078 privilege escalation through role assignments
- What happens: an attacker with a low role grants themselves or a controlled identity a higher role.
- Enabled by: Owner, User Access Administrator or Contributor assigned too widely, permanent privileged assignments, groups that can be assigned roles with no owner.
- Detect: Azure Activity Log entries for role assignment writes (Microsoft.Authorization/roleAssignments/write), PIM alerts.
- Fix: use Privileged Identity Management for just-in-time elevation, review privileged assignments regularly, remove standing Owner and User Access Administrator.

## T1562.008 Impair Defenses: Disable or Modify Cloud Logs
- What happens: diagnostic settings or log pipelines are removed so later actions are not recorded.
- Enabled by: users who can edit diagnostic settings, no alert on deletion, short log retention.
- Detect: Activity Log events for diagnostic setting delete or update.
- Fix: enforce diagnostic settings with Azure Policy (DeployIfNotExists), alert on changes, send logs to a workspace that attackers cannot edit, set retention to your compliance need.

## T1580 and T1526 Cloud Infrastructure and Service Discovery
- What happens: an attacker lists subscriptions, resource groups, storage accounts, key vaults and role assignments to find the next step.
- Enabled by: broad Reader access, which cannot be removed entirely but should be scoped.
- Detect: bursts of list and read calls from one identity in the Activity Log.
- Fix: scope Reader assignments, watch for enumeration spikes, treat a new identity doing broad discovery as suspicious.

## T1537 Transfer Data to Cloud Account
- What happens: data is copied to a storage account or snapshot controlled by the attacker.
- Enabled by: no egress controls, ability to share disk snapshots or storage externally.
- Detect: cross-tenant copy operations, new SAS or snapshot export activity, large unexplained egress.
- Fix: restrict who can export snapshots and create SAS, use private endpoints and service endpoint policies, alert on cross-tenant data movement.

## T1190 Exploit Public-Facing Application and exposed management ports
- What happens: an internet-reachable service or management port (RDP 3389, SSH 22, SQL 1433, database ports) is attacked directly.
- Enabled by: network security group rules that allow any source (0.0.0.0/0), public IPs on VMs and databases, outdated software.
- Detect: NSG flow logs, Defender for Cloud alerts on brute force and exposed ports.
- Fix: remove broad inbound rules, use Azure Bastion or just-in-time VM access, put databases behind private endpoints, patch.

## T1110 Brute Force
- What happens: repeated password or key guesses against sign-in endpoints, SSH, RDP or SQL logins.
- Enabled by: password authentication enabled, no lockout, exposed management ports.
- Detect: failed sign-in spikes in Entra and VM auth logs.
- Fix: MFA, key-based SSH only, smart lockout, remove public exposure.

## T1555 and secrets in Key Vault
- What happens: an attacker reads secrets, keys and certificates, or finds secrets in app settings and code.
- Enabled by: Key Vault access policies that are too broad, no purge protection or soft delete, public network access, secrets stored in plain app settings.
- Detect: Key Vault diagnostic logs (SecretGet and SecretList by unexpected identities).
- Fix: use RBAC authorization with narrow roles, enable soft delete and purge protection, restrict the network, reference secrets from Key Vault instead of copying them.

## How to use this when answering
Explain the technique and why the finding matters, then give the detection and the fix. Do not
provide working exploit code. The goal is to help the user close the weakness.
