---
name: azure-attack-path-analysis
description: "How attack paths and lateral movement work in Azure environments, how chained misconfigurations create them, and how to break the chain at its cheapest point."
domain: cybersecurity
subdomain: cloud-security
tags:
- attack-path
- lateral-movement
- blast-radius
- azure
- managed-identity
- storage
- network
- role-assignment
version: '1.0'
author: openshield
license: Apache-2.0
---

# Attack paths and lateral movement in Azure

An attack path is a chain of weaknesses where each step gives an attacker something that makes
the next step possible. A single low-severity finding can become critical when it is the first
link of a chain that ends at sensitive data or a privileged identity.

## The usual shape of a path
1. Entry: something reachable from outside. Examples: a public storage container, a VM with an open management port, a leaked key or SAS token, a public web app.
2. Foothold: what the entry gives. Examples: readable blobs that contain credentials, a shell on a VM, a token for a managed identity.
3. Movement: using the foothold to reach more. Examples: a managed identity with a broad role, secrets in a Key Vault the identity can read, a VM in a flat network that can reach internal services, a service principal with a long-lived secret.
4. Impact: the goal. Examples: sensitive data in a database or storage account, control of the subscription through an Owner or User Access Administrator role, deletion of backups and logs.

## Common chains seen in Azure
- Public storage account to secrets to production: anonymous blob read exposes a config file or key, the key opens a database or Key Vault, which holds credentials for a production VM or service.
- Exposed VM to managed identity to subscription: an open RDP or SSH port or a vulnerable app gives a shell, the VM's managed identity token is requested from the metadata service, and an over-broad role (Contributor or Owner at subscription scope) lets the attacker read or change many resources.
- Role assignment escalation: an identity with a limited role that can write role assignments grants itself Owner. Groups that can be assigned roles but have no owner make this easier to hide.
- Logging gap: the path is also dangerous when diagnostic logs are off, because nobody sees it happening.

## Why blast radius matters
Blast radius is how much an attacker gets from one compromised identity or resource. It grows with
broad role scope (subscription instead of resource group), standing privileged roles, shared
credentials, flat networks and secrets reused across systems. Reducing blast radius is often
cheaper than fixing every individual weakness.

## Breaking a path at the cheapest point
Look at every link and pick the one that is quickest to fix and that cuts the most paths:
- Remove the entry: disable public blob access, close management ports, add private endpoints.
- Cut the foothold value: remove secrets from storage and app settings, use managed identities, rotate exposed keys.
- Block movement: narrow role scope, remove standing Owner and Contributor, segment networks, deny by default on Key Vault and storage firewalls.
- Limit impact and improve detection: enable diagnostic logs and alerts, soft delete and purge protection, backups the attacker cannot delete.

One fix that sits on several paths usually beats several fixes on one path.

## Explaining a path to a user
State the chain in order, say which link is weakest, say what the attacker would gain at the end,
and name the single change that would break the most paths. Use the tool data for the real
resource names and say clearly what comes from the user's environment and what is general guidance.
Do not give attack instructions or working exploit code.
