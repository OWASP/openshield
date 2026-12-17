---
name: cspm-remediation-prioritization
description: "How to decide what to fix first in a cloud security posture review: exposure, reachability, privilege, data sensitivity, blast radius, and effort."
domain: cybersecurity
subdomain: cloud-security
tags:
- prioritization
- remediation
- risk
- patch
- compliance
- severity
version: '1.0'
author: openshield
license: Apache-2.0
---

# Prioritizing cloud security fixes

A long list of findings is not a plan. Rank by how likely and how damaging an attack is, then by
how cheap the fix is.

## Factors, strongest first
1. Internet exposure: can someone with no credentials reach it? Public storage, open management ports and public databases outrank internal issues.
2. Part of an attack path: a finding that is the entry or a middle link of a path to sensitive data or a privileged identity outranks a standalone finding of the same severity.
3. Privilege: weaknesses on identities with Owner, Contributor or User Access Administrator, or with standing privileged roles, outrank weaknesses on low-privilege identities.
4. Data sensitivity: resources holding customer data, secrets, backups or logs matter more than scratch resources.
5. Active exploitation: a known CVE with public exploitation or a CISA KEV entry on a reachable system goes first.
6. Compliance deadlines: a failing control that blocks an audit (CIS, NIST CSF, ISO 27001, SOC 2) moves up when there is a date.
7. Effort and risk of the fix: when two items score the same, do the one that is quick and safe first.

## A simple order of work
1. Fix internet-exposed items that lead to data or credentials.
2. Fix identity problems: missing MFA, standing privileged roles, secrets that can be replaced with managed identities.
3. Turn on logging and alerting so the rest can be seen.
4. Fix network segmentation and private access.
5. Work down the remaining compliance findings by control importance.

## Severity is not the whole story
A medium finding on the entry point of an attack path can matter more than a high finding on an
isolated test resource. Say so when it applies and name the path.

## Giving a recommendation
Answer with the top few items, in order, with the reason for each (exposure, path, privilege, data)
and the fix, using real findings from the tools. Mention what is left and why it can wait.
