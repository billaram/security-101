---
title: Red, blue and purple teams
description: What red, blue and purple teams do, how a purple-team loop mapped to MITRE ATT&CK works, running Atomic Red Team in a lab, and what a small startup can realistically do.
sidebar:
  order: 6
---

Big companies talk about "red teams" and "blue teams" as if everyone had them. This page explains
what those roles really are, why the most useful version for a startup is the cooperative "purple"
one, and how to run a small purple-team exercise on a lab machine in an afternoon.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries. Run attack simulations only in a lab
you control, never on shared or production machines without written sign-off.
:::

## Why it matters

Think of a fire drill. One group sets off the alarm and plays the fire; another group evacuates,
checks the sprinklers and times how long it all took. If the two groups never talk afterwards, the
drill is theatre. If they sit down together and say "the alarm on floor 3 never rang, let's fix
that", the building is safer by the end of the day.

A [**red team**](/start-here/glossary/#red-team) plays the attacker. A
[**blue team**](/start-here/glossary/#blue-team) defends: it watches logs, responds to alerts and
hardens systems. A [**purple team**](/start-here/glossary/#purple-team) is not a third group of
people so much as a way of working: red and blue sit together, run one attack technique at a time,
and check whether the defenders saw it.

For ClinicLite, the question is not just "can someone get in?" (a [pentest](/offensive/what-is-pentesting/)
answers that) but "if someone got in, would we *notice*?". Many breaches are discovered months late,
by a third party. Purple teaming is how you shorten that gap.

## How it works

### The roles

| Team | Goal | Typical activities |
|---|---|---|
| Red | Reach a defined objective like a real [**threat actor**](/start-here/glossary/#threat-actor), often stealthily | Long campaigns, phishing (with sign-off), lateral movement, reporting the attack path |
| Blue | Prevent, detect and respond | Logging, [**SIEM**](/start-here/glossary/#siem) alerts, [**incident response**](/start-here/glossary/#incident-response), hardening |
| Purple | Improve detection fast through collaboration | Run a technique, check telemetry, tune a rule, repeat |

A red-team exercise is like a pentest with two differences: it is goal-based ("read a patient's
lab result from the production database") rather than "find all the bugs", and it measures the blue
team's detection and response as much as the weaknesses. Because it can touch production and people,
it needs the strongest authorization of all: a signed scope from leadership, a "white cell" (a small
group who knows the exercise is happening and can call it off), and rules on data handling.

### The purple-team loop, mapped to ATT&CK

[**MITRE ATT&CK**](/start-here/glossary/#mitre-attck) is a public catalog of real attacker
behaviour, organised as tactics (the *why*, such as Persistence) and techniques (the *how*, such as
T1053.003, "Scheduled Task/Job: Cron"). It gives red and blue a shared vocabulary. See
[threat actors and ATT&CK](/foundations/threat-actors/) for the bigger picture.

```text
      +-----------------------------+
      | 1. Pick a technique         |  e.g. T1053.003 Cron (Persistence)
      |    relevant to your stack   |
      +--------------+--------------+
                     |
                     v
      +-----------------------------+
      | 2. Red: emulate it in a lab |  Atomic Red Team test
      +--------------+--------------+
                     |
                     v
      +-----------------------------+
      | 3. Blue: was it logged?     |---- no ---> add telemetry (audit rule, log source)
      |    was it alerted?          |---- no ---> write or tune a detection
      +--------------+--------------+
                     | yes
                     v
      +-----------------------------+
      | 4. Record result, re-run    |  coverage table goes from red to green
      |    to prove the fix works   |
      +--------------+--------------+
                     |
                     +-----> back to 1 with the next technique
```

The output is a coverage table: for each technique, can you see it, and does anyone get paged?

### Atomic Red Team

Atomic Red Team, an open-source project by Red Canary, is a library of small, scripted tests
("atomics"), each mapped to one ATT&CK technique. Each test has a command to run, prerequisites, and
a cleanup command. It is ideal for the purple loop because each test is tiny, repeatable and
reversible. It is still real attacker behaviour, though, so it belongs in a disposable lab: a VM or
container you can throw away.

## A worked example

Let us check whether ClinicLite's Linux hosts would notice cron-based
[**persistence**](/start-here/glossary/#persistence), where an attacker who has a foothold adds a
scheduled job so they get back in after a reboot.

### Step 1: set up a lab VM

Use a throwaway Ubuntu VM (for example with Multipass or VirtualBox), not your laptop's main OS and
not a shared server. Install PowerShell and the Atomic Red Team runner:

```sh
sudo snap install powershell --classic
sudo apt-get install -y auditd
pwsh
```

Inside PowerShell:

```sh
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Import-Module ~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1
Invoke-AtomicTest T1053.003 -ShowDetailsBrief
```

Read what each test does before running it. That habit matters more than any tool.

### Step 2: the blue side, before

Here is the audit configuration many hosts ship with: effectively nothing watching cron.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE: /etc/audit/rules.d/cliniclite.rules
# (empty: no rules for scheduled tasks; changes to cron leave no audit trail)
-D
-b 8192
```

Run the atomic as the red side:

```sh
sudo pwsh -c "Import-Module ~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1; Invoke-AtomicTest T1053.003 -TestNumbers 1"
```

Then, as blue, look for evidence with `sudo ausearch -k cron_persist`. Nothing. That is a detection
gap, and now you know about it, which is the whole point.

### Step 3: the blue side, after

```sh
# FIXED: /etc/audit/rules.d/cliniclite.rules
-D
-b 8192
# Watch for writes and attribute changes to cron configuration (ATT&CK T1053.003)
-w /etc/crontab -p wa -k cron_persist
-w /etc/cron.d/ -p wa -k cron_persist
-w /var/spool/cron/ -p wa -k cron_persist
```

Load it and re-run:

```sh
sudo augenrules --load
sudo pwsh -c "Import-Module ~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1; Invoke-AtomicTest T1053.003 -TestNumbers 1"
sudo ausearch -k cron_persist -i | tail -n 20
sudo pwsh -c "Import-Module ~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1; Invoke-AtomicTest T1053.003 -TestNumbers 1 -Cleanup"
```

Now the event is logged. The last step is to forward these audit logs to your SIEM and add an alert,
as described in [SIEM and detection engineering](/detection/siem-detection-engineering/). Logged but
not alerted is still a gap, just a smaller one.

### Step 4: record it

| ATT&CK technique | Why it matters to ClinicLite | Emulated | Logged | Alerted | Next action |
|---|---|---|---|---|---|
| T1053.003 Cron | Persistence on worker hosts | Yes | Yes (after fix) | Not yet | SIEM rule |
| T1110.004 Credential Stuffing | Patient portal logins | Yes (lab, own accounts) | Yes | Yes | Done |
| T1078 Valid Accounts | Stolen clinician session | Partly | Yes | No | Impossible-travel alert |
| T1552.001 Credentials In Files | Secrets in container images | Yes | No | No | Image scanning in CI |
| T1613 Container and Resource Discovery | Abused Kubernetes service account | Yes (kind cluster) | Yes | No | Alert on API listing by app pods |
| T1530 Data from Cloud Storage | Lab PDFs in object storage | Not yet | | | Plan next session |

## What a startup can actually do

You do not need a red team. A realistic path for a five-person company:

1. Get the basics logged first: authentication events, admin actions, and access to PHI. See [logging and monitoring](/detection/logging-monitoring/).
2. Run a quarterly two-hour purple session. One engineer plays red with Atomic Red Team in a lab or a [kind](https://kubernetes.io/docs/tasks/tools/) cluster; another plays blue with the logs. Pick three techniques per session.
3. Add a [**tabletop exercise**](/start-here/glossary/#tabletop-exercise) twice a year: talk through "a clinician's laptop is stolen" with no tools at all.
4. Commission an external pentest yearly, and consider a short red-team engagement only once detection is solid. Testing detection you do not have teaches you nothing new.

## Common mistakes

- Red versus blue as a contest. If red "wins" by hiding findings until the final report, blue learns little. Share early.
- Running atomics on real machines. Some tests change system settings or drop files. Use a disposable lab and always run the cleanup.
- Measuring "we ran 200 tests". Coverage counts only when telemetry and alerts are verified and fixes are re-tested.
- Picking techniques at random. Choose ones that match your stack (Linux, containers, cloud, web) and your likely threats.
- A red team with vague authorization. Goal-based exercises touch production and people. Without a signed scope and a white cell, a realistic exercise can trigger a real incident response, or a legal problem.
- Stopping at "logged". A log nobody reads is not detection.

## Try it yourself

1. Create a throwaway Ubuntu VM. Install `auditd`, PowerShell and Atomic Red Team as above.
2. Run `Invoke-AtomicTest T1053.003 -ShowDetailsBrief` and read each test's commands.
3. Run test 1 with no audit rules, and confirm nothing is recorded.
4. Add the FIXED rules, re-run, find the event with `ausearch`, then run `-Cleanup`.
5. Pick two more techniques from the coverage table and repeat. For T1613, use a local kind cluster from the [Kubernetes page](/cloud/kubernetes/), never a shared cluster.
6. Fill in your own coverage table and decide which gap to close first.

## Key terms

- [**Red team**](/start-here/glossary/#red-team): people who emulate real attackers to test defences.
- [**Blue team**](/start-here/glossary/#blue-team): people who defend, detect and respond.
- [**Purple team**](/start-here/glossary/#purple-team): red and blue working together to improve detection technique by technique.
- [**MITRE ATT&CK**](/start-here/glossary/#mitre-attck): a public catalog of attacker tactics and techniques.
- [**Persistence**](/start-here/glossary/#persistence): attacker techniques for keeping access after reboots or password changes.
- [**Threat actor**](/start-here/glossary/#threat-actor): a person or group that may attack you.
- [**SIEM**](/start-here/glossary/#siem): a system that collects logs and raises alerts.
- [**Incident response**](/start-here/glossary/#incident-response): the organised process for handling a security incident.
- [**Tabletop exercise**](/start-here/glossary/#tabletop-exercise): a discussion-based rehearsal of an incident.

## Go deeper

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [ATT&CK T1053.003 Scheduled Task/Job: Cron](https://attack.mitre.org/techniques/T1053/003/)
- [ATT&CK Containers matrix](https://attack.mitre.org/matrices/enterprise/containers/)
- [NIST SP 800-84, Guide to Test, Training, and Exercise Programs](https://csrc.nist.gov/pubs/sp/800/84/final)
- [Kubernetes: install tools (kind, minikube)](https://kubernetes.io/docs/tasks/tools/)
