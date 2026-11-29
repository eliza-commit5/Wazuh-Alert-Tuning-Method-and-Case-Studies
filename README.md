# Wazuh Alert Tuning: Method and Case Studies

*Eliza Belcher · November 2026*

On a typical day, my home lab's Wazuh deployment sends 8 alerts to my phone (median, level 10+, 15 days), and every spike day in that window traces to a named cause. Getting there meant treating each suppression as detection engineering: evidence before any rule, matches on several fields, and a test proving the malicious variant still fires. The most useful finding was that the last thing paging me on quiet days was my own recon detection, triggered by my own monitoring agent.

*Lab specifics (addresses, hostnames, accounts, deception placements and the full ruleset) are deliberately left out.*

## The lab

```mermaid
flowchart LR
    subgraph EP["Windows endpoints (4)"]
        S["Sysmon + Wazuh agent"]
        VC["Velociraptor client"]
    end
    subgraph SRV["Linux server (Docker)"]
        W["Wazuh manager<br/>rules, decoders, tuning<br/>indexer and dashboard"]
        V["Velociraptor server<br/>live response and hunts"]
        H["Heartbeat<br/>checks Wazuh every 5 min"]
    end
    D["Discord alerts<br/>level 10+ only, pushed to phone"]
    HC["Health check service<br/>email + Discord if Wazuh goes quiet"]
    T["Deception tokens<br/>fake keys, files and command traps"]
    CA["Canary alerts<br/>own channel + email, sent off-box"]

    S -->|logs| W
    VC <-->|live response| V
    W --> D
    H --> HC
    T -->|direct, never through the server| CA
```

Four Windows endpoints and the server itself run Wazuh agents, with Sysmon supplying process, file and registry telemetry. Velociraptor handles live response. The deception tokens alert through their own channel, so they keep working even if the server is down.

## The problem

At 6,644 alerts a day, nobody triages anything. That is about 4.6 alerts a minute, around the clock. In a SOC that volume trains analysts to skim, and skimming is how a real intrusion gets closed as "probably the updater again."

The count was also inflated: the first day overlapped a Wazuh upgrade and a round of Windows updates. Measuring a normal day mattered as much as the first number.

The noise was concentrated. Fifteen rules produced 80% of the volume, so tuning could start with those 15 rules instead of thousands of individual alerts.

## Method

Every tuning decision goes through the same seven steps. No rule gets written until step 3 has a verdict backed by evidence.

1. **Measure.** An aggregation in the indexer groups alerts by rule ID over a fixed window, with each rule's level, description and the agents producing it. That gives the top offenders and where they come from.
2. **Drill down.** For each noisy rule, a second aggregation splits its alerts by the fields that explain it: the process (`image`), the file it wrote (`targetFilename`), its parent (`parentImage`) and the command line. A rule with 100 hits usually turns out to be one or two distinct behaviors.
3. **Reach a verdict with evidence.** Benign is a conclusion, not a feeling. The evidence is things like Authenticode signatures, timestamps lined up against patch installs, what a file actually contains, and which account and parent ran it. Live response with Velociraptor answers what the alert alone can't.
4. **Decide what to do:** mute (level 0), downgrade (still logged, out of the alert queue), leave it alone, or close it as a one-off with no rule.
5. **Write the narrowest rule that covers the behavior.** It matches several fields at once, never the rule ID alone.
6. **Verify both directions.** The benign case should drop. Reproducing a malicious variant should still fire at full severity.
7. **Document it** in the rule's comment and in a tuning log: what it was, the date, and how it was verified.

## Principles

- **Downgrade before you mute.** If the parent rule watches a real attack technique (shimming, DLL drops by the print spooler, process masquerading), the tuned events drop to a low level instead of zero. They stay searchable for hunting and investigations; they just stop paging anyone.
- **Match on behavior, not on the rule.** A tuning rule pins the exact binary path, the command-line shape and, where it applies, the parent process and account. A look-alike binary in the wrong folder, or the right binary started by the wrong parent, still alerts.
- **Leave the deviant variant alerting on purpose,** and test that it still does.
- **Don't tune one-off events.** A single software install that floods a rule once is closed as benign. A suppression for something that won't recur only adds a blind spot.
- **Keep it organized enough to scale.** Detections and tuning live in separate files, each with its own rule-ID range: detections in one block, Windows/Sysmon tuning in another, file-integrity tuning in a third, and network sources later. Every tuning rule opens with a one-line comment: `ID | date | what it was | how verified`.
- **Tune in the management console and keep a versioned copy.** Rule changes happen in the dashboard, and the resulting files are committed to a local, offline repository.

## Case studies

### A PrintNightmare rule firing on Patch Tuesday

A laptop raised a high-severity "DLL created by the print spooler, possible PrintNightmare" alert. `spoolsv.exe` had written eight DLLs into `spool\drivers\x64\3\New`. That's exactly where a PrintNightmare payload lands, so the folder alone proved nothing.

Velociraptor showed that all eight DLLs were in-box Microsoft print driver files with valid Microsoft signatures. The writes happened two minutes after a cumulative update finished installing. The machine has only Microsoft print drivers installed.

The verdict was benign: the spooler re-stages its in-box drivers after updates. The rule I wrote matches the spooler binary plus those eight file names, and **downgrades** them instead of muting them. Any other DLL the spooler drops in that folder still alerts at full severity, and the downgraded events stay searchable after every Patch Tuesday.

### A shimming alert that was Microsoft's own fix database

A rule for application shimming (MITRE T1546.011) fired at high severity: `sdbinst.exe -m -bg`. Attackers use shim databases for persistence, so this alert deserved a real look.

The only installed shim database was Microsoft's own Application Compatibility Fix Database in `AppPatch\CustomSDB`. It ran as SYSTEM, started by the Program Compatibility Assistant service. The custom shim folder attackers typically use was empty.

The tuning rule requires **five fields to match at once**: the exact binary path, the exact command line, the SYSTEM account, `svchost.exe` as the parent, and a parent command line naming that service. For the negative test, I ran the same command by hand from `cmd.exe`. It still fired at full severity.

### The flood I chose not to tune

Over one week, about 200 of 292 high-severity alerts traced back to a single event: installing one printer driver package on three machines. The installer unpacked executables into Temp, and the spooler wrote the vendor's DLLs.

It was all benign, and I wrote no rule for it. It won't recur, and suppressing it would have weakened the same PrintNightmare detection described above. What I did instead was check the installer itself: one copy had run from a folder where an installer had no reason to be. That called for a signature and hash check before closing it, not a suppression.

### My own detection, triggered by my own agent

Once the floods were explained, quiet days still paged me 3 to 7 times. Most of that was my own correlation rule: three or more discovery commands in 60 seconds by one user, firing for SYSTEM every day.

Breaking the events down by parent process showed the 32-bit Wazuh agent running `net user`. Because 32-bit `net.exe` hands off to `net1.exe`, every run counted twice. The same drill-down exposed a second problem: the detection fired on any `net.exe`, so `net stop` and `net start` on services counted as reconnaissance.

The fix came in two parts:

- **Tighter detection.** `net` and `net1` now alert only with discovery subcommands (`user`, `group`, `localgroup`, `view`, `share`, `accounts`, `session`, `use`, `config`). The correlation rule counts both detection rules through a shared tag.
- **A narrow downgrade for the agent's own check.** The parent must be the Wazuh agent and the command exactly `net user`. The `net1` child must come from 32-bit `net.exe` running exactly that. A `net user` typed in a normal 64-bit shell still alerts.

A live test from a user shell (`ipconfig`, `systeminfo`, `net user`) fired the correlation alert to my phone within seconds.

## Example rule

This is a simplified version of the shimming rule. The live rule ID and some fields are changed. The same rule is in [`rules/example-tuning-rule.xml`](rules/example-tuning-rule.xml).

```xml
<!-- 1010xx | 2026-11 | sdbinst -m -bg merging Microsoft's compat DB | only MS fix DB installed; SYSTEM via PcaSvc; manual run from cmd.exe still fires -->
<rule id="1010xx" level="3">
  <if_sid>92058</if_sid>
  <field name="win.eventdata.image" type="pcre2">(?i)^C:\\+Windows\\+System32\\+sdbinst\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)^(C:\\+Windows\\+System32\\+)?sdbinst\.exe\s+-m -bg$</field>
  <field name="win.eventdata.user" type="pcre2">^NT AUTHORITY\\+SYSTEM$</field>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)^C:\\+Windows\\+System32\\+svchost\.exe$</field>
  <description>Tuning: Windows merging Microsoft compat DB, downgraded from 92058</description>
</rule>
```

The details that matter:

- **`level="3"`, not `0`.** The event is still indexed and searchable; it just stays out of the alert queue and the phone notifications.
- **Every condition has to match.** If any field differs (another binary path, other arguments, another account, another parent), the original rule fires at full severity.
- **`\\+` for path separators.** Windows paths can reach the rule engine with single or doubled backslashes depending on the decoder, and this matches either form.
- **The comment line is the audit trail.** Six months from now, "why is this downgraded?" has an answer.

## Results and lessons

Total alert volume turned out to be the wrong scoreboard. Downgraded events stay indexed, and a lab that is still growing adds sources every week, so the total tracks activity rather than tuning. The number that matters is what reaches the phone: alerts at level 10 and above, per day.

![Bar chart of level 10+ alerts per day, Nov 15 to 29, 2026: a median of 8 on normal days, with spikes of 117 to 156 on Nov 22 to 25 and 56 on Nov 29](images/alerts-per-day.png)

*Source: Wazuh indexer query, level 10+ alerts per day, Nov 15–29, 2026 (UTC).*

| Day (UTC) | Cause of the spike |
| --- | --- |
| Nov 29 | Printer driver install on a third laptop, plus deliberate detection tests |
| Nov 25 | Vulnerability rescan after the server booted a new kernel |
| Nov 24 | The same printer driver rollout, on the first laptop again |
| Nov 23 | The driver rollout on a second laptop, plus a burst of benign svchost starts (now tuned) |
| Nov 22 | The printer driver installer unpacking into Temp on the first laptop |

What carries over to a production SOC:

- **Measure what pages people, not raw volume.** Total counts mix tuning with growth and with deliberately kept low-level events; high-severity alerts per day is the number an analyst actually lives with.
- **Every spike should have a name.** A day I cannot explain is the one worth an investigation.
- **Tuning is detection engineering.** A suppression is a rule with its own blind spot, and it deserves evidence, a narrow match and a negative test.
- **Your own tooling is part of the noise.** The monitoring agent itself was the last thing paging me on quiet days.
- **Write down why.** A tuning log with verification notes keeps a ruleset trustworthy after its author moves on.
- **Some floods should simply be closed.** Knowing when not to write a rule is part of the job.
