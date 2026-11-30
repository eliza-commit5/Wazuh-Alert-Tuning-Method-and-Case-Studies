# Wazuh Alert Tuning: Method and Case Studies.

*Eliza Belcher · November 2026*

One of my home labs runs Wazuh across five machines, and on a normal day it sends about eight alerts to my phone. When there are more than that, I can tell you exactly why. Getting there took a couple of weeks of tuning. I treated every suppression like a new detection: prove the activity is benign, write the rule as narrowly as possible, then make sure the malicious version still fires. The most interesting thing I found was that the last alert still pinging me on quiet days came from my own recon detection, and what was setting it off was my own monitoring agent.

*I've left out lab specifics on purpose: addresses, hostnames, accounts, where the deception tokens live, and the full ruleset.*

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

All four Windows machines run Sysmon and the Wazuh agent, and the server runs an agent too. Velociraptor is there for when an alert needs a closer look on the endpoint itself. The deception tokens report through their own channel, so they keep working even if the server goes down.

## The problem

The first full day I measured, Wazuh produced 6,644 alerts. That's roughly four or five a minute, around the clock. Nobody triages at that rate. In a real SOC, that kind of volume teaches analysts to skim, and skimming is how a real intrusion gets closed as "probably the updater again."

That number was also inflated, because the day overlapped a Wazuh upgrade and a round of Windows updates. So part of the job was figuring out what a normal day actually looked like.

The good news was that the noise was concentrated. Fifteen rules accounted for 80% of it, which meant I could start with 15 rules instead of thousands of individual alerts.

## Method

I run every tuning decision through the same steps, and I don't write a rule until I have a verdict I can back up.

1. **Measure.** I aggregate alerts by rule over a fixed window, with each rule's level, description and which machines are producing it. That shows me the worst offenders and where they're coming from.
2. **Drill down.** For each noisy rule, I break the alerts down by the fields that explain them: the process, the file it wrote, its parent process and the command line. A rule with 100 hits usually turns out to be one or two behaviors repeating.
3. **Prove it's benign.** "Looks fine" isn't a verdict. I check signatures, line up timestamps against patch installs, look at what a file actually contains, and confirm which account and parent process ran it. Velociraptor fills in whatever the alert can't tell me.
4. **Decide what to do.** The options are mute it, downgrade it (still logged, just out of the alert queue), leave it alone, or close it as a one-off and write no rule at all.
5. **Write the narrowest rule I can.** It has to match several fields at once. I never suppress by rule ID alone.
6. **Test both directions.** The benign activity should drop out, and a malicious version of the same thing should still fire at full severity.
7. **Write down why.** Every rule gets a comment saying what it was, when I added it and how I verified it, and it goes in a tuning log.

## Principles

- **Downgrade before muting.** If the original rule is watching for a real attack technique, like shimming, DLL drops by the print spooler or process masquerading, I lower the level instead of silencing it. The events stay searchable for hunting and investigations; they just stop paging me.
- **Match the behavior, not the rule.** A tuning rule pins the exact binary path, the shape of the command line, and the parent process and account where that matters. The same binary in the wrong folder, or started by the wrong parent, still alerts.
- **Leave the suspicious variant alerting on purpose,** and test that it actually does.
- **Don't tune one-off events.** If a single software install floods a rule once, I close it as benign. Writing a suppression for something that won't happen again just adds a blind spot.
- **Stay organized.** Detections and tuning live in separate files with their own rule ID ranges, and every tuning rule starts with a one-line comment: `ID | date | what it was | how verified`. That matters more the more you tune.
- **Make changes in one place and keep a copy.** Rules are edited in the Wazuh dashboard, and the files are backed up to a local, offline git repo.

## Case studies

### A PrintNightmare alert on Patch Tuesday

One of my laptops raised a high-severity alert: the print spooler had created a DLL, possible PrintNightmare. `spoolsv.exe` had written eight DLLs into `spool\drivers\x64\3\New`. That's exactly where a PrintNightmare payload would land, so the location alone told me nothing.

I pulled the files with Velociraptor. All eight were Microsoft's own print driver DLLs with valid Microsoft signatures, written two minutes after a cumulative update finished installing. That machine only has Microsoft print drivers on it.

So it was benign: Windows re-stages its built-in print drivers after updates. The rule I wrote matches the spooler plus those eight specific filenames, and it downgrades them rather than muting them. Any other DLL the spooler drops in that folder still alerts at full severity, and I can still search the downgraded events after every Patch Tuesday.

### A shimming alert that turned out to be Microsoft's own fix database

A rule for application shimming (MITRE T1546.011) fired at high severity on `sdbinst.exe -m -bg`. Attackers use shim databases for persistence, so I wanted a real answer on this one.

The only shim database installed was Microsoft's own Application Compatibility Fix Database in `AppPatch\CustomSDB`. It ran as SYSTEM, launched by the Program Compatibility Assistant service, and the custom shim folder attackers tend to use was empty.

The tuning rule only applies when five things match at once: the exact binary path, the exact command line, the SYSTEM account, `svchost.exe` as the parent, and a parent command line naming that service. To test it, I ran the same command by hand from `cmd.exe`. It still fired at full severity, which is what I wanted.

### The flood I didn't tune

Over one week, about 200 of my 292 high-severity alerts came from a single thing: installing a printer driver package on three machines. The installer unpacked executables into Temp, and the spooler wrote the vendor's DLLs.

All of it was benign, and I didn't write a rule for it. It won't happen again, and suppressing it would have weakened the same PrintNightmare detection from the first case. Instead, I looked at the installer itself. One copy had run from a folder where an installer had no business being, so I checked its signature and hash before closing it out.

### My own detection, set off by my own agent

Once the floods were explained, quiet days were still paging me three to seven times. Most of that came from a correlation rule I'd written: three or more discovery commands in 60 seconds by the same user. It was firing for SYSTEM every day.

When I broke the events down by parent process, the source was the Wazuh agent itself running `net user`. Because the agent is 32-bit, `net.exe` hands off to `net1.exe`, so every run counted twice. The same breakdown showed a second problem: my detection fired on any use of `net.exe`, so starting or stopping a service counted as reconnaissance.

I fixed it in two parts:

- **I tightened the detection.** `net` and `net1` now only alert when they're used for discovery (`user`, `group`, `localgroup`, `view`, `share`, `accounts`, `session`, `use`, `config`). The correlation rule counts both detection rules through a shared tag.
- **I downgraded the agent's own check, narrowly.** The parent has to be the Wazuh agent and the command has to be exactly `net user`. The `net1` child has to come from the 32-bit `net.exe` running that same command. If someone types `net user` in a normal 64-bit shell, it still alerts.

To test it, I ran `ipconfig`, `systeminfo` and `net user` from a regular user shell. The correlation alert hit my phone within seconds.

## Example rule

Here's a simplified version of the shimming rule. I've changed the rule ID and trimmed a field.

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

A few things worth pointing out:

- **It's `level="3"`, not `0`.** The event still gets indexed and I can search for it. It just stays out of the alert queue and off my phone.
- **Every condition has to match.** If anything is different, whether that's the path, the arguments, the account or the parent, the original rule fires at full severity.
- **`\\+` handles the path separators.** Depending on the decoder, Windows paths can show up with single or doubled backslashes, and this matches both.
- **The comment is the audit trail.** Six months from now, when I'm wondering why this is downgraded, the answer is right there.

## Results and lessons

Total alert volume turned out to be the wrong thing to measure. Downgraded events still get indexed, and I've been adding sources to the lab every week, so the total mostly reflects how busy the lab was. What actually matters is what reaches my phone: alerts at level 10 and above, per day.

![Bar chart of level 10+ alerts per day, Nov 15 to 29, 2026: a median of 8 on normal days, with spikes of 117 to 156 on Nov 22 to 25 and 56 on Nov 29](images/alerts-per-day.png)

*Source: Wazuh indexer query, level 10+ alerts per day, Nov 15–29, 2026 (UTC).*

| Day (UTC) | What caused the spike |
| --- | --- |
| Nov 29 | Printer driver install on a third laptop, plus my own detection testing |
| Nov 25 | Vulnerability rescan after the server booted a new kernel |
| Nov 24 | The same printer driver rollout, back on the first laptop |
| Nov 23 | The driver rollout on a second laptop, plus a burst of harmless svchost starts (now tuned) |
| Nov 22 | The printer driver installer unpacking into Temp on the first laptop |

What I'd take into a production SOC:

- **Measure what pages people, not total volume.** Totals mix tuning with growth and with low-level events you kept on purpose. High-severity alerts per day is the number an analyst actually feels.
- **Every spike should have an explanation.** The day you can't explain is the one worth investigating.
- **Tuning is detection engineering.** Every suppression creates a blind spot, so it deserves the same evidence, precision and testing as a new detection.
- **Your own tools make noise too.** On quiet days, the last thing paging me was my own monitoring agent.
- **Write down why.** A tuning log with verification notes is what keeps a ruleset trustworthy after the person who wrote it moves on.
- **Some floods should just be closed.** Knowing when not to write a rule is part of the job.
