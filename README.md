# SIEM Detection Engineering Lab

Detection rules for common Windows and Active Directory attacks, mapped to MITRE ATT&CK. I run each attack in my own isolated lab, find the evidence in the logs, write the rule, test it, and document how to respond.

> Status: IN PROGRESS. A rule is marked "tested" only after it fired on a real attack in my lab, with a screenshot in `evidence/`.

## Why I built this
I wanted to learn how security teams find attacks in logs, not just collect them. For each rule I document how I tested it, what false alarms it caused, and what an analyst should do when it fires.

## Lab setup
- Windows Server domain controller and a Windows client (from my Active Directory lab)
- Sysmon and Windows Security auditing enabled
- Logs shipped to: Elastic [update when set up]
- Attacks are run only inside my own isolated lab

## Rules (target: 10)
See [rules/README.md](rules/README.md) for the full list with MITRE ATT&CK IDs.

## Results
| Metric | Value |
|---|---|
| Rules written | # Rule list

| # | Detection | ATT&CK | Data source | Status |
|---|---|---|---|---|
| 1 | Kerberoasting (RC4 service ticket requests) | T1558.003 | Security 4769 | planned |
| 2 | Pass-the-hash (NTLM network logon, key length 0) | T1550.002 | Security 4624 | planned |
| 3 | Brute force / password spraying | T1110 | Security 4625 | planned |
| 4 | User added to a privileged group | T1098 | Security 4728 / 4732 | planned |
| 5 | LSASS memory access | T1003.001 | Sysmon 10 | planned |
| 6 | DCSync | T1003.006 | Security 4662 | planned |
| 7 | Event log cleared | T1070.001 | Security 1102 | planned |
| 8 | Suspicious encoded PowerShell | T1059.001 | Sysmon 1 / PowerShell 4104 | planned |
| 9 | New local account created | T1136.001 | Security 4720 | planned |
| 10 | Scheduled task created | T1053.005 | Security 4698 | planned |

Status: planned, drafted, tested, tuned.|
| Rules that fired on the real attack | [fill in] |
| False positives found while tuning | [fill in] |

## What I learned
[Write this last, honestly, including rules that were noisy or missed the attack.]

## References
- MITRE ATT&CK: https://attack.mitre.org
- Sigma rules: https://github.com/SigmaHQ/sigma

## Results

All 10 Sigma rules loaded cleanly in **Chainsaw** and were tested against **278 Windows EVTX artifacts** (`EVTX-ATTACK-SAMPLES`).

| Metric | Value |
|---|---|
| Sigma rules drafted | 10 |
| Rules validated with `sigma-cli` | 10 (0 syntax/condition errors) |
| Rules fired on real EVTX logs | 7 / 10 |
| Total detections | 36 |
| Artifacts scanned | 278 `.evtx` files |

### Detections by Rule

| Hits | Rule | Status | Evidence |
|---:|---|---|---|
| 24 | Suspicious Process Access to LSASS | `tested` | `evidence/tp_lsass_malseclogon.json`, `evidence/fp_lsass_services.json` |
| 3 | Scheduled Task Created | `tested` | `evidence/chainsaw_summary.txt` |
| 3 | Possible DCSync - Directory Replication by a Non-Domain-Controller | `tested` | `evidence/chainsaw_summary.txt` |
| 2 | User Added to a Privileged Group | `tested` | `evidence/chainsaw_summary.txt` |
| 2 | New User Account Created | `tested` | `evidence/chainsaw_summary.txt` |
| 1 | Suspicious Encoded PowerShell Command | `tested` | `evidence/chainsaw_summary.txt` |
| 1 | Possible Brute Force - Failed Logons | `tested` | `evidence/chainsaw_summary.txt` |
| 0 | Kerberoasting (RC4) | `drafted` | 0 hits in current dataset |
| 0 | Pass-the-Hash (NTLM) | `drafted` | 0 hits in current dataset |
| 0 | Event Log Cleared (1102) | `drafted` | 0 hits in current dataset |

### Key Tuning Takeaway (LSASS)
- **True positive:** `Z:\bouss\Downloads\MalSeclogon-master\x64\Debug\MalSeclogon.exe` accessing `lsass.exe` (`GrantedAccess: 0x1410`).
- **False positive / noise:** `C:\Windows\system32\services.exe` accessing `lsass.exe` (`GrantedAccess: 0x1fffff`). Documented as normal Windows SCM activity rather than blanket-excluded, to avoid creating a blind spot for process spoofing.
