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
