# SIEM Detection Lab

An end-to-end Elastic SIEM lab — Elasticsearch, Logstash, Kibana — with
attack detections mapped to **MITRE ATT&CK**, plus an offline Python
analyzer that applies the same detection logic to log files and emits a
JSON summary, so every rule can be tested without the full stack running.

Built by **Syed Ahmed Rizwan** — MITS-AI (Master of Information Technology
Security – Artificial Intelligence in Security), Ontario Tech University,
graduating December 2027. **Status: complete** — stack, rules, sample
data, analyzer, and tests all implemented (see Results).

## What this does

- Ingests **Nginx access logs** and **firewall logs** through Logstash
  pipelines (`logstash/pipeline/`) into Elasticsearch, visualised in
  Kibana dashboards.
- **10 Sigma-style detection rules implemented** — written in Sigma rule
  format for portability and mirrored as threshold rules in
  `src/analyzer.py`:

  | # | Rule | MITRE ATT&CK | Logic |
  |---|------|--------------|-------|
  | 1 | SSH brute force | T1110.001 | ≥10 failed SSH logins from one IP |
  | 2 | Web brute force | T1110.001 | ≥10 HTTP 401/403 from one IP |
  | 3 | Port scan | T1046 | ≥20 distinct ports from one IP |
  | 4 | Directory traversal | T1190 | `../` patterns in URL |
  | 5 | SQL injection attempt | T1190 | SQL keywords/UNION SELECT in URL |
  | 6 | XSS attempt | T1059.007 | `<script>` / `onerror=` in URL |
  | 7 | Suspicious user agent | T1071.001 | sqlmap/nikto/nmap/hydra UA strings |
  | 8 | Admin path probing | T1595.003 | repeated /admin, /wp-login hits |
  | 9 | Data exfiltration volume | T1048 | unusually large response bytes to one IP |
  | 10 | Off-hours authentication | T1078 | successful login 00:00–05:00 |

- A **log generator** plants matching attack traffic in sample data so
  every rule can be seen firing, and benign traffic so false positives
  are visible too.
- The **offline analyzer** parses logs, applies the rules, and outputs a
  JSON summary (rule, source IP, count, ATT&CK technique) — the same
  output a SOC analyst would triage.

## What I learned

- Log-parsing quality decides detection quality: one broken grok pattern
  silently blinds every rule downstream.
- ATT&CK mapping turns raw alerts into attacker behaviour a SOC can act
  on and report upward.
- Thresholds are tuning decisions, not truths — brute-force limits that
  work in a lab would false-positive behind a NAT gateway in production.
- Sigma's vendor-neutral format is why detection content is portable
  between SIEMs; writing rules once and converting beats rewriting.

## Real-world use

This is the detection-engineering workflow SOC teams run daily: ingest,
parse, detect, map to ATT&CK, triage. The same pipeline pattern scales
from this lab to enterprise Elastic/Sentinel deployments.

## Results

- All **10 rules implemented and firing** on planted sample attacks;
  benign sample traffic produces no critical alerts.
- Analyzer + generator covered by a `unittest` suite
  (`tests/test_analyzer.py`, `tests/test_generator.py`) — parsers, each
  detection rule, and threshold behaviour.
- Stack runs locally via `docker-compose.yml` (Elasticsearch, Logstash,
  Kibana); the Python analyzer needs no stack at all.

## Run it

```bash
docker compose up -d                 # Elastic stack + Kibana dashboards
python3 -m src.analyzer sample-data/ # offline detection -> JSON summary
python3 -m unittest discover -s tests -v
```

## Honest scope

Lab-scale: fixed thresholds over whole files, sample/synthetic logs, no
live production traffic, no alert case management. Rules are Sigma-style
and mirrored in Python rather than compiled with Sigma CLI. It
demonstrates the workflow end-to-end; it is not a production SOC.

MIT License.
