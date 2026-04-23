# Home SOC Lab — Splunk SIEM & Threat Detection

A home SOC lab built on a live macOS endpoint using Splunk Enterprise. Ingests real system and network log events, builds a detection rule mapped to MITRE ATT&CK, and documents a full incident triage workflow.

📝 [Read the full writeup on Medium](https://medium.com/@faysaldhimbil87/building-a-home-soc-lab-real-threat-detection-with-splunk-on-macos-e24e3e065305)

---

## Environment

- **Platform:** Splunk Enterprise (free license, 500MB/day)
- **Endpoint:** macOS (live system — no sample data)
- **Log source:** /var/log — syslog, launchd, vnetlib, wifi logs
- **Events ingested:** 700,000+ across 19 distinct sources

---

## Detection Queries

### 1. Initial triage — surface all error/denial events by source

```spl
index=main sourcetype=syslog (failed OR error OR denied)
| stats count by source
| sort -count
```

**Purpose:** Identifies which log sources are generating the most suspicious events.

### 2. Network error detection

```spl
index=main source="/var/log/vnetlib" (failed OR error OR denied)
| stats count by host
| where count > 5
```

**Purpose:** Surfaces any process generating more than 5 network denial or failure events.

**MITRE ATT&CK:** T1046 — Network Service Discovery

### 3. Timeline visualization

```spl
index=main source="/var/log/vnetlib" (failed OR error OR denied)
| timechart count by host span=1w
```

**Purpose:** Visualizes activity patterns over time to identify anomalous spikes.

---

## Detection Results

- **VNLAdapterStatus** — 2,583 events — False positive
- **VNLNetCfgLoad** — 27 events — False positive
- **VNLFileExists** — 6 events — False positive

---

## Incident Report

**Detection:** Alert triggered. VNLAdapterStatus generated 2,583 denied/error events.

**Triage:** Reviewed raw events in /var/log/vnetlib. High volume from VNLAdapterStatus monitoring network adapter state changes.

**Analysis:** False positive. Driven by VMware Fusion misconfigured network adapter polling cycle. No lateral movement, no external IP connections, no credential access events observed.

**Verdict:** False positive. No escalation required. Recommend tuning threshold to >500 events.

**MITRE ATT&CK:** T1046 — Network Service Discovery

**Recommended response in a real environment:**

- Correlate with authentication logs for concurrent login failures
- Check for outbound connections to unknown external IPs in same window
- Review process parent-child relationships for VNLAdapterStatus
- If malicious: isolate endpoint, escalate to Tier 2

---

## Key Takeaways

- Real log data is noisy — 700k events, most of it normal system activity
- False positives are the actual work — investigation and documentation matter as much as detection
- MITRE ATT&CK mapping gives detections a communicable threat narrative
- Every alert needs a written triage process

---

## Connect

- LinkedIn: [linkedin.com/in/faysal-dhimbil](https://linkedin.com/in/faysal-dhimbil)
- Medium: [medium.com/@faysaldhimbil87](https://medium.com/@faysaldhimbil87)
