## Log Analysis Engine
*Created by 0x5da (toasty/OsintToast/WoahToast)*

Security event parsing and correlation tool for syslog, Apache, nginx, and Windows Event Log ingestion. Performs timeline reconstruction, anomaly detection, and generates forensic reports for incident investigation.

### Why I Built This

Developed for incident responders and forensic analysts who need to parse massive log volumes and identify suspicious patterns quickly. Built to ingest multiple log formats simultaneously, construct event timelines, and surface anomalies (auth failures, privilege escalation, unusual traffic)—enabling faster root cause analysis and timeline reconstruction during security incidents.

### What It Does

- **Multi-Format Parsing**: Handles syslog, Apache access/error, nginx access logs
- **Timestamp Normalization**: Converts varying timestamp formats to ISO-8601
- **Event Correlation**: Links related events across multiple log sources
- **Anomaly Detection**: Identifies suspicious patterns (error spikes, failed auth, privilege escalation attempts)
- **Timeline Reconstruction**: Creates chronological event sequence for forensic analysis
- **Report Generation**: JSON export with drill-down capability into detected anomalies

### How It Works

Logs are parsed using regex patterns specific to each format. Events are stored in SQLite with structured key-value pairs from extracted fields. Anomaly detection runs pattern matching against message content and parsed fields, assigning risk scores based on severity heuristics. Multiple anomaly detectors operate in sequence, with results aggregated for summary reporting.

### Installation & Usage

```bash
gem install bundler
bundle install
ruby log_forensics.rb [options]
```

**Arguments:**
- `-s, --syslog FILE`: Parse syslog file
- `-a, --apache FILE`: Parse Apache access log
- `-e, --error FILE`: Parse Apache error log
- `-n, --nginx FILE`: Parse nginx access log
- `-d, --db FILE`: SQLite database path (default: forensics.db)
- `-o, --output FILE`: Export results to JSON

**Examples:**
```bash
# Parse syslog and generate report
ruby log_forensics.rb -s /var/log/syslog

# Parse multiple log types
ruby log_forensics.rb -s syslog.log -a access.log -e error.log -o report.json

# Parse nginx logs from specific date range
ruby log_forensics.rb -n access.log -d nginx_forensics.db -o findings.json
```

### Requirements

- Ruby 3.0+
- sqlite3 gem (~1.4.0)
- json gem (~2.6.0)

### Anomaly Types

1. **ERROR_SPIKE**: Multiple errors in log stream (weight: 0.5 per match)
2. **EXTERNAL_IP**: Connection from non-RFC1918 address (weight: 2.5)
3. **AUTH_FAILURE**: Failed authentication attempt (weight: 4.0)
4. **PRIV_ESCALATION**: Sudo/su/privilege escalation activity (weight: 7.5)

Anomaly severity determined by accumulated weight scores and type.

### Notes

- Syslog parsing assumes standard format; custom formats may require regex updates
- Timezone handling can be problematic; ensure all log sources use consistent timezone
- Large log files (>100MB) should be pre-filtered to relevant date ranges
- Anomaly patterns are pattern-matched against raw message text; case-insensitive
- Database grows indefinitely; consider archiving old records periodically

### Field Extraction

Successfully parsed fields are stored as JSON in the `parsed_data` column:

```json
{
  "host": "web01",
  "process": "apache2",
  "pid": 1234,
  "ip": "203.0.113.45",
  "status": 404,
  "bytes": 512
}
```

### Limitations

- Does not handle multi-line log entries (e.g., exceptions spanning multiple lines)
- Abbreviated month names assumed English; localized logs require format adjustment
- Does not perform IP geolocation or reputation lookups
- Event correlation is temporal only; no application-level logic
