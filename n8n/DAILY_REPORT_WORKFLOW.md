# n8n Workflow 2 — Daily Security Report

## Node-by-node layout

```text
Schedule Trigger (Daily 09:00)
  -> HTTP Request (Get 24h Summary)
  -> Code (Build HTML Report)
  -> IF (Any Critical Alerts?)
       True -> Send Critical Report Email + SOC Channel
       False -> Send Standard Report Email
  -> Google Drive / S3 (Archive Report)
  -> MySQL (Report Audit)
```

## 1. Schedule Trigger — `Daily at 09:00`

- Trigger interval: Days
- Every: `1`
- Time: `09:00`
- Workflow timezone: `Asia/Kolkata`

For a weekly executive report, duplicate the workflow and run Monday at 09:00 with `hours=168`.

## 2. HTTP Request — `Get SIEM Summary`

- Method: `GET`
- URL outside Docker:

```text
http://localhost:4000/api/reports/summary?hours=24
```

- URL from n8n Docker:

```text
http://host.docker.internal:4000/api/reports/summary?hours=24
```

- Response format: JSON
- Timeout: 30 seconds
- Retry on fail: enabled, 3 attempts

## 3. Code — `Build HTML Report`

Mode: **Run Once for Each Item**

```javascript
const report = $json;
const esc = (value = '') => String(value)
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;')
  .replaceAll("'", '&#039;');

const rows = (items = []) => items.length
  ? items.map(item => `<tr><td>${esc(item.name)}</td><td>${item.count}</td></tr>`).join('')
  : '<tr><td colspan="2">No data</td></tr>';

const severityRows = Object.entries(report.severityCounts ?? {})
  .map(([name, count]) => `<tr><td>${esc(name)}</td><td>${count}</td></tr>`)
  .join('');

const recommendations = (report.recommendations ?? [])
  .map(item => `<li>${esc(item)}</li>`)
  .join('');

const html = `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
body{font-family:Arial,sans-serif;color:#172033;max-width:900px;margin:auto;padding:30px}
h1{color:#0b5cff}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.card{border:1px solid #dce3ee;border-radius:12px;padding:16px}.card b{font-size:28px;display:block}
table{width:100%;border-collapse:collapse;margin-bottom:24px}td,th{padding:10px;border-bottom:1px solid #e5e9f0;text-align:left}
.critical{color:#b91c1c}.muted{color:#64748b}
</style>
</head>
<body>
<p class="muted">Generated ${esc(report.generatedAt)}</p>
<h1>Daily SIEM Security Report</h1>
<p>${esc(report.executiveSummary)}</p>
<div class="cards">
  <div class="card">Events<b>${report.totalEvents}</b></div>
  <div class="card">Alerts<b>${report.totalAlerts}</b></div>
  <div class="card">Open<b>${report.openAlerts}</b></div>
  <div class="card critical">Critical<b>${report.criticalAlerts}</b></div>
</div>
<h2>Severity Distribution</h2><table>${severityRows}</table>
<h2>Top Sources</h2><table>${rows(report.topSources)}</table>
<h2>Top Source IPs</h2><table>${rows(report.topSourceIps)}</table>
<h2>Top Detection Rules</h2><table>${rows(report.topRules)}</table>
<h2>Recommended Actions</h2><ol>${recommendations}</ol>
</body>
</html>`;

return {
  json: {
    ...report,
    subject: report.criticalAlerts > 0
      ? `[ACTION REQUIRED] Daily SIEM Report — ${report.criticalAlerts} Critical Alerts`
      : `Daily SIEM Report — ${report.totalAlerts} Alerts`,
    html,
    filename: `siem-report-${new Date().toISOString().slice(0, 10)}.html`
  }
};
```

## 4. IF — `Any Critical Alerts?`

- Value 1: `={{ $json.criticalAlerts }}`
- Operation: `larger than`
- Value 2: `0`

True path can notify the SOC manager and incident channel. False path can email the normal distribution list only.

## 5. Send Email — `Daily Report`

- Subject: `={{ $json.subject }}`
- Email format: HTML
- Message: `={{ $json.html }}`

You may also convert `html` to a binary file using **Convert to File**:

- Operation: Convert to Text File
- Text Input Field: `html`
- File Name: `={{ $json.filename }}`
- MIME Type: `text/html`

Then attach it to the email or archive it in S3/Google Drive.

## 6. Archive

Choose one:

- **Google Drive**: Upload binary file to `Security Reports/YYYY/MM`.
- **S3**: Upload with server-side encryption and a retention policy.
- **Local/SFTP**: Store only when access controls and encryption are configured.

## 7. MySQL — `Report Audit`

```sql
CREATE TABLE IF NOT EXISTS report_audit (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  report_from DATETIME(3) NOT NULL,
  report_to DATETIME(3) NOT NULL,
  total_events INT NOT NULL,
  total_alerts INT NOT NULL,
  critical_alerts INT NOT NULL,
  storage_location TEXT,
  generated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
```

Insert the report time range, event count, alert count, critical count, and archive path.
