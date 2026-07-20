import PDFDocument from 'pdfkit';
import type { SocSummaryReport } from './soc-summary.js';
import type { IncidentReport } from './incident-report.js';

const ACCENT = '#2a5cdb';
const INK = '#172033';
const MUTED = '#64748b';

/**
 * pdfkit draws PDFs by streaming content directly (no headless browser, no native binary),
 * which is why this is a Promise<Buffer> rather than a synchronous string like the HTML/CSV
 * renderers — the document only finishes writing once `doc.end()`'s 'end' event fires.
 */
function collectPdf(draw: (doc: PDFKit.PDFDocument) => void): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 50, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    draw(doc);
    doc.end();
  });
}

function heading(doc: PDFKit.PDFDocument, text: string): void {
  doc.moveDown(0.7).fontSize(13).fillColor(ACCENT).text(text);
  doc.fontSize(10).fillColor(INK);
}

function rankedList(doc: PDFKit.PDFDocument, title: string, rows: Array<{ name: string; count: number }>): void {
  heading(doc, title);
  if (!rows.length) {
    doc.fillColor(MUTED).text('No data available.');
    return;
  }
  for (const row of rows) doc.text(`${row.name}  —  ${row.count}`);
}

export function renderSocSummaryPdf(report: SocSummaryReport): Promise<Buffer> {
  return collectPdf((doc) => {
    doc.fontSize(20).fillColor(ACCENT).text('SOC Summary Report');
    doc
      .fontSize(9)
      .fillColor(MUTED)
      .text(
        `Generated ${new Date(report.generatedAt).toLocaleString()} — window: ${report.windowHours}h ` +
          `(${new Date(report.from).toLocaleString()} to ${new Date(report.to).toLocaleString()})`
      );
    doc.moveDown().fontSize(11).fillColor(INK).text(report.executiveSummary);

    doc.moveDown().fontSize(11).fillColor(INK);
    doc.text(`Events: ${report.totalEvents}    Alerts: ${report.totalAlerts}    Critical (open): ${report.criticalAlerts}`);

    rankedList(doc, 'Top source IPs', report.topSourceIps);
    rankedList(doc, 'Top users', report.topUsers);
    rankedList(doc, 'Top hosts', report.topHosts);
    rankedList(doc, 'Top detection rules', report.topRules);
    rankedList(doc, 'MITRE ATT&CK tactics observed', report.mitreTactics);

    heading(doc, 'Source health');
    for (const source of report.sourceHealth) doc.text(`${source.name}  —  ${source.silent ? 'SILENT' : 'active'}`);

    heading(doc, 'Recommended actions');
    report.recommendations.forEach((rec, i) => doc.text(`${i + 1}. ${rec}`));
  });
}

export function renderIncidentReportPdf(report: IncidentReport): Promise<Buffer> {
  return collectPdf((doc) => {
    doc.fontSize(20).fillColor(ACCENT).text(`Incident Report: ${report.incident.title}`);
    doc.fontSize(9).fillColor(MUTED).text(`Generated ${new Date(report.generatedAt).toLocaleString()}`);

    doc.moveDown().fontSize(11).fillColor(INK).text(`Priority: ${report.incident.priority}    Status: ${report.incident.status}`);
    if (report.incident.notes) doc.moveDown(0.3).text(report.incident.notes);

    heading(doc, 'MITRE mapping');
    doc.text(`Tactics: ${report.mitreTactics.join(', ') || 'none'}`);
    doc.text(`Techniques: ${report.mitreTechniques.join(', ') || 'none'}`);

    heading(doc, 'Linked alerts');
    if (report.alerts.length === 0) doc.fillColor(MUTED).text('None linked.');
    for (const alert of report.alerts) {
      doc.fillColor(INK).text(`${alert.title}  —  ${alert.severity} / ${alert.status} / risk ${alert.riskScore}`);
    }

    heading(doc, 'Timeline');
    for (const entry of report.timeline) {
      doc.text(`${new Date(entry.at).toLocaleString()} — ${entry.description}`);
    }
  });
}
