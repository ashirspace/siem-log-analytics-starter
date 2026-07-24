import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import { and, desc, eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { buildSocSummaryReport } from '../lib/reports/soc-summary.js';
import { buildIncidentReport } from '../lib/reports/incident-report.js';
import { renderIncidentReportHtml, renderSocSummaryCsv, renderSocSummaryHtml } from '../lib/reports/render.js';
import { renderIncidentReportPdf, renderSocSummaryPdf } from '../lib/reports/render-pdf.js';

export interface ReportRoutesConfig {
  db: Database;
  accessSecret: string;
  reportsPath: string;
}

const generateSchema = z.object({
  hours: z.coerce.number().int().min(1).max(24 * 30).default(24),
  format: z.enum(['html', 'csv', 'json', 'pdf']).default('html')
});
const incidentReportSchema = z.object({ format: z.enum(['html', 'pdf']).default('html') });

const EXTENSION_BY_FORMAT = { html: 'html', csv: 'csv', json: 'json', pdf: 'pdf' } as const;
const CONTENT_TYPE_BY_FORMAT = { html: 'text/html', csv: 'text/csv', json: 'application/json', pdf: 'application/pdf' } as const;

/** Real, MySQL-backed reporting endpoints (spec §23). Reports are rendered to disk under
 * REPORTS_PATH and a `reports` row persists the metadata so they can be listed and
 * re-downloaded later, not just generated once and discarded. */
export function registerReportRoutes(app: express.Express, config: ReportRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  fs.mkdirSync(config.reportsPath, { recursive: true });

  app.get('/api/v2/reports/summary', auth, requirePermission('reports:read'), async (req, res, next) => {
    try {
      const hours = Math.min(Math.max(Number(req.query.hours ?? 24), 1), 24 * 30);
      const report = await buildSocSummaryReport(config.db, req.user!.tenantId, hours);
      res.json(report);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/reports/generate', auth, requirePermission('reports:generate'), async (req, res, next) => {
    try {
      const { hours, format } = generateSchema.parse(req.body ?? {});
      const report = await buildSocSummaryReport(config.db, req.user!.tenantId, hours);

      const content: string | Buffer =
        format === 'html'
          ? renderSocSummaryHtml(report)
          : format === 'csv'
            ? renderSocSummaryCsv(report)
            : format === 'pdf'
              ? await renderSocSummaryPdf(report)
              : JSON.stringify(report, null, 2);

      const fileName = `soc-summary-${Date.now()}-${randomUUID().slice(0, 8)}.${EXTENSION_BY_FORMAT[format]}`;
      const filePath = path.join(config.reportsPath, fileName);
      fs.writeFileSync(filePath, content);

      const [reportId] = await config.db
        .insert(schema.reports)
        .values({
          tenantId: req.user!.tenantId,
          reportType: 'soc_summary',
          format,
          windowHours: hours,
          filePath,
          generatedBy: req.user!.sub
        })
        .$returningId();
      const [reportRow] = await config.db.select().from(schema.reports).where(eq(schema.reports.id, reportId.id));

      res.status(201).json({ ...reportRow, data: report });
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/reports', auth, requirePermission('reports:read'), async (req, res, next) => {
    try {
      const rows = await config.db
        .select()
        .from(schema.reports)
        .where(eq(schema.reports.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.reports.createdAt))
        .limit(100);
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/reports/:id/download', auth, requirePermission('reports:read'), async (req, res, next) => {
    try {
      const [reportRow] = await config.db
        .select()
        .from(schema.reports)
        .where(
          and(
            eq(schema.reports.id, String(req.params.id)),
            eq(schema.reports.tenantId, req.user!.tenantId)
          )
        );
      if (!reportRow || !reportRow.filePath || !fs.existsSync(reportRow.filePath)) {
        return res.status(404).json({ error: 'Report file not found' });
      }
      res.setHeader('content-type', CONTENT_TYPE_BY_FORMAT[reportRow.format as keyof typeof CONTENT_TYPE_BY_FORMAT] ?? 'application/octet-stream');
      res.send(fs.readFileSync(reportRow.filePath));
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/incidents/:id/report', auth, requirePermission('incidents:read'), async (req, res, next) => {
    try {
      const { format } = incidentReportSchema.parse(req.body ?? {});
      const report = await buildIncidentReport(config.db, String(req.params.id), req.user!.tenantId);
      if (!report) return res.status(404).json({ error: 'Incident not found' });

      const content: string | Buffer = format === 'pdf' ? await renderIncidentReportPdf(report) : renderIncidentReportHtml(report);
      const fileName = `incident-${req.params.id}-${Date.now()}.${EXTENSION_BY_FORMAT[format]}`;
      const filePath = path.join(config.reportsPath, fileName);
      fs.writeFileSync(filePath, content);

      const [reportId] = await config.db
        .insert(schema.reports)
        .values({
          tenantId: report.incident.tenantId,
          reportType: 'incident',
          format,
          windowHours: 0,
          filePath,
          generatedBy: req.user!.sub
        })
        .$returningId();
      const [reportRow] = await config.db.select().from(schema.reports).where(eq(schema.reports.id, reportId.id));

      res.status(201).json({ ...reportRow, data: report });
    } catch (error) {
      next(error);
    }
  });
}
