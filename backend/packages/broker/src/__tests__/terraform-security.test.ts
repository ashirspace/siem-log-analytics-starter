import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const terraformRoot = resolve(process.cwd(), '../../../infra/aws/terraform');
const read = (name: string) => readFileSync(resolve(terraformRoot, name), 'utf8');

describe('AWS Terraform security configuration', () => {
  it('encrypts SNS, SQS, DLQs and enables KMS rotation', () => {
    const messaging = read('messaging.tf');
    expect(messaging).toContain('enable_key_rotation');
    expect(messaging.match(/kms_master_key_id/g)?.length).toBeGreaterThanOrEqual(3);
    expect(messaging).toContain('redrive_policy');
    expect(messaging).toContain('aws_sqs_queue_redrive_allow_policy');
  });

  it('uses SNS message-attribute filter policies for all required subjects', () => {
    const messaging = read('messaging.tf');
    expect(messaging).toContain('filter_policy_scope  = "MessageAttributes"');
    expect(messaging).toContain('logs.raw');
    expect(messaging).toContain('logs.normalized');
    expect(messaging).toContain('alerts.created');
  });

  it('defines separate least-privilege API and worker roles without wildcard allows', () => {
    const iam = read('iam.tf');
    expect(iam).toContain('resource "aws_iam_role" "api"');
    expect(iam).toContain('resource "aws_iam_role" "worker"');
    expect(iam).not.toMatch(/actions\s*=\s*\[\s*"\*"\s*\]/);
    expect(iam).not.toMatch(/resources\s*=\s*\[\s*"\*"\s*\]/);
  });

  it('keeps storage and database private and encrypted', () => {
    const storage = read('storage.tf');
    expect(storage).toContain('block_public_policy     = true');
    expect(storage).toContain('versioning_configuration { status = "Enabled" }');
    expect(storage).toContain('storage_encrypted');
    expect(storage).toContain('publicly_accessible');
    expect(storage).toMatch(/publicly_accessible\s*=\s*false/);
    expect(storage).toContain('aws_secretsmanager_secret');
  });

  it('adds private VPC endpoints, CloudTrail, CloudWatch alarms and WAF', () => {
    const network = read('network.tf');
    const observability = read('observability.tf');
    for (const service of ['sns', 'sqs', 'secretsmanager', 'logs', 'monitoring']) {
      expect(network).toContain(`"${service}"`);
    }
    expect(observability).toContain('resource "aws_cloudtrail"');
    expect(observability).toContain('resource "aws_cloudwatch_metric_alarm" "dlq_messages"');
    expect(observability).toContain('resource "aws_wafv2_web_acl"');
  });
});
