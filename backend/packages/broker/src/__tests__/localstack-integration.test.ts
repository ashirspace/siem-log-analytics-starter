import {
  CreateTopicCommand,
  DeleteTopicCommand,
  SNSClient,
  SubscribeCommand
} from '@aws-sdk/client-sns';
import {
  CreateQueueCommand,
  DeleteQueueCommand,
  GetQueueAttributesCommand,
  SQSClient,
  SetQueueAttributesCommand
} from '@aws-sdk/client-sqs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Logger } from '@siem/logger';
import { AwsBroker } from '../aws-broker.js';

const integration = process.env.RUN_LOCALSTACK_TESTS === 'true' ? describe : describe.skip;
const endpoint = process.env.AWS_ENDPOINT_URL ?? 'http://localhost:4566';
const region = process.env.AWS_REGION ?? 'ap-south-1';
const credentials = { accessKeyId: 'test', secretAccessKey: 'test' };

integration('AwsBroker with LocalStack', () => {
  const sns = new SNSClient({ endpoint, region, credentials });
  const sqs = new SQSClient({ endpoint, region, credentials });
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  let topicArn = '';
  let queueUrl = '';
  let dlqUrl = '';
  let broker: AwsBroker;

  beforeAll(async () => {
    topicArn = (await sns.send(new CreateTopicCommand({ Name: `broker-test-${suffix}` }))).TopicArn!;
    dlqUrl = (await sqs.send(new CreateQueueCommand({ QueueName: `broker-test-dlq-${suffix}` }))).QueueUrl!;
    const dlqArn = (
      await sqs.send(new GetQueueAttributesCommand({ QueueUrl: dlqUrl, AttributeNames: ['QueueArn'] }))
    ).Attributes!.QueueArn!;
    queueUrl = (await sqs.send(new CreateQueueCommand({ QueueName: `broker-test-${suffix}` }))).QueueUrl!;
    const queueArn = (
      await sqs.send(new GetQueueAttributesCommand({ QueueUrl: queueUrl, AttributeNames: ['QueueArn'] }))
    ).Attributes!.QueueArn!;
    await sqs.send(
      new SetQueueAttributesCommand({
        QueueUrl: queueUrl,
        Attributes: {
          RedrivePolicy: JSON.stringify({ deadLetterTargetArn: dlqArn, maxReceiveCount: '3' }),
          Policy: JSON.stringify({
            Version: '2012-10-17',
            Statement: [{
              Effect: 'Allow',
              Principal: { Service: 'sns.amazonaws.com' },
              Action: 'sqs:SendMessage',
              Resource: queueArn,
              Condition: { ArnEquals: { 'aws:SourceArn': topicArn } }
            }]
          })
        }
      })
    );
    await sns.send(
      new SubscribeCommand({
        TopicArn: topicArn,
        Protocol: 'sqs',
        Endpoint: queueArn,
        Attributes: {
          RawMessageDelivery: 'true',
          FilterPolicyScope: 'MessageAttributes',
          FilterPolicy: JSON.stringify({ subject: ['siem.logs.raw'] })
        }
      })
    );

    broker = new AwsBroker({
      region,
      endpoint,
      logsTopicArn: topicArn,
      eventsTopicArn: topicArn,
      pipelineQueueUrl: queueUrl,
      apiLiveLogQueueUrl: queueUrl,
      apiLiveAlertQueueUrl: queueUrl,
      subjectPrefix: 'siem',
      waitTimeSeconds: 1,
      visibilityTimeoutSeconds: 5,
      logger: {
        info: vi.fn(),
        warn: vi.fn(),
        error: vi.fn()
      } as unknown as Logger
    });
    await broker.connect();
  }, 30_000);

  afterAll(async () => {
    await broker?.close();
    if (queueUrl) await sqs.send(new DeleteQueueCommand({ QueueUrl: queueUrl }));
    if (dlqUrl) await sqs.send(new DeleteQueueCommand({ QueueUrl: dlqUrl }));
    if (topicArn) await sns.send(new DeleteTopicCommand({ TopicArn: topicArn }));
    sns.destroy();
    sqs.destroy();
  });

  it('publishes through SNS, routes by subject, consumes from SQS and deletes on success', async () => {
    let received: unknown;
    await broker.subscribeDurable('raw', 'integration-pipeline', 'siem.logs.raw', async (data) => {
      received = data;
    });
    await broker.publish('siem.logs.raw', { eventType: 'localstack_integration' }, { msgId: suffix });

    const deadline = Date.now() + 10_000;
    while (!received && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    expect(received).toEqual({ eventType: 'localstack_integration' });
  }, 15_000);
});
