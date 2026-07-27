import {
  GetTopicAttributesCommand,
  PublishCommand,
  type SNSClient
} from '@aws-sdk/client-sns';
import {
  ChangeMessageVisibilityCommand,
  DeleteMessageCommand,
  GetQueueAttributesCommand,
  ReceiveMessageCommand,
  type Message,
  type SQSClient
} from '@aws-sdk/client-sqs';
import { describe, expect, it, vi } from 'vitest';
import type { Logger } from '@siem/logger';
import { AwsBroker } from '../aws-broker.js';

const urls = {
  pipeline: 'http://sqs.local/000000000000/pipeline',
  liveLogs: 'http://sqs.local/000000000000/live-logs',
  liveAlerts: 'http://sqs.local/000000000000/live-alerts'
};

class MockSns {
  readonly commands: unknown[] = [];

  async send(command: unknown) {
    this.commands.push(command);
    if (command instanceof GetTopicAttributesCommand) return { Attributes: {} };
    if (command instanceof PublishCommand) return { MessageId: 'sns-message-1' };
    return {};
  }

  destroy() {}
}

class MockSqs {
  readonly commands: unknown[] = [];
  readonly batches: Message[][] = [];

  async send(command: unknown, options?: { abortSignal?: AbortSignal }) {
    this.commands.push(command);
    if (command instanceof GetQueueAttributesCommand) {
      return {
        Attributes: {
          QueueArn: 'arn:aws:sqs:ap-south-1:000000000000:test',
          ApproximateNumberOfMessages: '2',
          ApproximateNumberOfMessagesNotVisible: '1'
        }
      };
    }
    if (command instanceof ReceiveMessageCommand) {
      const batch = this.batches.shift();
      if (batch) return { Messages: batch };
      await delay(5, options?.abortSignal);
      return { Messages: [] };
    }
    return {};
  }

  destroy() {}
}

const logger = {
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn()
} as unknown as Logger;

function createBroker(sns = new MockSns(), sqs = new MockSqs()) {
  const broker = new AwsBroker({
    region: 'ap-south-1',
    endpoint: 'http://localhost:4566',
    logsTopicArn: 'arn:aws:sns:ap-south-1:000000000000:logs',
    eventsTopicArn: 'arn:aws:sns:ap-south-1:000000000000:events',
    pipelineQueueUrl: urls.pipeline,
    apiLiveLogQueueUrl: urls.liveLogs,
    apiLiveAlertQueueUrl: urls.liveAlerts,
    subjectPrefix: 'siem',
    waitTimeSeconds: 1,
    logger,
    snsClient: sns as unknown as SNSClient,
    sqsClient: sqs as unknown as SQSClient
  });
  return { broker, sns, sqs };
}

function rawMessage(
  id: string,
  subject: string,
  body: unknown,
  deliveryCount = 1,
  deduplicationId = id
): Message {
  return {
    MessageId: id,
    ReceiptHandle: `receipt-${id}-${deliveryCount}`,
    Body: typeof body === 'string' ? body : JSON.stringify(body),
    Attributes: { ApproximateReceiveCount: String(deliveryCount) },
    MessageAttributes: {
      subject: { DataType: 'String', StringValue: subject },
      deduplicationId: { DataType: 'String', StringValue: deduplicationId }
    }
  };
}

describe('AwsBroker', () => {
  it('publishes log and alert subjects to separate SNS topics with routing attributes', async () => {
    const { broker, sns } = createBroker();
    await broker.connect();

    await broker.publish('siem.logs.raw', { message: 'safe metadata only' }, { msgId: 'event-1' });
    await broker.publish('siem.alerts.created', { id: 'alert-1' }, { msgId: 'alert-1' });

    const publishes = sns.commands.filter((command): command is PublishCommand => command instanceof PublishCommand);
    expect(publishes.map((command) => command.input.TopicArn)).toEqual([
      'arn:aws:sns:ap-south-1:000000000000:logs',
      'arn:aws:sns:ap-south-1:000000000000:events'
    ]);
    expect(publishes[0]!.input.MessageAttributes?.subject?.StringValue).toBe('siem.logs.raw');
    expect(publishes[0]!.input.MessageAttributes?.deduplicationId?.StringValue).toBe('event-1');
    await broker.close();
  });

  it('long-polls SQS, maps delivery count, and deletes only after successful processing', async () => {
    const { broker, sqs } = createBroker();
    sqs.batches.push([rawMessage('m1', 'siem.logs.raw', { payload: 1 }, 2)]);
    const handler = vi.fn().mockResolvedValue(undefined);
    await broker.connect();
    await broker.subscribeDurable('raw', 'pipeline', 'siem.logs.raw', handler);

    await waitFor(() => sqs.commands.some((command) => command instanceof DeleteMessageCommand));
    expect(handler).toHaveBeenCalledWith({ payload: 1 }, { subject: 'siem.logs.raw', deliveryCount: 2 });
    expect(sqs.commands.some((command) => command instanceof ChangeMessageVisibilityCommand)).toBe(false);
    await broker.close();
  });

  it('leaves failed and malformed messages for retry so the queue redrive policy can move them to the DLQ', async () => {
    const { broker, sqs } = createBroker();
    sqs.batches.push([rawMessage('failed', 'siem.logs.raw', { payload: 1 }, 3)]);
    sqs.batches.push([rawMessage('malformed', 'siem.logs.raw', '{not-json', 1)]);
    const handler = vi.fn().mockRejectedValue(new Error('pipeline failed'));
    await broker.connect();
    await broker.subscribeDurable('raw', 'pipeline', 'siem.logs.raw', handler, {
      backoffBaseMs: 1000,
      maxBackoffMs: 10_000
    });

    await waitFor(
      () => sqs.commands.filter((command) => command instanceof ChangeMessageVisibilityCommand).length === 2
    );
    expect(sqs.commands.some((command) => command instanceof DeleteMessageCommand)).toBe(false);
    const visibility = sqs.commands.find(
      (command): command is ChangeMessageVisibilityCommand =>
        command instanceof ChangeMessageVisibilityCommand
    );
    expect(visibility?.input.VisibilityTimeout).toBe(4);
    await broker.close();
  });

  it('does not invoke the handler twice for a completed duplicate delivery', async () => {
    const { broker, sqs } = createBroker();
    sqs.batches.push([rawMessage('first', 'siem.logs.raw', { payload: 1 }, 1, 'stable-event')]);
    sqs.batches.push([rawMessage('duplicate', 'siem.logs.raw', { payload: 1 }, 2, 'stable-event')]);
    const handler = vi.fn().mockResolvedValue(undefined);
    await broker.connect();
    await broker.subscribeDurable('raw', 'pipeline', 'siem.logs.raw', handler);

    await waitFor(() => sqs.commands.filter((command) => command instanceof DeleteMessageCommand).length === 2);
    expect(handler).toHaveBeenCalledTimes(1);
    await broker.close();
  });

  it('reports queue backlog and stops outstanding long polls during graceful shutdown', async () => {
    const { broker, sqs } = createBroker();
    await broker.connect();
    expect(await broker.getBacklog()).toBe(9);
    await broker.subscribeDurable('raw', 'pipeline', 'siem.logs.raw', async () => {});
    await broker.close();
    expect(sqs.commands.some((command) => command instanceof ReceiveMessageCommand)).toBe(true);
    expect(await broker.isHealthy()).toBe(false);
  });
});

async function waitFor(predicate: () => boolean, timeoutMs = 1000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('Timed out waiting for broker operation');
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        const error = new Error('Aborted');
        error.name = 'AbortError';
        reject(error);
      },
      { once: true }
    );
  });
}
