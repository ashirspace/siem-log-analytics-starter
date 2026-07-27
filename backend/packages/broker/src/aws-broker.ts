import {
  GetTopicAttributesCommand,
  PublishCommand,
  SNSClient,
  type MessageAttributeValue as SnsMessageAttributeValue
} from '@aws-sdk/client-sns';
import {
  ChangeMessageVisibilityCommand,
  DeleteMessageCommand,
  GetQueueAttributesCommand,
  ReceiveMessageCommand,
  SQSClient,
  type Message as SqsMessage
} from '@aws-sdk/client-sqs';
import type { Logger } from '@siem/logger';
import type {
  BrokerProvider,
  DurableConsumeOptions,
  MessageHandler,
  PublishOptions,
  StreamLimits
} from './types.js';
import { subjects } from './subjects.js';

const MAX_SQS_VISIBILITY_SECONDS = 43_200;

export interface AwsBrokerOptions {
  region: string;
  endpoint?: string;
  logsTopicArn: string;
  eventsTopicArn: string;
  pipelineQueueUrl: string;
  apiLiveLogQueueUrl: string;
  apiLiveAlertQueueUrl: string;
  subjectPrefix: string;
  logger: Logger;
  visibilityTimeoutSeconds?: number;
  waitTimeSeconds?: number;
  duplicateWindowMs?: number;
  snsClient?: SNSClient;
  sqsClient?: SQSClient;
}

interface DecodedMessage {
  data: unknown;
  subject: string;
  deduplicationId: string;
}

/**
 * AWS-native broker implementation. SNS handles publishing and attribute-based fan-out; SQS
 * provides durable long-polling consumers, visibility-timeout retries, and infrastructure-owned
 * DLQ redrive. The class never logs message bodies or credentials.
 */
export class AwsBroker implements BrokerProvider {
  private readonly sns: SNSClient;
  private readonly sqs: SQSClient;
  private readonly queueBySubject: Map<string, string>;
  private readonly abortControllers = new Set<AbortController>();
  private readonly consumers = new Map<string, Promise<void>>();
  private readonly inFlight = new Set<Promise<void>>();
  private readonly completedMessages = new Map<string, number>();
  private connected = false;
  private closing = false;

  constructor(private readonly options: AwsBrokerOptions) {
    const clientConfig = {
      region: options.region,
      ...(options.endpoint ? { endpoint: options.endpoint } : {})
    };
    this.sns = options.snsClient ?? new SNSClient(clientConfig);
    this.sqs = options.sqsClient ?? new SQSClient(clientConfig);
    const names = subjects(options.subjectPrefix);
    this.queueBySubject = new Map([
      [names.logsRaw, options.pipelineQueueUrl],
      [names.logsNormalized, options.apiLiveLogQueueUrl],
      [names.alertsCreated, options.apiLiveAlertQueueUrl]
    ]);
  }

  async connect(): Promise<void> {
    this.closing = false;
    await Promise.all([
      this.sns.send(new GetTopicAttributesCommand({ TopicArn: this.options.logsTopicArn })),
      this.sns.send(new GetTopicAttributesCommand({ TopicArn: this.options.eventsTopicArn })),
      ...this.queueUrls().map((QueueUrl) =>
        this.sqs.send(new GetQueueAttributesCommand({ QueueUrl, AttributeNames: ['QueueArn'] }))
      )
    ]);
    this.connected = true;
    this.options.logger.info(
      { region: this.options.region, localEndpoint: Boolean(this.options.endpoint) },
      'Connected to AWS SNS/SQS broker'
    );
  }

  async close(): Promise<void> {
    this.closing = true;
    this.connected = false;
    for (const controller of this.abortControllers) controller.abort();
    await Promise.allSettled([...this.consumers.values(), ...this.inFlight]);
    this.consumers.clear();
    this.abortControllers.clear();
    this.sns.destroy();
    this.sqs.destroy();
  }

  async ensureStream(_streamName: string, _subjectPatterns: string[], _limits?: StreamLimits): Promise<void> {
    if (!this.connected) throw new Error('Broker not connected');
    // SNS topics, SQS queues, subscriptions, encryption, retention and redrive policies are
    // intentionally provisioned by Terraform or the LocalStack initialization script.
  }

  async publish(subject: string, data: unknown, options?: PublishOptions): Promise<void> {
    if (!this.connected) throw new Error('Broker not connected');
    const TopicArn = subject.includes('.logs.') ? this.options.logsTopicArn : this.options.eventsTopicArn;
    const MessageAttributes: Record<string, SnsMessageAttributeValue> = {
      subject: { DataType: 'String', StringValue: subject }
    };
    if (options?.msgId) {
      MessageAttributes.deduplicationId = { DataType: 'String', StringValue: options.msgId };
    }
    await this.sns.send(
      new PublishCommand({
        TopicArn,
        Message: JSON.stringify(data),
        MessageAttributes
      })
    );
  }

  async subscribeDurable(
    _streamName: string,
    durableName: string,
    subject: string,
    handler: MessageHandler,
    options?: DurableConsumeOptions
  ): Promise<void> {
    if (!this.connected) throw new Error('Broker not connected');
    const queueUrl = this.queueBySubject.get(subject);
    if (!queueUrl) throw new Error(`No SQS queue configured for subject ${subject}`);
    const consumerKey = `${durableName}:${queueUrl}`;
    if (this.consumers.has(consumerKey)) return;

    const controller = new AbortController();
    this.abortControllers.add(controller);
    const consumer = this.pollQueue(queueUrl, subject, handler, options, controller)
      .catch((error) => {
        if (!this.closing) {
          this.connected = false;
          this.options.logger.error({ err: error, durableName, subject }, 'SQS consumer stopped unexpectedly');
        }
      })
      .finally(() => {
        this.abortControllers.delete(controller);
        this.consumers.delete(consumerKey);
      });
    this.consumers.set(consumerKey, consumer);
  }

  async isHealthy(): Promise<boolean> {
    if (!this.connected || this.closing) return false;
    try {
      await Promise.all([
        this.sns.send(new GetTopicAttributesCommand({ TopicArn: this.options.logsTopicArn })),
        this.sqs.send(
          new GetQueueAttributesCommand({
            QueueUrl: this.options.pipelineQueueUrl,
            AttributeNames: ['ApproximateNumberOfMessages']
          })
        )
      ]);
      return true;
    } catch (error) {
      this.options.logger.warn({ err: error }, 'AWS broker health check failed');
      return false;
    }
  }

  async getBacklog(): Promise<number | null> {
    if (!this.connected || this.closing) return null;
    const results = await Promise.all(
      this.queueUrls().map((QueueUrl) =>
        this.sqs.send(
          new GetQueueAttributesCommand({
            QueueUrl,
            AttributeNames: ['ApproximateNumberOfMessages', 'ApproximateNumberOfMessagesNotVisible']
          })
        )
      )
    );
    return results.reduce((total, result) => {
      const visible = Number(result.Attributes?.ApproximateNumberOfMessages ?? 0);
      const inFlight = Number(result.Attributes?.ApproximateNumberOfMessagesNotVisible ?? 0);
      return total + visible + inFlight;
    }, 0);
  }

  private async pollQueue(
    queueUrl: string,
    expectedSubject: string,
    handler: MessageHandler,
    options: DurableConsumeOptions | undefined,
    controller: AbortController
  ): Promise<void> {
    const concurrency = Math.max(1, options?.concurrency ?? 1);
    const consumerInFlight = new Set<Promise<void>>();
    while (!this.closing && !controller.signal.aborted) {
      try {
        const result = await this.sqs.send(
          new ReceiveMessageCommand({
            QueueUrl: queueUrl,
            MaxNumberOfMessages: Math.min(concurrency, 10),
            WaitTimeSeconds: this.options.waitTimeSeconds ?? 20,
            VisibilityTimeout: this.options.visibilityTimeoutSeconds ?? 30,
            MessageSystemAttributeNames: ['ApproximateReceiveCount'],
            MessageAttributeNames: ['All']
          }),
          { abortSignal: controller.signal }
        );
        for (const message of result.Messages ?? []) {
          const task = this.processMessage(queueUrl, expectedSubject, message, handler, options)
            .catch((error) => {
              this.options.logger.error(
                { err: error, messageId: message.MessageId, subject: expectedSubject },
                'Failed to apply SQS retry visibility'
              );
            })
            .finally(() => {
              consumerInFlight.delete(task);
              this.inFlight.delete(task);
            });
          consumerInFlight.add(task);
          this.inFlight.add(task);
          if (consumerInFlight.size >= concurrency) await Promise.race(consumerInFlight);
        }
      } catch (error) {
        if (controller.signal.aborted || this.closing || isAbortError(error)) break;
        this.options.logger.warn({ err: error, subject: expectedSubject }, 'SQS long poll failed; retrying');
        await wait(1000);
      }
    }
    await Promise.allSettled(consumerInFlight);
  }

  private async processMessage(
    queueUrl: string,
    expectedSubject: string,
    message: SqsMessage,
    handler: MessageHandler,
    options?: DurableConsumeOptions
  ): Promise<void> {
    if (!message.ReceiptHandle) {
      this.options.logger.warn({ messageId: message.MessageId, subject: expectedSubject }, 'SQS message has no receipt handle');
      return;
    }
    const deliveryCount = Math.max(1, Number(message.Attributes?.ApproximateReceiveCount ?? 1));
    try {
      const decoded = decodeMessage(message, expectedSubject);
      this.pruneCompletedMessages();
      if (!this.completedMessages.has(decoded.deduplicationId)) {
        await handler(decoded.data, { subject: decoded.subject, deliveryCount });
        this.completedMessages.set(decoded.deduplicationId, Date.now());
      }
      await this.sqs.send(new DeleteMessageCommand({ QueueUrl: queueUrl, ReceiptHandle: message.ReceiptHandle }));
    } catch (error) {
      const backoffBaseMs = options?.backoffBaseMs ?? 1000;
      const maxBackoffMs = options?.maxBackoffMs ?? 30_000;
      const delayMs = Math.min(backoffBaseMs * 2 ** Math.max(0, deliveryCount - 1), maxBackoffMs);
      const VisibilityTimeout = Math.min(MAX_SQS_VISIBILITY_SECONDS, Math.max(0, Math.ceil(delayMs / 1000)));
      this.options.logger.warn(
        { err: error, deliveryCount, messageId: message.MessageId, subject: expectedSubject },
        'SQS message processing failed; leaving message for retry and DLQ redrive'
      );
      await this.sqs.send(
        new ChangeMessageVisibilityCommand({
          QueueUrl: queueUrl,
          ReceiptHandle: message.ReceiptHandle,
          VisibilityTimeout
        })
      );
    }
  }

  private queueUrls(): string[] {
    return [
      this.options.pipelineQueueUrl,
      this.options.apiLiveLogQueueUrl,
      this.options.apiLiveAlertQueueUrl
    ];
  }

  private pruneCompletedMessages(): void {
    const cutoff = Date.now() - (this.options.duplicateWindowMs ?? 5 * 60 * 1000);
    for (const [id, completedAt] of this.completedMessages) {
      if (completedAt >= cutoff) break;
      this.completedMessages.delete(id);
    }
    while (this.completedMessages.size > 10_000) {
      const oldest = this.completedMessages.keys().next().value;
      if (typeof oldest !== 'string') break;
      this.completedMessages.delete(oldest);
    }
  }
}

function decodeMessage(message: SqsMessage, expectedSubject: string): DecodedMessage {
  if (!message.Body) throw new Error('SQS message body is empty');
  const outer = JSON.parse(message.Body) as unknown;
  let data = outer;
  let subject = message.MessageAttributes?.subject?.StringValue ?? expectedSubject;
  let deduplicationId =
    message.MessageAttributes?.deduplicationId?.StringValue ?? message.MessageId ?? '';

  if (isSnsEnvelope(outer)) {
    data = JSON.parse(outer.Message);
    subject =
      outer.MessageAttributes?.subject?.Value ??
      outer.MessageAttributes?.subject?.StringValue ??
      subject;
    deduplicationId =
      outer.MessageAttributes?.deduplicationId?.Value ??
      outer.MessageAttributes?.deduplicationId?.StringValue ??
      outer.MessageId ??
      deduplicationId;
  }
  if (!deduplicationId) throw new Error('SQS message has no stable identity');
  if (subject !== expectedSubject) {
    throw new Error(`SQS subject mismatch: expected ${expectedSubject}, received ${subject}`);
  }
  return { data, subject, deduplicationId };
}

function isSnsEnvelope(value: unknown): value is {
  Type?: string;
  Message: string;
  MessageId?: string;
  MessageAttributes?: Record<string, { Value?: string; StringValue?: string }>;
} {
  return Boolean(
    value &&
      typeof value === 'object' &&
      'Message' in value &&
      typeof (value as { Message?: unknown }).Message === 'string'
  );
}

function isAbortError(error: unknown): boolean {
  return Boolean(error && typeof error === 'object' && 'name' in error && error.name === 'AbortError');
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
