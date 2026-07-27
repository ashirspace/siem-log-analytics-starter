export interface PublishOptions {
  /** Stable event identity used by consumers to avoid reprocessing a completed delivery. */
  msgId?: string;
}

export interface StreamLimits {
  maxAgeSeconds: number;
  maxBytes: number;
}

export interface DurableConsumeOptions {
  /** Number of messages this process may handle concurrently. */
  concurrency?: number;
  /** Bounded retry count configured on the queue's SQS redrive policy. */
  maxDeliver?: number;
  /** Base delay for exponential backoff between redelivery attempts, in milliseconds. */
  backoffBaseMs?: number;
  /** Upper bound for exponential retry delay. */
  maxBackoffMs?: number;
  /** Flow-control cap for outstanding, unacknowledged deliveries. */
  maxAckPending?: number;
  /** Retained for provider compatibility; SQS queues are lifecycle-managed by infrastructure. */
  inactiveThresholdMs?: number;
  /** Retained for provider compatibility; queue retention is configured outside the process. */
  deliverPolicy?: 'all' | 'new';
}

export type MessageHandler = (data: unknown, meta: { subject: string; deliveryCount: number }) => Promise<void>;

/**
 * Broker abstraction that keeps SNS/SQS details out of parser, normalization, and detection
 * code.
 */
export interface BrokerProvider {
  connect(): Promise<void>;
  close(): Promise<void>;
  ensureStream(streamName: string, subjectPatterns: string[], limits?: StreamLimits): Promise<void>;
  publish(subject: string, data: unknown, options?: PublishOptions): Promise<void>;
  subscribeDurable(
    streamName: string,
    durableName: string,
    subject: string,
    handler: MessageHandler,
    options?: DurableConsumeOptions
  ): Promise<void>;
  isHealthy(): Promise<boolean>;
  getBacklog(): Promise<number | null>;
}
