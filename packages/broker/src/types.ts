export interface PublishOptions {
  /** Sets the Nats-Msg-Id header so JetStream can deduplicate retried publishes. */
  msgId?: string;
}

export interface StreamLimits {
  maxAgeSeconds: number;
  maxBytes: number;
}

export interface DurableConsumeOptions {
  /** Number of messages this process may handle concurrently. */
  concurrency?: number;
  /** Bounded retry count before a message is routed to the dead-letter subject. */
  maxDeliver?: number;
  /** Base delay for exponential backoff between redelivery attempts, in milliseconds. */
  backoffBaseMs?: number;
  /** Upper bound for exponential retry delay. */
  maxBackoffMs?: number;
  /** Flow-control cap for outstanding, unacknowledged deliveries. */
  maxAckPending?: number;
  /** Delete an idle consumer after this period; useful for per-instance live-tail consumers. */
  inactiveThresholdMs?: number;
  /**
   * Only applies the first time this durable consumer is created — NATS fixes a consumer's
   * starting position at creation time. 'all' (the default) replays every retained message on
   * the stream, correct for a processing consumer that must not miss anything. 'new' starts
   * from the moment of subscription, for a live-tail consumer (e.g. pushing to a dashboard over
   * WebSocket) that must not replay a stream's entire history on every process restart.
   */
  deliverPolicy?: 'all' | 'new';
}

export type MessageHandler = (data: unknown, meta: { subject: string; deliveryCount: number }) => Promise<void>;

/**
 * Broker abstraction so a Redpanda/Kafka adapter can be added later (spec §8: "Create a
 * broker interface that can later support Redpanda or Kafka without changing domain logic")
 * without touching any parser/normalizer/detection code that only depends on this interface.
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
