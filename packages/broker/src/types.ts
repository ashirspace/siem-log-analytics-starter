export interface PublishOptions {
  /** Sets the Nats-Msg-Id header so JetStream can deduplicate retried publishes. */
  msgId?: string;
}

export interface DurableConsumeOptions {
  /** Bounded retry count before a message is routed to the dead-letter subject. */
  maxDeliver?: number;
  /** Base delay for exponential backoff between redelivery attempts, in milliseconds. */
  backoffBaseMs?: number;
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
  ensureStream(streamName: string, subjectPatterns: string[]): Promise<void>;
  publish(subject: string, data: unknown, options?: PublishOptions): Promise<void>;
  subscribeDurable(
    streamName: string,
    durableName: string,
    subject: string,
    handler: MessageHandler,
    options?: DurableConsumeOptions
  ): Promise<void>;
  isHealthy(): Promise<boolean>;
}
