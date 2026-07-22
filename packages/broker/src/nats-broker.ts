import type { Logger } from '@siem/logger';
import {
  AckPolicy,
  connect,
  DeliverPolicy,
  type JetStreamClient,
  type JetStreamManager,
  type NatsConnection,
  RetentionPolicy,
  StorageType,
  StringCodec
} from 'nats';
import type { BrokerProvider, DurableConsumeOptions, MessageHandler, PublishOptions } from './types.js';

const codec = StringCodec();

export interface NatsBrokerOptions {
  url: string;
  user?: string;
  password?: string;
  logger: Logger;
  reconnectWaitMs: number;
  maxReconnectAttempts: number;
  duplicateWindowMs: number;
  maxBackoffMs: number;
}

/**
 * Default NATS JetStream implementation of BrokerProvider. Durable consumers use explicit ack
 * (AckPolicy.Explicit) with bounded redelivery. Domain consumers route invalid events to their
 * own dead-letter subject; exhausted transient deliveries are terminated and logged here.
 */
export class NatsBroker implements BrokerProvider {
  private connection?: NatsConnection;
  private jetstream?: JetStreamClient;
  private jsm?: JetStreamManager;

  constructor(private readonly options: NatsBrokerOptions) {}

  async connect(): Promise<void> {
    this.connection = await connect({
      servers: this.options.url,
      user: this.options.user,
      pass: this.options.password,
      reconnect: true,
      maxReconnectAttempts: this.options.maxReconnectAttempts,
      reconnectTimeWait: this.options.reconnectWaitMs
    });
    this.jetstream = this.connection.jetstream();
    this.jsm = await this.connection.jetstreamManager();

    this.connection.closed().then((err) => {
      if (err) this.options.logger.error({ err }, 'NATS connection closed with error');
    });

    this.options.logger.info({ url: this.options.url }, 'Connected to NATS JetStream');
  }

  async close(): Promise<void> {
    await this.connection?.drain();
  }

  async ensureStream(streamName: string, subjectPatterns: string[]): Promise<void> {
    if (!this.jsm) throw new Error('Broker not connected');
    try {
      await this.jsm.streams.info(streamName);
    } catch {
      await this.jsm.streams.add({
        name: streamName,
        subjects: subjectPatterns,
        retention: RetentionPolicy.Limits,
        storage: StorageType.File,
        duplicate_window: this.options.duplicateWindowMs * 1_000_000
      });
      this.options.logger.info({ streamName, subjectPatterns }, 'Created JetStream stream');
    }
  }

  async publish(subject: string, data: unknown, options?: PublishOptions): Promise<void> {
    if (!this.jetstream) throw new Error('Broker not connected');
    const payload = codec.encode(JSON.stringify(data));
    // Awaiting this call is what guarantees the caller only proceeds after JetStream has
    // durably persisted the message (spec §8: "acknowledge a log only after JetStream has
    // confirmed persistence").
    await this.jetstream.publish(subject, payload, options?.msgId ? { msgID: options.msgId } : undefined);
  }

  async subscribeDurable(
    streamName: string,
    durableName: string,
    subject: string,
    handler: MessageHandler,
    options?: DurableConsumeOptions
  ): Promise<void> {
    if (!this.jsm || !this.jetstream) throw new Error('Broker not connected');
    const maxDeliver = options?.maxDeliver ?? 5;
    const backoffBaseMs = options?.backoffBaseMs ?? 1000;

    try {
      await this.jsm.consumers.info(streamName, durableName);
    } catch {
      await this.jsm.consumers.add(streamName, {
        durable_name: durableName,
        ack_policy: AckPolicy.Explicit,
        deliver_policy: options?.deliverPolicy === 'new' ? DeliverPolicy.New : DeliverPolicy.All,
        max_deliver: maxDeliver,
        filter_subject: subject
      });
    }

    const consumer = await this.jetstream.consumers.get(streamName, durableName);
    const messages = await consumer.consume();

    (async () => {
      for await (const message of messages) {
        const deliveryCount = message.info.deliverySequence;
        try {
          const data = JSON.parse(codec.decode(message.data));
          await handler(data, { subject: message.subject, deliveryCount });
          message.ack();
        } catch (error) {
          this.options.logger.warn({ err: error, deliveryCount, subject: message.subject }, 'Message handler failed');
          if (deliveryCount >= maxDeliver) {
            message.term();
          } else {
            const delay = Math.min(backoffBaseMs * 2 ** (deliveryCount - 1), this.options.maxBackoffMs);
            message.nak(delay);
          }
        }
      }
    })();
  }

  async isHealthy(): Promise<boolean> {
    return Boolean(this.connection && !this.connection.isClosed());
  }
}
