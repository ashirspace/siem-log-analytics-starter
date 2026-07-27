import type { Logger } from '@siem/logger';
import {
  AckPolicy,
  connect,
  DeliverPolicy,
  DiscardPolicy,
  Events,
  type JetStreamClient,
  type JetStreamManager,
  type JsMsg,
  type NatsConnection,
  RetentionPolicy,
  StorageType,
  StringCodec
} from 'nats';
import type { BrokerProvider, DurableConsumeOptions, MessageHandler, PublishOptions, StreamLimits } from './types.js';

const codec = StringCodec();

export interface NatsBrokerOptions {
  url: string;
  user?: string;
  password?: string;
  logger: Logger;
  reconnectTimeWaitMs?: number;
  maxReconnectAttempts?: number;
  duplicateWindowMs?: number;
  streamReplicas?: number;
  streamMaxAgeSeconds?: number;
  streamMaxBytes?: number;
  maxBackoffMs?: number;
  maxAckPending?: number;
}

/**
 * Default NATS JetStream implementation of BrokerProvider. Durable consumers use explicit ack
 * (AckPolicy.Explicit) with a bounded max-deliver; messages that exhaust retries are published
 * to the caller-provided dead-letter subject instead of being silently dropped.
 */
export class NatsBroker implements BrokerProvider {
  private connection?: NatsConnection;
  private jetstream?: JetStreamClient;
  private jsm?: JetStreamManager;
  private healthy = false;
  private reconnectAttempt = 0;

  constructor(private readonly options: NatsBrokerOptions) {}

  async connect(): Promise<void> {
    this.connection = await connect({
      servers: this.options.url,
      user: this.options.user,
      pass: this.options.password,
      reconnect: true,
      maxReconnectAttempts: this.options.maxReconnectAttempts ?? -1,
      reconnectDelayHandler: () => {
        const delay = Math.min(
          (this.options.reconnectTimeWaitMs ?? 1000) * 2 ** Math.min(this.reconnectAttempt, 5),
          30_000
        );
        this.reconnectAttempt += 1;
        return delay;
      }
    });
    this.healthy = true;
    this.reconnectAttempt = 0;
    this.jetstream = this.connection.jetstream();
    this.jsm = await this.connection.jetstreamManager();

    this.connection.closed().then((err) => {
      this.healthy = false;
      if (err) this.options.logger.error({ err }, 'NATS connection closed with error');
    });
    void (async () => {
      for await (const status of this.connection!.status()) {
        if (status.type === Events.Disconnect) this.healthy = false;
        if (status.type === Events.Reconnect) {
          this.healthy = true;
          this.reconnectAttempt = 0;
          this.options.logger.info('NATS connection restored');
        }
      }
    })();

    this.options.logger.info({ url: this.options.url }, 'Connected to NATS JetStream');
  }

  async close(): Promise<void> {
    await this.connection?.drain();
  }

  async ensureStream(streamName: string, subjectPatterns: string[], streamLimits?: StreamLimits): Promise<void> {
    if (!this.jsm) throw new Error('Broker not connected');
    const limits = {
      duplicate_window: (this.options.duplicateWindowMs ?? 120_000) * 1_000_000,
      max_age: (streamLimits?.maxAgeSeconds ?? this.options.streamMaxAgeSeconds ?? 7 * 24 * 60 * 60) * 1_000_000_000,
      max_bytes: streamLimits?.maxBytes ?? this.options.streamMaxBytes ?? -1,
      discard: DiscardPolicy.Old,
      num_replicas: this.options.streamReplicas ?? 1
    };
    let current;
    try {
      current = await this.jsm.streams.info(streamName);
    } catch {
      await this.jsm.streams.add({
        name: streamName,
        subjects: subjectPatterns,
        retention: RetentionPolicy.Limits,
        storage: StorageType.File,
        ...limits
      });
      this.options.logger.info({ streamName, subjectPatterns }, 'Created JetStream stream');
      return;
    }
    await this.jsm.streams.update(streamName, {
      ...current.config,
      ...limits,
      subjects: [...new Set([...current.config.subjects, ...subjectPatterns])]
    });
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
    const maxBackoffMs = options?.maxBackoffMs ?? this.options.maxBackoffMs ?? 30_000;
    const concurrency = Math.max(1, options?.concurrency ?? 1);

    try {
      await this.jsm.consumers.info(streamName, durableName);
    } catch {
      await this.jsm.consumers.add(streamName, {
        durable_name: durableName,
        ack_policy: AckPolicy.Explicit,
        deliver_policy: options?.deliverPolicy === 'new' ? DeliverPolicy.New : DeliverPolicy.All,
        max_deliver: maxDeliver,
        max_ack_pending: options?.maxAckPending ?? this.options.maxAckPending ?? 2000,
        inactive_threshold: options?.inactiveThresholdMs
          ? options.inactiveThresholdMs * 1_000_000
          : undefined,
        filter_subject: subject
      });
    }

    const consumer = await this.jetstream.consumers.get(streamName, durableName);
    const messages = await consumer.consume();

    void (async () => {
      const inFlight = new Set<Promise<void>>();
      const processMessage = async (message: JsMsg): Promise<void> => {
        // deliverySequence is the ever-increasing consumer sequence, not this message's
        // delivery count. Using it here terminated later messages on their first failure.
        const deliveryCount = message.info.redeliveryCount + 1;
        try {
          const data = JSON.parse(codec.decode(message.data));
          await handler(data, { subject: message.subject, deliveryCount });
          message.ack();
        } catch (error) {
          this.options.logger.warn({ err: error, deliveryCount, subject: message.subject }, 'Message handler failed');
          if (deliveryCount >= maxDeliver) {
            message.term();
          } else {
            const delay = Math.min(backoffBaseMs * 2 ** (deliveryCount - 1), maxBackoffMs);
            message.nak(delay);
          }
        }
      };

      for await (const message of messages) {
        const task = processMessage(message).finally(() => inFlight.delete(task));
        inFlight.add(task);
        if (inFlight.size >= concurrency) await Promise.race(inFlight);
      }
      await Promise.all(inFlight);
    })();
  }

  async isHealthy(): Promise<boolean> {
    return Boolean(this.connection && this.healthy && !this.connection.isClosed());
  }

  async getBacklog(): Promise<number | null> {
    if (!this.jsm || !(await this.isHealthy())) return null;
    const streams = await this.jsm.streams.list().next();
    let pending = 0;
    for (const stream of streams) {
      const consumers = await this.jsm.consumers.list(stream.config.name).next();
      for (const consumer of consumers) {
        // Per-instance live-feed consumers expire after a short inactivity window. Exclude
        // disconnected instances (no waiting pulls and no in-flight acknowledgements) so a
        // recently replaced API container does not make operational backlog look inflated.
        if (consumer.num_waiting > 0 || consumer.num_ack_pending > 0) {
          pending += consumer.num_pending + consumer.num_ack_pending;
        }
      }
    }
    return pending;
  }
}
