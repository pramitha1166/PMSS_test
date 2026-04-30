package lk.paymedia.pmss.common.events;

/**
 * Transport-agnostic event publisher.
 *
 * <p>Implementations route events to Kafka topics (for banks that already
 * run a Kafka cluster) or to a Postgres-backed outbox table (the default
 * for single-tenant installations where Kafka is overkill).
 *
 * <p>The publisher contract is deliberately minimal: the caller supplies
 * a logical topic name, a partition key (used for ordering / sharding),
 * and a POJO payload. Serialization is the implementation's responsibility.
 */
public interface EventPublisher {

    /**
     * Publishes a single event.
     *
     * @param topic        logical topic name (e.g. {@code pmss.events.threat})
     * @param partitionKey partition / ordering key (typically {@code appId})
     * @param payload      event payload; will be serialized to JSON
     */
    void publish(String topic, String partitionKey, Object payload);
}
