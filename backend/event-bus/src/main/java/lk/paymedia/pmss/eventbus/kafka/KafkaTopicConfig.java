package lk.paymedia.pmss.eventbus.kafka;

import org.apache.kafka.clients.admin.NewTopic;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.config.TopicBuilder;

/**
 * Kafka topic configuration for PMSS event topics.
 * Creates all required topics with proper partitioning and replication settings.
 * Only active when {@code pmss.events.transport=kafka}.
 */
@Configuration
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "kafka")
public class KafkaTopicConfig {

    @Value("${pmss.kafka.topics.threat:pmss.events.threat}")
    private String threatTopic;

    @Value("${pmss.kafka.topics.auth:pmss.events.auth}")
    private String authTopic;

    @Value("${pmss.kafka.topics.attestation:pmss.events.attestation}")
    private String attestationTopic;

    @Value("${pmss.kafka.topics.behavioural:pmss.events.behavioural}")
    private String behaviouralTopic;

    @Value("${pmss.kafka.partitions:6}")
    private int partitions;

    @Value("${pmss.kafka.replication-factor:1}")
    private int replicationFactor;

    /**
     * Threat events topic for AppShield, OverlayShield, and RATShield events.
     */
    @Bean
    public NewTopic threatEventsTopic() {
        return TopicBuilder.name(threatTopic)
                .partitions(partitions)
                .replicas(replicationFactor)
                .config("retention.ms", String.valueOf(7 * 24 * 60 * 60 * 1000L)) // 7 days
                .config("cleanup.policy", "delete")
                .build();
    }

    /**
     * Auth events topic for AuthShield events.
     */
    @Bean
    public NewTopic authEventsTopic() {
        return TopicBuilder.name(authTopic)
                .partitions(partitions)
                .replicas(replicationFactor)
                .config("retention.ms", String.valueOf(30 * 24 * 60 * 60 * 1000L)) // 30 days
                .config("cleanup.policy", "delete")
                .build();
    }

    /**
     * Attestation events topic for DeviceShield events.
     */
    @Bean
    public NewTopic attestationEventsTopic() {
        return TopicBuilder.name(attestationTopic)
                .partitions(partitions)
                .replicas(replicationFactor)
                .config("retention.ms", String.valueOf(14 * 24 * 60 * 60 * 1000L)) // 14 days
                .config("cleanup.policy", "delete")
                .build();
    }

    /**
     * Behavioural events topic for BiometricShield events.
     */
    @Bean
    public NewTopic behaviouralEventsTopic() {
        return TopicBuilder.name(behaviouralTopic)
                .partitions(partitions)
                .replicas(replicationFactor)
                .config("retention.ms", String.valueOf(14 * 24 * 60 * 60 * 1000L)) // 14 days
                .config("cleanup.policy", "delete")
                .build();
    }
}
