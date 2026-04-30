package lk.paymedia.pmss.eventbus.service;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSModule;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Set;

/**
 * Service responsible for routing security events to the appropriate Kafka topics
 * based on the originating PMSS module.
 */
@Service
public class EventRoutingService {

    private final String threatTopic;
    private final String authTopic;
    private final String attestationTopic;
    private final String behaviouralTopic;

    private static final Map<PMSSModule, String> MODULE_TOPIC_GROUP = Map.of(
            PMSSModule.APPSHIELD, "threat",
            PMSSModule.OVERLAYSHIELD, "threat",
            PMSSModule.RATSHIELD, "threat",
            PMSSModule.AUTHSHIELD, "auth",
            PMSSModule.DEVICESHIELD, "attestation",
            PMSSModule.CRYPTOSHIELD, "attestation",
            PMSSModule.BIOMETRICSHIELD, "behavioural"
    );

    private static final Set<PMSSModule> THREAT_MODULES = Set.of(
            PMSSModule.APPSHIELD,
            PMSSModule.OVERLAYSHIELD,
            PMSSModule.RATSHIELD
    );

    public EventRoutingService(
            @Value("${pmss.kafka.topics.threat:pmss.events.threat}") String threatTopic,
            @Value("${pmss.kafka.topics.auth:pmss.events.auth}") String authTopic,
            @Value("${pmss.kafka.topics.attestation:pmss.events.attestation}") String attestationTopic,
            @Value("${pmss.kafka.topics.behavioural:pmss.events.behavioural}") String behaviouralTopic
    ) {
        this.threatTopic = threatTopic;
        this.authTopic = authTopic;
        this.attestationTopic = attestationTopic;
        this.behaviouralTopic = behaviouralTopic;
    }

    /**
     * Determines the Kafka topic for a given security event based on its module.
     *
     * @param event the security event to route
     * @return the target Kafka topic name
     * @throws IllegalArgumentException if the module is not mapped to a topic
     */
    public String resolveTopicForEvent(SecurityEventDTO event) {
        return resolveTopicForModule(event.module());
    }

    /**
     * Determines the Kafka topic for a given PMSS module.
     *
     * @param module the PMSS module
     * @return the target Kafka topic name
     * @throws IllegalArgumentException if the module is not mapped to a topic
     */
    public String resolveTopicForModule(PMSSModule module) {
        String group = MODULE_TOPIC_GROUP.get(module);
        if (group == null) {
            throw new IllegalArgumentException("No topic mapping found for module: " + module);
        }

        return switch (group) {
            case "threat" -> threatTopic;
            case "auth" -> authTopic;
            case "attestation" -> attestationTopic;
            case "behavioural" -> behaviouralTopic;
            default -> throw new IllegalArgumentException("Unknown topic group: " + group);
        };
    }

    /**
     * Checks if an event is a threat event that needs immediate processing.
     */
    public boolean isThreatEvent(SecurityEventDTO event) {
        return THREAT_MODULES.contains(event.module());
    }
}
