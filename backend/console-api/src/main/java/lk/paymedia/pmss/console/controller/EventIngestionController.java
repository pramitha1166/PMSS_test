package lk.paymedia.pmss.console.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.console.model.ThreatEventEntity;
import lk.paymedia.pmss.console.repository.OrganizationRepository;
import lk.paymedia.pmss.console.repository.ThreatEventRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;

/**
 * Simple event ingestion endpoint for dev/testing.
 * In production, events arrive via Kafka from the event-bus service.
 */
// Explicit bean name avoids a collision with
// lk.paymedia.pmss.eventbus.controller.EventIngestionController when
// both modules live in the same monolith classpath.
@RestController("consoleEventIngestionController")
@RequestMapping("/api/v1/events")
public class EventIngestionController {

    private final ThreatEventRepository threatEventRepo;
    private final OrganizationRepository orgRepo;

    public EventIngestionController(ThreatEventRepository threatEventRepo,
                                    OrganizationRepository orgRepo) {
        this.threatEventRepo = threatEventRepo;
        this.orgRepo = orgRepo;
    }

    @PostMapping("/ingest")
    public ResponseEntity<?> ingest(@Valid @RequestBody SecurityEventDTO event) {
        // Resolve orgId from appId — in a real scenario the app_id maps to an org
        // For dev/testing we look up the first org or use a header; here we store with a placeholder
        // A production implementation would resolve via AppRepository
        var org = orgRepo.findAll().stream().findFirst();
        if (org.isEmpty()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", "No organization found. Create an organization first."));
        }

        ThreatEventEntity entity = ThreatEventEntity.builder()
                .orgId(org.get().getId())
                .appId(event.appId())
                .eventId(event.eventId().toString())
                .deviceHash(event.deviceHash())
                .sessionHash(event.sessionHash())
                .module(event.module().name())
                .threatClass(event.threatClass())
                .severity(event.severity().name())
                .actionTaken(event.actionTaken().name())
                .osPlatform(event.osPlatform())
                .osVersion(event.osVersion())
                .sdkVersion(event.sdkVersion())
                .riskScore(event.riskScore())
                .createdAt(event.timestamp() != null ? event.timestamp() : Instant.now())
                .build();

        threatEventRepo.save(entity);

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("status", "accepted", "event_id", event.eventId()));
    }
}
