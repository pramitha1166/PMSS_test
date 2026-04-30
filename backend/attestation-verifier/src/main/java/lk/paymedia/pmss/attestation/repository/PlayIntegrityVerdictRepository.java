package lk.paymedia.pmss.attestation.repository;

import lk.paymedia.pmss.attestation.model.PlayIntegrityVerdictEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for Play Integrity verdict entities.
 */
@Repository
public interface PlayIntegrityVerdictRepository extends JpaRepository<PlayIntegrityVerdictEntity, UUID> {

    /**
     * Finds the most recent non-expired verdict for a device.
     */
    Optional<PlayIntegrityVerdictEntity> findFirstByDeviceHashAndExpiresAtAfterOrderByVerdictTimestampDesc(
            String deviceHash, Instant now);

    /**
     * Finds all verdicts for a device, ordered by timestamp descending.
     */
    List<PlayIntegrityVerdictEntity> findByDeviceHashOrderByVerdictTimestampDesc(String deviceHash);

    /**
     * Finds all verdicts for a device within a specific application.
     */
    List<PlayIntegrityVerdictEntity> findByDeviceHashAndAppIdOrderByVerdictTimestampDesc(
            String deviceHash, String appId);

    /**
     * Deletes expired verdicts for cleanup.
     */
    void deleteByExpiresAtBefore(Instant cutoff);
}
