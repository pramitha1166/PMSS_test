package lk.paymedia.pmss.attestation.repository;

import lk.paymedia.pmss.attestation.model.DeviceCheckStateEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for Apple DeviceCheck state entities.
 */
@Repository
public interface DeviceCheckStateRepository extends JpaRepository<DeviceCheckStateEntity, UUID> {

    /**
     * Finds the DeviceCheck state for a device within a specific application.
     */
    Optional<DeviceCheckStateEntity> findByDeviceHashAndAppId(String deviceHash, String appId);

    /**
     * Checks whether a state entry already exists for a device and application.
     */
    boolean existsByDeviceHashAndAppId(String deviceHash, String appId);
}
