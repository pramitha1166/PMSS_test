package lk.paymedia.pmss.auth.repository;

import lk.paymedia.pmss.auth.model.PushTokenEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for push notification token entities.
 */
@Repository
public interface PushTokenRepository extends JpaRepository<PushTokenEntity, UUID> {

    /**
     * Finds the push token for a specific user and device.
     */
    Optional<PushTokenEntity> findByUserIdAndDeviceId(String userId, String deviceId);

    /**
     * Finds all push tokens for a user (across all devices).
     */
    List<PushTokenEntity> findByUserId(String userId);

    /**
     * Checks whether a push token exists for a user.
     */
    boolean existsByUserId(String userId);
}
