package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.KillSwitchEntity;
import lk.paymedia.pmss.console.model.KillSwitchEntity.KillSwitchStatus;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KillSwitchRepository extends JpaRepository<KillSwitchEntity, UUID> {

    Optional<KillSwitchEntity> findByAppIdAndStatus(String appId, KillSwitchStatus status);

    List<KillSwitchEntity> findByAppIdOrderByCreatedAtDesc(String appId);

    List<KillSwitchEntity> findAllByOrderByCreatedAtDesc();

    List<KillSwitchEntity> findByStatusAndExpiresAtBefore(KillSwitchStatus status, Instant before);
}
