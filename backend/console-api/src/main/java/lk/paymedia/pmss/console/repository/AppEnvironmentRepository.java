package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.AppEnvironmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AppEnvironmentRepository extends JpaRepository<AppEnvironmentEntity, UUID> {
    List<AppEnvironmentEntity> findByAppId(UUID appId);
    Optional<AppEnvironmentEntity> findByAppIdAndEnvironment(UUID appId, AppEnvironmentEntity.Environment environment);
}
