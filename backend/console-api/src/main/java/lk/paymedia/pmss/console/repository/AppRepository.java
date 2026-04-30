package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.AppEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AppRepository extends JpaRepository<AppEntity, UUID> {
    List<AppEntity> findByOrgId(UUID orgId);
    Optional<AppEntity> findByOrgIdAndBundleIdAndPlatform(UUID orgId, String bundleId, AppEntity.Platform platform);
    boolean existsByOrgIdAndBundleIdAndPlatform(UUID orgId, String bundleId, AppEntity.Platform platform);
}
