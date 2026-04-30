package lk.paymedia.pmss.config.repository;

import lk.paymedia.pmss.config.model.PolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for policy entities.
 */
@Repository
public interface PolicyRepository extends JpaRepository<PolicyEntity, UUID> {

    /**
     * Finds the currently active policy for a given application.
     */
    Optional<PolicyEntity> findByAppIdAndActiveTrue(String appId);

    /**
     * Finds a specific policy version for an application.
     */
    Optional<PolicyEntity> findByAppIdAndVersion(String appId, int version);

    /**
     * Returns all policy versions for an application, ordered by version descending.
     */
    List<PolicyEntity> findByAppIdOrderByVersionDesc(String appId);

    /**
     * Finds the latest version number for a given application.
     */
    @Query("SELECT COALESCE(MAX(p.version), 0) FROM PolicyEntity p WHERE p.appId = :appId")
    int findMaxVersionByAppId(@Param("appId") String appId);

    /**
     * Checks if an active policy exists for the given application.
     */
    boolean existsByAppIdAndActiveTrue(String appId);
}
