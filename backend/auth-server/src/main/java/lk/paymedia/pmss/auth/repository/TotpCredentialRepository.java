package lk.paymedia.pmss.auth.repository;

import lk.paymedia.pmss.auth.model.TotpCredentialEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for TOTP credential entities.
 */
@Repository
public interface TotpCredentialRepository extends JpaRepository<TotpCredentialEntity, UUID> {

    /**
     * Finds the active TOTP credential for a user within a specific application.
     */
    Optional<TotpCredentialEntity> findByUserIdAndAppIdAndEnabledTrue(String userId, String appId);

    /**
     * Finds a TOTP credential for a user within a specific application (regardless of enabled state).
     */
    Optional<TotpCredentialEntity> findByUserIdAndAppId(String userId, String appId);

    /**
     * Checks whether a TOTP credential exists for a user.
     */
    boolean existsByUserIdAndAppIdAndEnabledTrue(String userId, String appId);
}
