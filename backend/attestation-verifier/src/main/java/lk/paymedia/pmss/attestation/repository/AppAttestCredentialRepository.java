package lk.paymedia.pmss.attestation.repository;

import lk.paymedia.pmss.attestation.model.AppAttestCredentialEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for Apple App Attest credential entities.
 */
@Repository
public interface AppAttestCredentialRepository extends JpaRepository<AppAttestCredentialEntity, UUID> {

    /**
     * Finds the App Attest credential for a device within a specific application.
     */
    Optional<AppAttestCredentialEntity> findByDeviceHashAndAppId(String deviceHash, String appId);

    /**
     * Finds the App Attest credential by its key ID.
     */
    Optional<AppAttestCredentialEntity> findByKeyId(String keyId);

    /**
     * Checks whether a credential already exists for a device and application.
     */
    boolean existsByDeviceHashAndAppId(String deviceHash, String appId);
}
