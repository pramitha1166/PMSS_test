package lk.paymedia.pmss.auth.repository;

import lk.paymedia.pmss.auth.model.FidoCredentialEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for FIDO2 credential entities.
 */
@Repository
public interface FidoCredentialRepository extends JpaRepository<FidoCredentialEntity, UUID> {

    /**
     * Finds all non-revoked FIDO credentials for a user.
     */
    List<FidoCredentialEntity> findByUserIdAndRevokedFalse(String userId);

    /**
     * Finds all FIDO credentials for a user (including revoked).
     */
    List<FidoCredentialEntity> findByUserId(String userId);

    /**
     * Finds a specific credential by its WebAuthn credential ID.
     */
    Optional<FidoCredentialEntity> findByCredentialId(byte[] credentialId);

    /**
     * Checks whether a credential ID is already registered.
     */
    boolean existsByCredentialId(byte[] credentialId);

    /**
     * Finds all non-revoked credentials for a user within a specific application.
     */
    List<FidoCredentialEntity> findByUserIdAndAppIdAndRevokedFalse(String userId, String appId);
}
