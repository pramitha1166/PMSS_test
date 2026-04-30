package lk.paymedia.pmss.config.repository;

import lk.paymedia.pmss.config.model.CertPinEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Spring Data JPA repository for certificate pin entities.
 */
@Repository
public interface CertPinRepository extends JpaRepository<CertPinEntity, UUID> {

    /**
     * Finds all active certificate pins for a given application.
     */
    List<CertPinEntity> findByAppIdAndActiveTrue(String appId);

    /**
     * Finds all active certificate pins for a given application and hostname.
     */
    List<CertPinEntity> findByAppIdAndHostnameAndActiveTrue(String appId, String hostname);

    /**
     * Finds pins that are scheduled for activation before the given date.
     */
    List<CertPinEntity> findByAppIdAndActivationDateBeforeAndActiveFalse(String appId, Instant date);

    /**
     * Finds expired pins that should be deactivated.
     */
    List<CertPinEntity> findByAppIdAndExpiryDateBeforeAndActiveTrue(String appId, Instant date);
}
