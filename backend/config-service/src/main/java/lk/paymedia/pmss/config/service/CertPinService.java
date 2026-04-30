package lk.paymedia.pmss.config.service;

import lk.paymedia.pmss.common.exception.PMSSException;
import lk.paymedia.pmss.config.model.CertPinEntity;
import lk.paymedia.pmss.config.repository.CertPinRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

/**
 * Service for managing certificate pins used in SSL/TLS pinning by SDK clients.
 * Supports pin rotation with scheduled activation and expiry dates.
 */
@Service
public class CertPinService {

    private static final Logger log = LoggerFactory.getLogger(CertPinService.class);

    private final CertPinRepository certPinRepository;

    public CertPinService(CertPinRepository certPinRepository) {
        this.certPinRepository = certPinRepository;
    }

    /**
     * Returns the currently active certificate pins for an application.
     *
     * @param appId the application identifier
     * @return list of active certificate pins
     */
    @Cacheable(value = "cert-pins", key = "#appId")
    @Transactional(readOnly = true)
    public List<CertPinEntity> getCurrentPins(String appId) {
        log.debug("Fetching certificate pins for app: {}", appId);
        return certPinRepository.findByAppIdAndActiveTrue(appId);
    }

    /**
     * Rotates certificate pins for an application.
     * New pins are added with an activation date in the future,
     * allowing for graceful migration.
     *
     * @param appId        the application identifier
     * @param newPins      the new certificate pins to add
     * @param rotationDate when the new pins should become active
     */
    @CacheEvict(value = "cert-pins", key = "#appId")
    @Transactional
    public void rotatePins(String appId, List<CertPinEntity> newPins, Instant rotationDate) {
        log.info("Rotating certificate pins for app: {} (activation: {})", appId, rotationDate);

        if (newPins == null || newPins.isEmpty()) {
            throw new PMSSException("PMSS_INVALID_PINS", "At least one new pin must be provided");
        }

        if (rotationDate != null && rotationDate.isBefore(Instant.now())) {
            throw new PMSSException("PMSS_INVALID_ROTATION_DATE", "Rotation date must be in the future");
        }

        // Mark current primary (non-backup) pins for deactivation at rotation date
        List<CertPinEntity> currentPins = certPinRepository.findByAppIdAndActiveTrue(appId);
        for (CertPinEntity pin : currentPins) {
            if (!pin.isBackup()) {
                pin.setExpiryDate(rotationDate != null ? rotationDate : Instant.now());
                certPinRepository.save(pin);
            }
        }

        // Save the new pins
        for (CertPinEntity newPin : newPins) {
            newPin.setAppId(appId);
            newPin.setActivationDate(rotationDate);
            newPin.setActive(rotationDate == null); // Immediately active if no rotation date
            certPinRepository.save(newPin);
        }

        log.info("Pin rotation scheduled for app: {} ({} new pins)", appId, newPins.size());
    }

    /**
     * Activates pins that have reached their activation date
     * and deactivates pins that have expired.
     * Should be called periodically by a scheduler.
     *
     * @param appId the application identifier
     */
    @CacheEvict(value = "cert-pins", key = "#appId")
    @Transactional
    public void processScheduledRotations(String appId) {
        Instant now = Instant.now();

        // Activate pending pins
        List<CertPinEntity> pendingPins = certPinRepository
                .findByAppIdAndActivationDateBeforeAndActiveFalse(appId, now);
        for (CertPinEntity pin : pendingPins) {
            pin.setActive(true);
            certPinRepository.save(pin);
            log.info("Activated scheduled pin for app: {} (hostname: {})", appId, pin.getHostname());
        }

        // Deactivate expired pins
        List<CertPinEntity> expiredPins = certPinRepository
                .findByAppIdAndExpiryDateBeforeAndActiveTrue(appId, now);
        for (CertPinEntity pin : expiredPins) {
            pin.setActive(false);
            certPinRepository.save(pin);
            log.info("Deactivated expired pin for app: {} (hostname: {})", appId, pin.getHostname());
        }
    }
}
