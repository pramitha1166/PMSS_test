package lk.paymedia.pmss.attestation;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cache.annotation.EnableCaching;

/**
 * Main application class for the PMSS Attestation Verifier service.
 * Verifies Google Play Integrity tokens and Apple App Attest/DeviceCheck
 * attestation objects server-side.
 */
@SpringBootApplication
@EnableCaching
public class AttestationVerifierApplication {

    public static void main(String[] args) {
        SpringApplication.run(AttestationVerifierApplication.class, args);
    }
}
