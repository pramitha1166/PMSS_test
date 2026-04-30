package lk.paymedia.pmss.signature.service;

import lk.paymedia.pmss.common.security.HmacValidator;
import lk.paymedia.pmss.signature.model.SignatureEntity;
import lk.paymedia.pmss.signature.repository.SignatureRepository;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Stream;

@Service
@RequiredArgsConstructor
@Slf4j
public class SignatureService {

    private final SignatureRepository signatureRepository;
    private final ObjectMapper objectMapper;

    @Value("${pmss.signature.hmac-key}")
    private String hmacKey;

    /**
     * Returns HMAC-signed RATSignaturePayload for the given app.
     * Merges global (orgId=null) + app-level signatures.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getSignaturesForApp(String appId) {
        List<SignatureEntity> globalSigs = signatureRepository.findByOrgIdIsNullAndActiveTrue();
        List<SignatureEntity> appSigs = signatureRepository.findByAppIdAndActiveTrue(appId);

        List<Map<String, Object>> signatures = Stream.concat(globalSigs.stream(), appSigs.stream())
                .map(this::toSignatureMap)
                .toList();

        int version = (int) signatureRepository.findByActiveTrue().stream().count();

        // Build the payload without hmac for signing
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", version);
        payload.put("signatures", signatures);

        // Compute HMAC over the signatures list JSON
        try {
            String signaturesJson = objectMapper.writeValueAsString(signatures);
            String hmac = HmacValidator.computeHmac(signaturesJson, hmacKey);
            payload.put("hmac_sha256", hmac);
        } catch (JsonProcessingException e) {
            log.error("Failed to serialize signatures for HMAC computation", e);
            payload.put("hmac_sha256", "");
        }

        return payload;
    }

    @Transactional
    public SignatureEntity addSignature(String appId, UUID orgId, String familyName,
                                        List<String> packagePatterns, List<String> certHashes,
                                        List<String> detectionVectors, String severity) {
        SignatureEntity entity = SignatureEntity.builder()
                .appId(appId)
                .orgId(orgId)
                .familyName(familyName)
                .packagePatterns(packagePatterns != null ? packagePatterns : Collections.emptyList())
                .certHashes(certHashes != null ? certHashes : Collections.emptyList())
                .detectionVectors(detectionVectors != null ? detectionVectors : Collections.emptyList())
                .severity(severity != null ? severity : "high")
                .active(true)
                .build();
        return signatureRepository.save(entity);
    }

    @Transactional
    public SignatureEntity addGlobalSignature(String familyName, List<String> packagePatterns,
                                              List<String> certHashes, List<String> detectionVectors,
                                              String severity) {
        SignatureEntity entity = SignatureEntity.builder()
                .appId("*")
                .orgId(null)
                .familyName(familyName)
                .packagePatterns(packagePatterns != null ? packagePatterns : Collections.emptyList())
                .certHashes(certHashes != null ? certHashes : Collections.emptyList())
                .detectionVectors(detectionVectors != null ? detectionVectors : Collections.emptyList())
                .severity(severity != null ? severity : "high")
                .active(true)
                .build();
        return signatureRepository.save(entity);
    }

    @Transactional
    public void removeSignature(UUID id) {
        signatureRepository.findById(id).ifPresent(entity -> {
            entity.setActive(false);
            signatureRepository.save(entity);
        });
    }

    @Transactional(readOnly = true)
    public List<SignatureEntity> listAllActive() {
        return signatureRepository.findByActiveTrue();
    }

    private Map<String, Object> toSignatureMap(SignatureEntity entity) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("family_name", entity.getFamilyName());
        map.put("package_patterns", entity.getPackagePatterns());
        map.put("cert_hashes", entity.getCertHashes());
        map.put("detection_vectors", entity.getDetectionVectors());
        map.put("severity", entity.getSeverity());
        return map;
    }
}
