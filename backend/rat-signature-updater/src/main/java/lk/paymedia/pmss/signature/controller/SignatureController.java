package lk.paymedia.pmss.signature.controller;

import lk.paymedia.pmss.signature.model.SignatureEntity;
import lk.paymedia.pmss.signature.service.SignatureService;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequiredArgsConstructor
public class SignatureController {

    private final SignatureService signatureService;

    /**
     * SDK endpoint - returns HMAC-signed RATSignaturePayload.
     */
    @GetMapping("/api/v1/signatures/{appId}")
    public ResponseEntity<Map<String, Object>> getSignatures(@PathVariable String appId) {
        return ResponseEntity.ok(signatureService.getSignaturesForApp(appId));
    }

    /**
     * Admin endpoint - add a signature for a specific app.
     */
    @PostMapping("/api/v1/admin/signatures/{appId}")
    public ResponseEntity<SignatureEntity> addSignature(
            @PathVariable String appId,
            @Valid @RequestBody SignatureRequest request) {
        SignatureEntity entity = signatureService.addSignature(
                appId, request.orgId(), request.familyName(),
                request.packagePatterns(), request.certHashes(),
                request.detectionVectors(), request.severity());
        return ResponseEntity.ok(entity);
    }

    /**
     * Admin endpoint - add a global signature (applies to ALL apps).
     */
    @PostMapping("/api/v1/admin/signatures/global")
    public ResponseEntity<SignatureEntity> addGlobalSignature(
            @Valid @RequestBody SignatureRequest request) {
        SignatureEntity entity = signatureService.addGlobalSignature(
                request.familyName(), request.packagePatterns(),
                request.certHashes(), request.detectionVectors(),
                request.severity());
        return ResponseEntity.ok(entity);
    }

    /**
     * Admin endpoint - soft-delete a signature.
     */
    @DeleteMapping("/api/v1/admin/signatures/{id}")
    public ResponseEntity<Void> removeSignature(@PathVariable UUID id) {
        signatureService.removeSignature(id);
        return ResponseEntity.noContent().build();
    }

    /**
     * Admin endpoint - list all active signatures.
     */
    @GetMapping("/api/v1/admin/signatures")
    public ResponseEntity<List<SignatureEntity>> listAll() {
        return ResponseEntity.ok(signatureService.listAllActive());
    }

    public record SignatureRequest(
            @JsonProperty("org_id") UUID orgId,
            @NotBlank @JsonProperty("family_name") String familyName,
            @NotEmpty @JsonProperty("package_patterns") List<String> packagePatterns,
            @JsonProperty("cert_hashes") List<String> certHashes,
            @JsonProperty("detection_vectors") List<String> detectionVectors,
            @JsonProperty("severity") String severity
    ) {}
}
