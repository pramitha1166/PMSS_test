package lk.paymedia.pmss.console.service;

import lk.paymedia.pmss.console.model.AuditLogEntity;
import lk.paymedia.pmss.console.repository.AuditLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * F16 — Unit/integration tests for {@link AuditLogService}: verifies hash-chain
 * construction (genesis, continuity), tamper detection via {@link
 * AuditLogService#verifyChain()}, and transactional-propagation enforcement.
 */
@SpringBootTest
@ActiveProfiles("test")
@Transactional
class AuditLogServiceTest {

    @Autowired
    private AuditLogService service;

    @Autowired
    private AuditLogRepository repo;

    /**
     * This is a {@code @SpringBootTest} whose ApplicationContext (and therefore
     * in-memory H2 DataSource) is cached and shared with other test classes.
     * Earlier suites may have committed audit rows outside this test's tx;
     * clearing the table up-front gives each test a clean chain. The delete
     * still runs inside the class-level {@code @Transactional} and so rolls
     * back on completion, leaving the shared DB untouched for later tests.
     */
    @BeforeEach
    void clearAuditLog() {
        repo.deleteAllInBatch();
    }

    // ---------------------------------------------------------------------
    // 1. Genesis record
    // ---------------------------------------------------------------------

    @Test
    void genesisRecordHasAllZeroPrevHashAndCorrectCurrHash() {
        AuditLogEntity first = service.record(
                "alice@example.com", "10.0.0.1",
                "killswitch.activate", "app_id:" + UUID.randomUUID(),
                Map.of("reason", "test"));

        assertThat(first.getPrevHash()).isEqualTo(AuditLogEntity.GENESIS_HASH);
        assertThat(first.getPrevHash()).isEqualTo("0".repeat(64));
        assertThat(first.getCurrHash())
                .isNotBlank()
                .hasSize(64)
                .matches("^[0-9a-f]{64}$");

        // Cross-check: verifyChain over a single genesis row must pass.
        assertThat(service.verifyChain()).isEmpty();
    }

    // ---------------------------------------------------------------------
    // 2. Chain continuity
    // ---------------------------------------------------------------------

    @Test
    void secondRecordLinksToFirstViaPrevHash() throws InterruptedException {
        AuditLogEntity first = service.record(
                "alice@example.com", "10.0.0.1",
                "policy.create", "policy:p-1",
                Map.of("version", 1));

        // Guarantee a distinct createdAt instant so findTopByOrderByCreatedAtDesc
        // deterministically returns the first row as the chain tail.
        Thread.sleep(5);

        AuditLogEntity second = service.record(
                "bob@example.com", "10.0.0.2",
                "policy.update", "policy:p-1",
                Map.of("version", 2));

        assertThat(second.getPrevHash()).isEqualTo(first.getCurrHash());
        assertThat(second.getCurrHash()).isNotEqualTo(first.getCurrHash());
        assertThat(service.verifyChain()).isEmpty();
    }

    // ---------------------------------------------------------------------
    // 3. Verify chain on a clean log
    // ---------------------------------------------------------------------

    @Test
    void verifyChainReportsNoBreakOnCleanChain() throws InterruptedException {
        for (int i = 0; i < 3; i++) {
            service.record("alice@example.com", "10.0.0.1",
                    "action." + i, "resource:r-" + i,
                    Map.of("i", i));
            Thread.sleep(5);
        }

        Optional<AuditLogService.ChainBreak> result = service.verifyChain();
        assertThat(result).isEmpty();
    }

    // ---------------------------------------------------------------------
    // 4. Verify chain on a tampered row
    // ---------------------------------------------------------------------

    @Test
    void verifyChainReportsFirstBreakWhenDetailsMutated() throws InterruptedException {
        service.record("alice@example.com", "10.0.0.1",
                "action.one", "resource:r-1", Map.of("x", 1));
        Thread.sleep(5);
        AuditLogEntity second = service.record("alice@example.com", "10.0.0.1",
                "action.two", "resource:r-2", Map.of("x", 2));
        Thread.sleep(5);
        service.record("alice@example.com", "10.0.0.1",
                "action.three", "resource:r-3", Map.of("x", 3));

        // Tamper with the second row's details in-place via the repo; curr_hash
        // is left unchanged so the chain should detect the mismatch.
        second.setDetails("{\"x\":999}");
        repo.saveAndFlush(second);

        Optional<AuditLogService.ChainBreak> result = service.verifyChain();
        assertThat(result).isPresent();
        AuditLogService.ChainBreak br = result.get();
        assertThat(br.entryId()).isEqualTo(second.getId());
        assertThat(br.reason()).isEqualTo("curr_hash mismatch");
    }

    // ---------------------------------------------------------------------
    // 5. Transactional propagation — MANDATORY rejects callers without a tx
    // ---------------------------------------------------------------------

    @Test
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    void recordThrowsWhenInvokedOutsideTransaction() {
        assertThatThrownBy(() -> service.record(
                "alice@example.com", "10.0.0.1",
                "policy.create", "policy:oops",
                Map.of("k", "v")))
                .isInstanceOf(IllegalTransactionStateException.class);

        // Nothing was persisted because the call never entered the service body.
        List<AuditLogEntity> all = repo.findAllByOrderByCreatedAtAsc();
        assertThat(all).isEmpty();
    }
}
