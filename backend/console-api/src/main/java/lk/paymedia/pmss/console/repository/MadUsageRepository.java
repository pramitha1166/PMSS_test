package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.MadUsageEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MadUsageRepository extends JpaRepository<MadUsageEntity, UUID> {
    Optional<MadUsageEntity> findByOrgIdAndMonth(UUID orgId, LocalDate month);
    List<MadUsageEntity> findByOrgIdOrderByMonthDesc(UUID orgId);
}
