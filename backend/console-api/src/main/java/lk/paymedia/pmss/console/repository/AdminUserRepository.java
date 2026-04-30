package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.AdminUserEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AdminUserRepository extends JpaRepository<AdminUserEntity, UUID> {
    Optional<AdminUserEntity> findByEmail(String email);
    List<AdminUserEntity> findByOrgId(UUID orgId);
    boolean existsByEmail(String email);
}
