package lk.paymedia.pmss.signature.repository;

import lk.paymedia.pmss.signature.model.SignatureEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface SignatureRepository extends JpaRepository<SignatureEntity, UUID> {

    List<SignatureEntity> findByAppIdAndActiveTrue(String appId);

    List<SignatureEntity> findByOrgIdAndActiveTrue(UUID orgId);

    List<SignatureEntity> findByOrgIdIsNullAndActiveTrue();

    List<SignatureEntity> findByAppIdAndOrgIdAndActiveTrue(String appId, UUID orgId);

    List<SignatureEntity> findByActiveTrue();
}
