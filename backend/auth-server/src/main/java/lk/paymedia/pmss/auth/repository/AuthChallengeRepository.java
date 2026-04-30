package lk.paymedia.pmss.auth.repository;

import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository for authentication challenge entities.
 */
@Repository
public interface AuthChallengeRepository extends JpaRepository<AuthChallengeEntity, UUID> {

    /**
     * Finds a challenge by its public challenge ID.
     */
    Optional<AuthChallengeEntity> findByChallengeId(String challengeId);

    /**
     * Finds a pending challenge by its challenge ID.
     */
    Optional<AuthChallengeEntity> findByChallengeIdAndStatus(
            String challengeId,
            AuthChallengeEntity.ChallengeStatus status
    );

    /**
     * Expires all pending challenges that have passed their expiry time.
     *
     * @param now the current timestamp
     * @return the number of challenges expired
     */
    @Modifying
    @Query("UPDATE AuthChallengeEntity c SET c.status = 'EXPIRED' " +
            "WHERE c.status = 'PENDING' AND c.expiresAt < :now")
    int expirePendingChallenges(@Param("now") Instant now);
}
