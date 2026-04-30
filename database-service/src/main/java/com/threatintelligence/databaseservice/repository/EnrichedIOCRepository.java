package com.threatintelligence.databaseservice.repository;

import com.threatintelligence.models.EnrichedIOC;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface EnrichedIOCRepository extends JpaRepository<EnrichedIOC, Long> {
    Optional<EnrichedIOC> findByTypeAndValueIgnoreCase(String type, String value);

    List<EnrichedIOC> findAllByOrderBySeverityScoreDescLastSeenDesc();

    List<EnrichedIOC> findTop10ByOrderBySeverityScoreDescLastSeenDesc();

    List<EnrichedIOC> findBySeverityScoreGreaterThanEqualOrderBySeverityScoreDescLastSeenDesc(int severityScore);

    long countBySeverityScoreGreaterThanEqual(int severityScore);

    @Query("select e.type, count(e) from EnrichedIOC e group by e.type")
    List<Object[]> countByType();

    @Query("select e.severityLevel, count(e) from EnrichedIOC e group by e.severityLevel")
    List<Object[]> countBySeverityLevel();
}
