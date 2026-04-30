package com.threatintelligence.queryanalyticsservice.repository;

import com.threatintelligence.models.EnrichedIOC;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AnalyticsThreatRepository extends JpaRepository<EnrichedIOC, Long> {
    List<EnrichedIOC> findAllByOrderBySeverityScoreDescLastSeenDesc();

    List<EnrichedIOC> findTop10ByOrderBySeverityScoreDescLastSeenDesc();

    List<EnrichedIOC> findBySeverityScoreGreaterThanEqualOrderBySeverityScoreDescLastSeenDesc(int severityScore);

    long countBySeverityScoreGreaterThanEqual(int severityScore);

    @Query("select e.type, count(e) from EnrichedIOC e group by e.type")
    List<Object[]> countByType();

    @Query("select e.severityLevel, count(e) from EnrichedIOC e group by e.severityLevel")
    List<Object[]> countBySeverityLevel();
}
