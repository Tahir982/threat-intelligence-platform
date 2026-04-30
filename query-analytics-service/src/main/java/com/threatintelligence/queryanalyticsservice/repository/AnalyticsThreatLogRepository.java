package com.threatintelligence.queryanalyticsservice.repository;

import com.threatintelligence.models.ThreatEventLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AnalyticsThreatLogRepository extends JpaRepository<ThreatEventLog, Long> {
    List<ThreatEventLog> findTop25ByOrderByCreatedAtDesc();
}
