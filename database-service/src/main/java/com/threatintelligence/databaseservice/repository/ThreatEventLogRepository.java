package com.threatintelligence.databaseservice.repository;

import com.threatintelligence.models.ThreatEventLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ThreatEventLogRepository extends JpaRepository<ThreatEventLog, Long> {
    List<ThreatEventLog> findTop25ByOrderByCreatedAtDesc();
}
