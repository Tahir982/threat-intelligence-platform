package com.threatintelligence.databaseservice.controller;

import com.threatintelligence.databaseservice.DatabaseConsumerService;
import com.threatintelligence.databaseservice.repository.EnrichedIOCRepository;
import com.threatintelligence.databaseservice.repository.ThreatEventLogRepository;
import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.ThreatEventLog;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/database")
public class DatabaseController {
    private final EnrichedIOCRepository repository;
    private final ThreatEventLogRepository logRepository;
    private final DatabaseConsumerService databaseConsumerService;

    public DatabaseController(
            EnrichedIOCRepository repository,
            ThreatEventLogRepository logRepository,
            DatabaseConsumerService databaseConsumerService
    ) {
        this.repository = repository;
        this.logRepository = logRepository;
        this.databaseConsumerService = databaseConsumerService;
    }

    @PostMapping("/threats")
    public EnrichedIOC storeThreat(@RequestBody EnrichedIOC enrichedIOC) {
        return databaseConsumerService.saveOrUpdate(enrichedIOC);
    }

    @GetMapping("/threats")
    public List<EnrichedIOC> getThreats(@RequestParam(defaultValue = "0") int minScore) {
        if (minScore > 0) {
            return repository.findBySeverityScoreGreaterThanEqualOrderBySeverityScoreDescLastSeenDesc(minScore);
        }
        return repository.findAllByOrderBySeverityScoreDescLastSeenDesc();
    }

    @GetMapping("/threats/top")
    public List<EnrichedIOC> getTopThreats() {
        return repository.findTop10ByOrderBySeverityScoreDescLastSeenDesc();
    }

    @GetMapping("/threats/{id}")
    public ResponseEntity<EnrichedIOC> getThreat(@PathVariable Long id) {
        return repository.findById(id)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @GetMapping("/logs")
    public List<ThreatEventLog> getRecentLogs() {
        return logRepository.findTop25ByOrderByCreatedAtDesc();
    }

    @GetMapping("/summary")
    public Map<String, Object> getSummary() {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalThreats", repository.count());
        summary.put("highOrCriticalThreats", repository.countBySeverityScoreGreaterThanEqual(70));
        summary.put("typeBreakdown", toBreakdown(repository.countByType()));
        summary.put("severityBreakdown", toBreakdown(repository.countBySeverityLevel()));
        return summary;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "database-service",
                "status", "UP",
                "consumes", "enriched-iocs",
                "persists", "threats, threat_logs"
        );
    }

    private Map<String, Long> toBreakdown(List<Object[]> rows) {
        Map<String, Long> breakdown = new LinkedHashMap<>();
        for (Object[] row : rows) {
            breakdown.put(String.valueOf(row[0]), (Long) row[1]);
        }
        return breakdown;
    }
}
