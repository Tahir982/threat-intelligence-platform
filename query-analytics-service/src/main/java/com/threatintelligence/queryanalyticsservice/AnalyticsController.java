package com.threatintelligence.queryanalyticsservice;

import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.ThreatEventLog;
import com.threatintelligence.queryanalyticsservice.repository.AnalyticsThreatRepository;
import com.threatintelligence.queryanalyticsservice.repository.AnalyticsThreatLogRepository;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/analytics")
public class AnalyticsController {
    private final AnalyticsThreatRepository threatRepository;
    private final AnalyticsThreatLogRepository logRepository;

    public AnalyticsController(AnalyticsThreatRepository threatRepository, AnalyticsThreatLogRepository logRepository) {
        this.threatRepository = threatRepository;
        this.logRepository = logRepository;
    }

    @GetMapping("/iocs")
    public List<EnrichedIOC> getAllIOCs(@RequestParam(defaultValue = "0") int minScore) {
        if (minScore > 0) {
            return threatRepository.findBySeverityScoreGreaterThanEqualOrderBySeverityScoreDescLastSeenDesc(minScore);
        }
        return threatRepository.findAllByOrderBySeverityScoreDescLastSeenDesc();
    }

    @GetMapping("/ranked-threats")
    public List<EnrichedIOC> getRankedThreats() {
        return threatRepository.findTop10ByOrderBySeverityScoreDescLastSeenDesc();
    }

    @GetMapping("/alerts")
    public List<EnrichedIOC> getAlerts(@RequestParam(defaultValue = "70") int minScore) {
        return threatRepository.findBySeverityScoreGreaterThanEqualOrderBySeverityScoreDescLastSeenDesc(minScore);
    }

    @GetMapping("/logs")
    public List<ThreatEventLog> getLogs() {
        return logRepository.findTop25ByOrderByCreatedAtDesc();
    }

    @GetMapping("/summary")
    public Map<String, Object> getSummary() {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalThreats", threatRepository.count());
        summary.put("highOrCriticalThreats", threatRepository.countBySeverityScoreGreaterThanEqual(70));
        summary.put("criticalThreats", threatRepository.countBySeverityScoreGreaterThanEqual(85));
        summary.put("typeBreakdown", toBreakdown(threatRepository.countByType()));
        summary.put("severityBreakdown", toBreakdown(threatRepository.countBySeverityLevel()));
        return summary;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "query-analytics-service",
                "status", "UP",
                "dashboard", "/",
                "reads", "threats, threat_logs"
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
