package com.threatintelligence.databaseservice;

import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.ThreatEventLog;
import com.threatintelligence.databaseservice.repository.EnrichedIOCRepository;
import com.threatintelligence.databaseservice.repository.ThreatEventLogRepository;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
public class DatabaseConsumerService {

    private static final String INPUT_TOPIC = "enriched-iocs";
    private final EnrichedIOCRepository repository;
    private final ThreatEventLogRepository logRepository;

    public DatabaseConsumerService(EnrichedIOCRepository repository, ThreatEventLogRepository logRepository) {
        this.repository = repository;
        this.logRepository = logRepository;
    }

    @KafkaListener(topics = INPUT_TOPIC, groupId = "database-group")
    public void consumeAndSave(EnrichedIOC enrichedIOC) {
        saveOrUpdate(enrichedIOC);
    }

    public EnrichedIOC saveOrUpdate(EnrichedIOC incoming) {
        LocalDateTime now = LocalDateTime.now();
        if (incoming.getFirstSeen() == null) {
            incoming.setFirstSeen(incoming.getTimestamp() == null ? now : incoming.getTimestamp());
        }
        incoming.setLastSeen(now);
        incoming.setStatus("STORED");

        EnrichedIOC saved = repository.findByTypeAndValueIgnoreCase(incoming.getType(), incoming.getValue())
                .map(existing -> merge(existing, incoming, now))
                .orElseGet(() -> {
                    if (incoming.getOccurrenceCount() <= 0) {
                        incoming.setOccurrenceCount(1);
                    }
                    return repository.save(incoming);
                });

        logRepository.save(new ThreatEventLog(
                "IOC_STORED",
                "database-service",
                saved.getValue(),
                "Stored " + saved.getType() + " with score " + saved.getSeverityScore() + " and occurrence count " + saved.getOccurrenceCount()
        ));
        return saved;
    }

    private EnrichedIOC merge(EnrichedIOC existing, EnrichedIOC incoming, LocalDateTime now) {
        existing.setSeverityScore(Math.max(existing.getSeverityScore(), incoming.getSeverityScore()));
        existing.setSeverityLevel(EnrichedIOC.resolveSeverityLevel(existing.getSeverityScore()));
        existing.setThreatCategory(incoming.getThreatCategory());
        existing.setRecommendation(incoming.getRecommendation());
        existing.setScoreExplanation(incoming.getScoreExplanation());
        existing.setContext(incoming.getContext());
        existing.setTags(incoming.getTags());
        existing.setSource(incoming.getSource());
        existing.setRawReportId(incoming.getRawReportId());
        existing.setConfidence(Math.max(existing.getConfidence(), incoming.getConfidence()));
        existing.setStatus("STORED");
        existing.setLastSeen(now);
        existing.setOccurrenceCount(existing.getOccurrenceCount() + 1);
        return repository.save(existing);
    }
}
