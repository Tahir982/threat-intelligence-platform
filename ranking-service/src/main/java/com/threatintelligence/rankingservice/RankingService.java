package com.threatintelligence.rankingservice;

import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.IOC;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

import java.util.Locale;

@Service
public class RankingService {

    private static final String INPUT_TOPIC = "validated-iocs";
    private static final String OUTPUT_TOPIC = "enriched-iocs";
    private final KafkaTemplate<String, EnrichedIOC> kafkaTemplate;

    public RankingService(KafkaTemplate<String, EnrichedIOC> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    @KafkaListener(topics = INPUT_TOPIC, groupId = "ranking-group")
    public void rankIOC(IOC ioc) {
        EnrichedIOC enrichedIOC = rank(ioc);
        kafkaTemplate.send(OUTPUT_TOPIC, enrichedIOC.getValue(), enrichedIOC);
    }

    public EnrichedIOC rank(IOC ioc) {
        int severityScore = calculateSeverityScore(ioc);
        String category = resolveCategory(ioc);
        String recommendation = buildRecommendation(severityScore, ioc);
        String explanation = buildExplanation(severityScore, ioc);
        return new EnrichedIOC(ioc, severityScore, category, recommendation, explanation);
    }

    public int calculateSeverityScore(IOC ioc) {
        int score = switch (ioc.getType()) {
            case "HASH_SHA256" -> 76;
            case "HASH_MD5" -> 70;
            case "URL" -> 66;
            case "IP" -> 58;
            case "DOMAIN" -> 50;
            default -> 35;
        };

        String evidence = ((ioc.getContext() == null ? "" : ioc.getContext()) + " " + (ioc.getTags() == null ? "" : ioc.getTags()))
                .toLowerCase(Locale.ROOT);

        if (evidence.contains("ransomware")) {
            score += 20;
        }
        if (evidence.contains("c2") || evidence.contains("command-and-control") || evidence.contains("command control")) {
            score += 15;
        }
        if (evidence.contains("phishing")) {
            score += 12;
        }
        if (evidence.contains("credential")) {
            score += 10;
        }
        if (evidence.contains("malware") || evidence.contains("exploit")) {
            score += 10;
        }

        if (ioc.getSource() != null && !ioc.getSource().isBlank() && !"manual".equalsIgnoreCase(ioc.getSource())) {
            score += 5;
        }

        score += Math.round((ioc.getConfidence() - 50) / 5.0f);
        return Math.max(0, Math.min(100, score));
    }

    private String resolveCategory(IOC ioc) {
        String evidence = ((ioc.getContext() == null ? "" : ioc.getContext()) + " " + (ioc.getTags() == null ? "" : ioc.getTags()))
                .toLowerCase(Locale.ROOT);

        if (evidence.contains("phishing") || evidence.contains("credential")) {
            return "Phishing / Credential Theft";
        }
        if (evidence.contains("ransomware")) {
            return "Ransomware";
        }
        if (evidence.contains("c2") || evidence.contains("command")) {
            return "Command and Control";
        }
        if (ioc.getType().startsWith("HASH")) {
            return "Malware Artifact";
        }
        return "Suspicious Infrastructure";
    }

    private String buildRecommendation(int score, IOC ioc) {
        if (score >= 85) {
            return "Create an immediate alert, block the indicator at perimeter controls, and open an incident ticket.";
        }
        if (score >= 70) {
            return "Block or monitor the indicator, search historical logs, and notify the SOC queue.";
        }
        if (score >= 45) {
            return "Add to watchlist and correlate with authentication, DNS, proxy, and endpoint telemetry.";
        }
        return "Retain for intelligence context and review if it appears with higher confidence sources.";
    }

    private String buildExplanation(int score, IOC ioc) {
        return "Score " + score
                + " from IOC type " + ioc.getType()
                + ", source " + ioc.getSource()
                + ", confidence " + ioc.getConfidence()
                + ", and contextual threat keywords.";
    }
}
