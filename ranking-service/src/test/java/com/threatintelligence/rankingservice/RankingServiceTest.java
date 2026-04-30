package com.threatintelligence.rankingservice;

import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.IOC;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RankingServiceTest {
    private final RankingService rankingService = new RankingService(null);

    @Test
    void assignsHighScoreForCredentialPhishingC2Context() {
        IOC ioc = new IOC("bad-login.example", "DOMAIN", "manual-viva-demo", LocalDateTime.now());
        ioc.setContext("credential phishing command-and-control infrastructure");
        ioc.setTags("phishing,c2,credential-theft");
        ioc.setConfidence(90);

        EnrichedIOC enrichedIOC = rankingService.rank(ioc);

        assertTrue(enrichedIOC.getSeverityScore() >= 85);
        assertEquals("CRITICAL", enrichedIOC.getSeverityLevel());
        assertEquals("Phishing / Credential Theft", enrichedIOC.getThreatCategory());
    }
}
