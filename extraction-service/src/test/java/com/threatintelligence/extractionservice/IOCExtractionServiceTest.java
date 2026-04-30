package com.threatintelligence.extractionservice;

import com.threatintelligence.models.IOC;
import com.threatintelligence.models.RawThreatReport;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertTrue;

class IOCExtractionServiceTest {
    private final IOCExtractionService extractionService = new IOCExtractionService();

    @Test
    void extractsCommonIndicatorTypesFromReportTextAndFields() {
        RawThreatReport report = new RawThreatReport();
        report.setSource("unit-test-feed");
        report.setTitle("Ransomware c2 report");
        report.setRawText("Observed 185.199.110.153, https://evil.example/login, and SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.");
        report.setIndicators(Map.of("md5", "44d88612fea8a8f36de82e1278abb02f"));

        List<IOC> iocs = extractionService.extractIOCs(report);
        Set<String> found = iocs.stream()
                .map(ioc -> ioc.getType() + ":" + ioc.getValue())
                .collect(Collectors.toSet());

        assertTrue(found.contains("IP:185.199.110.153"));
        assertTrue(found.contains("URL:https://evil.example/login"));
        assertTrue(found.contains("DOMAIN:evil.example"));
        assertTrue(found.contains("HASH_MD5:44d88612fea8a8f36de82e1278abb02f"));
        assertTrue(found.stream().anyMatch(value -> value.startsWith("HASH_SHA256:")));
    }
}
