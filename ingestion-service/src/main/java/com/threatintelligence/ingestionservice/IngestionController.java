package com.threatintelligence.ingestionservice;

import com.threatintelligence.models.RawThreatReport;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/threats")
public class IngestionController {
    private final KafkaProducerService producerService;

    public IngestionController(KafkaProducerService producerService) {
        this.producerService = producerService;
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> submitThreat(@RequestBody RawThreatReport report) {
        producerService.sendRawThreatData(report);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", "ACCEPTED");
        response.put("reportId", report.getReportId());
        response.put("topic", "raw-threat-data");
        response.put("message", "Threat report queued for extraction, processing, ranking, and storage.");
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @PostMapping("/sample")
    public ResponseEntity<Map<String, Object>> submitSampleThreat() {
        RawThreatReport sample = new RawThreatReport();
        sample.setSource("manual-viva-demo");
        sample.setTitle("Phishing campaign with command-and-control indicators");
        sample.setDescription("Analysts observed login lures redirecting users to bad-login.example and command traffic from 185.199.110.153.");
        sample.setRawText("Payload hash 44d88612fea8a8f36de82e1278abb02f contacted http://bad-login.example/c2 and 8.8.8.8 during sandbox execution.");
        sample.setSeverityHint("high");
        sample.setReporter("SOC analyst");
        sample.setTags(List.of("phishing", "c2", "credential-theft"));
        sample.setIndicators(Map.of(
                "ip", "185.199.110.153",
                "domain", "bad-login.example",
                "md5", "44d88612fea8a8f36de82e1278abb02f",
                "url", "http://bad-login.example/c2"
        ));
        return submitThreat(sample);
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "ingestion-service",
                "status", "UP",
                "publishesTo", "raw-threat-data"
        );
    }
}
