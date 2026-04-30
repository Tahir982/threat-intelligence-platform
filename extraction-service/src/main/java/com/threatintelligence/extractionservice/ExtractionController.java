package com.threatintelligence.extractionservice;

import com.threatintelligence.models.IOC;
import com.threatintelligence.models.RawThreatReport;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/extraction")
public class ExtractionController {
    private final IOCExtractionService extractionService;

    public ExtractionController(IOCExtractionService extractionService) {
        this.extractionService = extractionService;
    }

    @PostMapping
    public List<IOC> extract(@RequestBody RawThreatReport report) {
        return extractionService.extractIOCs(report);
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "extraction-service",
                "status", "UP",
                "consumes", "raw-threat-data",
                "publishes", "extracted-iocs"
        );
    }
}
