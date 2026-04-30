package com.threatintelligence.processingservice;

import com.threatintelligence.models.IOC;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/processing")
public class ProcessingController {
    private final ValidationService validationService;

    public ProcessingController(ValidationService validationService) {
        this.validationService = validationService;
    }

    @PostMapping
    public ResponseEntity<?> validate(@RequestBody IOC ioc) {
        return validationService.process(ioc)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.badRequest().body(Map.of(
                        "status", "REJECTED",
                        "reason", "IOC failed format validation or is not actionable for threat intelligence."
                )));
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "processing-service",
                "status", "UP",
                "consumes", "extracted-iocs",
                "publishes", "validated-iocs"
        );
    }
}
