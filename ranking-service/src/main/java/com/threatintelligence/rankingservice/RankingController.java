package com.threatintelligence.rankingservice;

import com.threatintelligence.models.EnrichedIOC;
import com.threatintelligence.models.IOC;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
@RequestMapping("/api/ranking")
public class RankingController {
    private final RankingService rankingService;

    public RankingController(RankingService rankingService) {
        this.rankingService = rankingService;
    }

    @PostMapping
    public EnrichedIOC rank(@RequestBody IOC ioc) {
        return rankingService.rank(ioc);
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of(
                "service", "ranking-service",
                "status", "UP",
                "consumes", "validated-iocs",
                "publishes", "enriched-iocs"
        );
    }
}
