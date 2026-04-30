package com.threatintelligence.extractionservice;

import com.threatintelligence.models.IOC;
import com.threatintelligence.models.RawThreatReport;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class KafkaConsumerService {

    private static final String INPUT_TOPIC = "raw-threat-data";
    private static final String OUTPUT_TOPIC = "extracted-iocs";
    private final IOCExtractionService extractionService;
    private final KafkaTemplate<String, IOC> kafkaTemplate;

    public KafkaConsumerService(IOCExtractionService extractionService, KafkaTemplate<String, IOC> kafkaTemplate) {
        this.extractionService = extractionService;
        this.kafkaTemplate = kafkaTemplate;
    }

    @KafkaListener(topics = INPUT_TOPIC, groupId = "extraction-group")
    public void consumeRawData(RawThreatReport rawData) {
        List<IOC> iocs = extractionService.extractIOCs(rawData);
        for (IOC ioc : iocs) {
            kafkaTemplate.send(OUTPUT_TOPIC, ioc.getValue(), ioc);
        }
    }
}
