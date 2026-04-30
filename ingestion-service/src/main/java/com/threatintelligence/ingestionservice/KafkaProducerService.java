package com.threatintelligence.ingestionservice;

import com.threatintelligence.models.RawThreatReport;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

@Service
public class KafkaProducerService {

    private static final String TOPIC = "raw-threat-data";
    private final KafkaTemplate<String, RawThreatReport> kafkaTemplate;

    public KafkaProducerService(KafkaTemplate<String, RawThreatReport> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    public void sendRawThreatData(RawThreatReport report) {
        report.prepareForSubmission();
        kafkaTemplate.send(TOPIC, report.getReportId(), report);
    }
}
