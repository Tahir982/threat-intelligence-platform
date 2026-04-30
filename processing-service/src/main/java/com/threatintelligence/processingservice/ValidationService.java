package com.threatintelligence.processingservice;

import com.threatintelligence.models.IOC;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

@Service
public class ValidationService {

    private static final String INPUT_TOPIC = "extracted-iocs";
    private static final String OUTPUT_TOPIC = "validated-iocs";
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)$");
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[A-Za-z]{2,63}$");
    private static final Pattern MD5_PATTERN = Pattern.compile("^[a-fA-F0-9]{32}$");
    private static final Pattern SHA256_PATTERN = Pattern.compile("^[a-fA-F0-9]{64}$");
    private final KafkaTemplate<String, IOC> kafkaTemplate;

    public ValidationService(KafkaTemplate<String, IOC> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    @KafkaListener(topics = INPUT_TOPIC, groupId = "processing-group")
    public void validateIOC(IOC ioc) {
        process(ioc).ifPresent(validated -> kafkaTemplate.send(OUTPUT_TOPIC, validated.getValue(), validated));
    }

    public Optional<IOC> process(IOC ioc) {
        if (!isValid(ioc)) {
            return Optional.empty();
        }

        IOC normalized = normalize(ioc);
        normalized.setStatus("VALIDATED");
        normalized.setConfidence(Math.min(100, Math.max(20, normalized.getConfidence() + 10)));
        return Optional.of(normalized);
    }

    public boolean isValid(IOC ioc) {
        if (ioc == null || ioc.getValue() == null || ioc.getValue().isBlank() || ioc.getType() == null) {
            return false;
        }

        String value = ioc.getValue().trim();
        return switch (ioc.getType()) {
            case "IP" -> IPV4_PATTERN.matcher(value).matches() && !isPrivateOrLoopback(value);
            case "DOMAIN" -> DOMAIN_PATTERN.matcher(value).matches();
            case "URL" -> isValidUrl(value);
            case "HASH_MD5" -> MD5_PATTERN.matcher(value).matches();
            case "HASH_SHA256" -> SHA256_PATTERN.matcher(value).matches();
            default -> false;
        };
    }

    private IOC normalize(IOC ioc) {
        String value = ioc.getValue().trim();
        String type = ioc.getType().trim().toUpperCase(Locale.ROOT);
        if ("DOMAIN".equals(type)) {
            value = value.toLowerCase(Locale.ROOT);
        }
        if (type.startsWith("HASH_")) {
            value = value.toLowerCase(Locale.ROOT);
        }

        return new IOC(
                value,
                type,
                ioc.getSource(),
                ioc.getTimestamp(),
                ioc.getRawReportId(),
                ioc.getContext(),
                ioc.getTags(),
                ioc.getConfidence(),
                ioc.getStatus()
        );
    }

    private boolean isValidUrl(String value) {
        try {
            URI uri = new URI(value);
            return uri.getScheme() != null
                    && (uri.getScheme().equalsIgnoreCase("http") || uri.getScheme().equalsIgnoreCase("https"))
                    && uri.getHost() != null;
        } catch (URISyntaxException ex) {
            return false;
        }
    }

    private boolean isPrivateOrLoopback(String ip) {
        String[] parts = ip.split("\\.");
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        return first == 10
                || first == 127
                || (first == 172 && second >= 16 && second <= 31)
                || (first == 192 && second == 168)
                || (first == 169 && second == 254)
                || (first == 0);
    }
}
