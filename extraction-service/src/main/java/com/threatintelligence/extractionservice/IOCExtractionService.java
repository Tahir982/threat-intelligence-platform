package com.threatintelligence.extractionservice;

import com.threatintelligence.models.IOC;
import com.threatintelligence.models.RawThreatReport;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class IOCExtractionService {
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b");
    private static final Pattern URL_PATTERN = Pattern.compile("https?://[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHA256_PATTERN = Pattern.compile("\\b[a-fA-F0-9]{64}\\b");
    private static final Pattern MD5_PATTERN = Pattern.compile("\\b[a-fA-F0-9]{32}\\b");
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("\\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[A-Za-z]{2,63}\\b");

    public List<IOC> extractIOCs(RawThreatReport report) {
        report.prepareForSubmission();
        String evidence = report.collectEvidenceText();
        Map<String, IOC> extracted = new LinkedHashMap<>();

        collectMatches(extracted, IPV4_PATTERN, evidence, "IP", report);
        collectMatches(extracted, URL_PATTERN, evidence, "URL", report);
        collectMatches(extracted, SHA256_PATTERN, evidence, "HASH_SHA256", report);
        collectMatches(extracted, MD5_PATTERN, evidence, "HASH_MD5", report);
        collectMatches(extracted, DOMAIN_PATTERN, evidence, "DOMAIN", report);

        return new ArrayList<>(extracted.values());
    }

    private void collectMatches(Map<String, IOC> extracted, Pattern pattern, String evidence, String type, RawThreatReport report) {
        Matcher matcher = pattern.matcher(evidence);
        while (matcher.find()) {
            String value = cleanValue(matcher.group(), type);
            if (value.isBlank()) {
                continue;
            }

            String key = type + ":" + value.toLowerCase(Locale.ROOT);
            extracted.putIfAbsent(key, buildIOC(value, type, report));
        }
    }

    private IOC buildIOC(String value, String type, RawThreatReport report) {
        String tags = String.join(",", report.getTags());
        String context = report.getTitle() == null ? report.getDescription() : report.getTitle();
        int confidence = "manual".equalsIgnoreCase(report.getSource()) ? 70 : 80;

        return new IOC(
                value,
                type,
                report.getSource(),
                report.getObservedAt() == null ? LocalDateTime.now() : report.getObservedAt(),
                report.getReportId(),
                context,
                tags,
                confidence,
                "EXTRACTED"
        );
    }

    private String cleanValue(String value, String type) {
        String cleaned = value.trim();
        while (cleaned.endsWith(".") || cleaned.endsWith(",") || cleaned.endsWith(";") || cleaned.endsWith(")")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if ("DOMAIN".equals(type)) {
            return cleaned.toLowerCase(Locale.ROOT);
        }
        return cleaned;
    }
}
