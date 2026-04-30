package com.threatintelligence.processingservice;

import com.threatintelligence.models.IOC;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ValidationServiceTest {
    private final ValidationService validationService = new ValidationService(null);

    @Test
    void acceptsPublicIpAndRejectsPrivateIp() {
        IOC publicIp = new IOC("185.199.110.153", "IP", "test", LocalDateTime.now());
        IOC privateIp = new IOC("192.168.1.10", "IP", "test", LocalDateTime.now());

        assertTrue(validationService.process(publicIp).isPresent());
        assertFalse(validationService.process(privateIp).isPresent());
    }

    @Test
    void validatesHashAndDomainFormats() {
        IOC domain = new IOC("Bad-Login.Example", "DOMAIN", "test", LocalDateTime.now());
        IOC badHash = new IOC("not-a-hash", "HASH_MD5", "test", LocalDateTime.now());

        assertTrue(validationService.process(domain).isPresent());
        assertFalse(validationService.process(badHash).isPresent());
    }
}
