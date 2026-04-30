package com.threatintelligence.queryanalyticsservice;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication
@EntityScan("com.threatintelligence.models")
@EnableJpaRepositories("com.threatintelligence.queryanalyticsservice.repository")
public class QueryAnalyticsServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(QueryAnalyticsServiceApplication.class, args);
    }

}
