FROM eclipse-temurin:17-jre

WORKDIR /app
COPY query-analytics-service/target/query-analytics-service-*.jar app.jar

EXPOSE 8086
ENTRYPOINT ["java", "-jar", "app.jar"]
