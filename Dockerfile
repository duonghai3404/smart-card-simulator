# syntax=docker/dockerfile:1
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /workspace

COPY pom.xml .
COPY student-card-applet/pom.xml student-card-applet/pom.xml
COPY simulator-service/pom.xml simulator-service/pom.xml
RUN mvn -B -q dependency:go-offline

COPY student-card-applet/src student-card-applet/src
COPY simulator-service/src simulator-service/src
RUN mvn -B clean package -DskipTests

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app

RUN mkdir -p /data/cards

COPY --from=build /workspace/simulator-service/target/simulator-service-1.0.0-SNAPSHOT.jar app.jar

ENV SERVER_PORT=8080 \
    SIMULATOR_STORAGE_ENABLED=true \
    SIMULATOR_STORAGE_DIR=/data/cards

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://localhost:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
