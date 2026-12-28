# Spring Boot 4.2.0 web app with Actuator, two targets:
#   hard  Actuator defaults (only /actuator/health exposed over HTTP)
#   weak  management.endpoints.web.exposure.include=* (env, heapdump, ... exposed)
# BUILD_IMAGE only exists so a sandbox behind a TLS-inspecting proxy can swap in a
# Maven image that trusts its CA; the lab uses the default.
ARG BUILD_IMAGE=maven:3.9.12-eclipse-temurin-21
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY pom.xml mirror.xml ./
COPY src src
# Maven Central answers 429 to a runner whose address others have used a lot, for ten minutes
# and more (2026-12-28). Try it twice, and then fetch the same files from the mirror.
RUN for settings in "" "" "-U -s mirror.xml" "-U -s mirror.xml"; do \
      mvn -B -q $settings package && break; \
      echo "Maven failed (settings: ${settings:-its own})"; sleep 20; \
    done; \
    cp target/app.jar /app.jar

FROM eclipse-temurin:21.0.13.1_2-jre-alpine AS hard
WORKDIR /app
COPY --from=build /app.jar /app/app.jar
EXPOSE 8080
# Keep the heap small; the lab gives the container 512 MB.
ENTRYPOINT ["java", "-Xmx192m", "-XX:+UseSerialGC", "-jar", "/app/app.jar"]

FROM hard AS weak
COPY config-weak/application.properties /app/config/application.properties
