# syntax=docker/dockerfile:1
FROM docker.io/library/eclipse-temurin@sha256:e1a6ad3d4280bd8c0e501c240b51c85534caf2322a2ae9156fc64ed263f3892f AS build
# Maven Wrapper distribution (MVNW_REPOURL) and dependency downloads (settings.xml mirror) are
# independently configurable. Both default to Maven Central; set the build args for a mirror.
# The pinned SHA-256 of apache-maven-3.9.12-bin.tar.gz (the Linux wrapper download; verified against archive.apache.org SHA-512)
# makes the wrapper reject any tampered distribution, whatever the source.
ARG MVNW_REPOURL=
ARG MAVEN_MIRROR_URL=
ARG MAVEN_DIST_SHA256=fa2c9948729296c23afd18fd01a90f62cdda09a46191b54a8bc3764c2eee812e
ENV MVNW_REPOURL=$MVNW_REPOURL
WORKDIR /workspace
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN echo "distributionSha256Sum=${MAVEN_DIST_SHA256}" >> .mvn/wrapper/maven-wrapper.properties \
 && echo '<settings/>' > /root/maven-settings.xml \
 && if [ -n "$MAVEN_MIRROR_URL" ]; then printf '<settings><mirrors><mirror><id>configured-mirror</id><mirrorOf>central</mirrorOf><url>%s</url></mirror></mirrors></settings>' "$MAVEN_MIRROR_URL" > /root/maven-settings.xml; fi
RUN --mount=type=cache,target=/root/.m2 sh ./mvnw -B -q -s /root/maven-settings.xml --strict-checksums dependency:go-offline
COPY src src
RUN --mount=type=cache,target=/root/.m2 sh ./mvnw -B -q -s /root/maven-settings.xml --strict-checksums -DskipTests package \
 && cp target/*.jar /workspace/app.jar

FROM docker.io/library/eclipse-temurin@sha256:22979b66470fe2b26bfe2716793388ddcc131cc6965772f1d0383c8154138fdd
RUN apt-get update && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
WORKDIR /app
COPY --from=build /workspace/app.jar /app/app.jar
USER 10001:10001
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75"
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=10 \
  CMD curl -fsS http://127.0.0.1:8080/.well-known/jwks.json >/dev/null || exit 1
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
