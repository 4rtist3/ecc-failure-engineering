# Track G differential: Bouncy Castle verifier (ecclab/bc). bcprov is sha1-pinned; Verify.java is compiled at build time.
# Build context: repo root.   docker build -f deploy/docker/bc.Dockerfile -t ecclab/bc .
FROM eclipse-temurin:21-jdk-jammy
ARG BC_VER=1.78.1
ARG BC_SHA1=39e9e45359e20998eb79c1828751f94a818d25f8
RUN mkdir -p /opt/bc && cd /opt/bc \
 && curl -fsSL -o bcprov.jar https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/${BC_VER}/bcprov-jdk18on-${BC_VER}.jar \
 && echo "${BC_SHA1}  bcprov.jar" | sha1sum -c -
COPY lab/track_g/adapters/bc/Verify.java /opt/bc/Verify.java
RUN cd /opt/bc && javac -cp bcprov.jar Verify.java
ENTRYPOINT ["java", "-cp", "/opt/bc/bcprov.jar:/opt/bc", "Verify"]
