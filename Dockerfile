FROM maven:3.9.11-eclipse-temurin-21 AS builder
WORKDIR /app
COPY pom.xml pom.xml
RUN mvn -B -DskipTests=true dependency:go-offline || true
COPY . .
RUN rm -rf ./src/test
RUN mvn -B -DskipTests=true package
RUN mv ./target/app.jar /app/app.jar

FROM eclipse-temurin:21-jre-jammy
WORKDIR /app
COPY --from=builder /app/app.jar .
ENTRYPOINT ["java","-jar","app.jar"]
