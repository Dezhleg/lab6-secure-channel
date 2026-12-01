FROM maven:3.9.6-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
COPY crypto-shared/pom.xml crypto-shared/
COPY crypto-server/pom.xml crypto-server/
COPY crypto-client/pom.xml crypto-client/
COPY crypto-shared/src crypto-shared/src
COPY crypto-server/src crypto-server/src
COPY crypto-client/src crypto-client/src
RUN mvn clean package -DskipTests

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/crypto-server/target/crypto-server-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
