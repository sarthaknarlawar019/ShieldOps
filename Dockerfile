FROM node:24-bookworm-slim AS frontend-build
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json backend/
COPY frontend/package.json frontend/
RUN npm ci --workspace frontend --include-workspace-root=false
COPY frontend frontend
RUN npm run build -w frontend

FROM nginx:stable-alpine AS frontend
COPY frontend/nginx.conf /etc/nginx/nginx.conf
COPY --from=frontend-build /app/frontend/dist/ /usr/share/nginx/html/
USER nginx
ENTRYPOINT ["nginx"]
CMD ["-g", "daemon off;"]

FROM node:24-bookworm-slim AS runtime
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json backend/
COPY frontend/package.json frontend/
RUN npm ci --omit=dev --workspace backend --include-workspace-root=false
WORKDIR /app/backend
USER node

FROM runtime AS api
COPY backend/src ./src
CMD ["node", "src/server.js"]

FROM aquasec/trivy:0.70.0 AS trivy
FROM ghcr.io/gitleaks/gitleaks:v8.30.1 AS gitleaks
FROM docker/scout-cli:1.27.0 AS scout
FROM sonarsource/sonar-scanner-cli:12 AS sonar
FROM runtime AS worker
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git python3-venv ca-certificates && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.159.0
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=scout /docker-scout /usr/local/bin/docker-scout
COPY --from=sonar /opt/sonar-scanner /opt/sonar-scanner
COPY --from=sonar /usr/lib/jvm/java-21-amazon-corretto /usr/lib/jvm/java-21-amazon-corretto
COPY --from=sonar /etc/pki/ca-trust/extracted/java/cacerts /etc/pki/java/cacerts
RUN install -d -o node -g node /home/node/.cache/trivy && touch /home/node/.cache/trivy/.keep
ENV PATH="/opt/sonar-scanner/bin:/opt/semgrep/bin:${PATH}" TRIVY_CACHE_DIR=/home/node/.cache/trivy JAVA_HOME=/usr/lib/jvm/java-21-amazon-corretto
RUN /opt/semgrep/bin/pip install --no-cache-dir --no-deps git-filter-repo==2.47.0 && install -d -m 700 -o node -g node /home/node/cleanup
COPY backend/src ./src
USER node
CMD ["node", "src/worker.js"]
