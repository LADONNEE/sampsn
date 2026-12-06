# Build from approvals/: docker build -t action-firewall-approvals approvals
FROM node:22-bookworm-slim
LABEL org.opencontainers.image.title="action-firewall-approvals" \
      org.opencontainers.image.description="SAMPSN approval queue, four-eyes check and signed approval tokens" \
      org.opencontainers.image.vendor="LADONNEE" \
      org.opencontainers.image.source="https://github.com/LADONNEE/action-firewall-core"
WORKDIR /app
COPY package.json package-lock.json ./
# No runtime dependencies in the Community edition.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src src
ENV NODE_ENV=production APPROVALS_PORT=8282
USER 1000:1000
EXPOSE 8282
CMD ["node", "src/main.ts"]
