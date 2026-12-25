FROM node:24-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY --chown=node:node . .
RUN DATABASE_URL=postgresql://build:build@127.0.0.1/build NETFUSION_SQLITE_URL=file:/tmp/build.db npx prisma generate --schema prisma/schema.prisma && NETFUSION_SQLITE_URL=file:/tmp/build.db npx prisma generate --schema schema.sqlite.backup.prisma && npm run build
RUN mkdir -p /data && chown -R node:node /data /app
USER node
EXPOSE 4000
CMD ["sh","-ec","npx prisma db push --schema prisma/schema.prisma --skip-generate && npx prisma db push --schema schema.sqlite.backup.prisma --skip-generate && node dist/pilot-provision.js && npm run start"]
