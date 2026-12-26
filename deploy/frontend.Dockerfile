FROM node:24-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --chown=node:node package.json package-lock.json ./
COPY --chown=node:node vendor/ ./vendor/
RUN npm ci --no-audit --no-fund
COPY --chown=node:node . .
RUN npx prisma generate
ENV NEXT_TELEMETRY_DISABLED=1
RUN DATABASE_URL=mysql://build:build@127.0.0.1:3306/build AUTH_SECRET=build-only-placeholder-not-a-real-secret npm run build
RUN chown -R node:node /app
USER node
EXPOSE 3000
CMD ["sh","-ec","npx prisma migrate deploy && npm run db:bootstrap && npm run start -- --hostname 0.0.0.0"]
