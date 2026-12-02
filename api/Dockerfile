FROM node:22-alpine
WORKDIR /app
COPY server.js package.json ./
ENV NODE_ENV=production PORT=3000 DB_PATH=/data/precificacao.db
RUN mkdir -p /data
VOLUME /data
EXPOSE 3000
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
