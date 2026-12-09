FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8899
ENV DATA_DIR=/data
ENV TZ=Asia/Shanghai

COPY server.js ./
COPY public ./public

EXPOSE 8899

CMD ["node", "server.js"]
