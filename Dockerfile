FROM node:22-alpine

RUN apk add --no-cache openssl tini \
 && mkdir -p /data && chown node:node /data

WORKDIR /app

# Build details shown in Settings → About.
ARG FV_VERSION=dev
ARG FV_COMMIT=
ARG FV_BUILT=
ENV FV_VERSION=$FV_VERSION FV_COMMIT=$FV_COMMIT FV_BUILT=$FV_BUILT

COPY entrypoint.sh ./
COPY server.js ./
COPY public ./public
RUN chmod 755 /app/entrypoint.sh

ENV NODE_ENV=production \
    PORT=8443 \
    DATA_DIR=/data \
    TLS=self-signed

USER node
EXPOSE 8443
VOLUME /data

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s \
  CMD node -e "const m=process.env.TLS==='off'?require('http'):require('https');m.get({host:'127.0.0.1',port:process.env.PORT,path:'/healthz',rejectUnauthorized:false},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"

ENTRYPOINT ["/sbin/tini", "--", "/app/entrypoint.sh"]
