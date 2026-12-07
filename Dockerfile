# This Dockerfile requires DOCKER_BUILDKIT=1 to be build.
# We do not use syntax header so that we do not have to wait
# for the Dockerfile frontend image to be pulled.
FROM node:24.10-alpine3.22 AS node-build

ARG VITE_COVERAGE
ARG VITE_E2E_TESTS

RUN apk --update add make bash git
COPY . /src/charon
WORKDIR /src/charon
RUN \
  npm ci --audit=false && \
  npm audit signatures && \
  VITE_COVERAGE=$VITE_COVERAGE VITE_E2E_TESTS=$VITE_E2E_TESTS make dist

FROM golang:1.25-alpine3.22 AS go-build

RUN apk --update add make bash git gcc musl-dev ca-certificates tzdata mailcap && \
  adduser -D -H -g "" -s /sbin/nologin -u 1000 user
COPY . /src/charon
COPY --from=node-build /src/charon/dist /src/charon/dist
WORKDIR /src/charon
# We want Docker image for build timestamp and version labels to match the ones
# in the binary so we compute them once outside and pass them in.
ARG BUILD_TIMESTAMP
ARG VERSION
ARG CHARON_BUILD_FLAGS
# We run make with "-o dist" which prevents dist from being build here as it was done
# in the node-build stage and we cannot (missing node, etc.) and do not want to build
# it again, but it might have file timestamps which would otherwise trigger a build.
RUN \
  VERSION=$VERSION BUILD_TIMESTAMP=$BUILD_TIMESTAMP CHARON_BUILD_FLAGS="$CHARON_BUILD_FLAGS" make -o dist build-static && \
  mv charon /go/bin/charon

FROM alpine:3.22 AS debug
COPY --from=go-build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=go-build /etc/mime.types /etc/mime.types
COPY --from=go-build /etc/passwd /etc/passwd
COPY --from=go-build /etc/group /etc/group
COPY --from=go-build /go/bin/charon /
USER user:user
EXPOSE 8080
ENTRYPOINT ["/charon"]

FROM scratch AS production
RUN --mount=from=busybox:1.36-musl,src=/bin/,dst=/bin/ ["/bin/mkdir", "-m", "1755", "/tmp"]
COPY --from=go-build /etc/services /etc/services
COPY --from=go-build /etc/protocols /etc/protocols
# The rest is the same as for the debug image.
COPY --from=go-build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=go-build /etc/mime.types /etc/mime.types
COPY --from=go-build /etc/passwd /etc/passwd
COPY --from=go-build /etc/group /etc/group
COPY --from=go-build /go/bin/charon /
USER user:user
EXPOSE 8080
ENTRYPOINT ["/charon"]
