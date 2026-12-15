# MaldocTrace container image: the static binary and nothing else.
#
#   docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/debugactiveprocess/maldoctrace
#   curl --data-binary @sample.doc "http://127.0.0.1:8080/analyze?name=sample.doc"
#
#   docker run --rm --network none -v "$PWD:/data:ro" \
#       ghcr.io/debugactiveprocess/maldoctrace analyze /data/sample.doc
#
# The analysis makes no network request, so --network none is always safe
# for the analyze command.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/debugactiveprocess/MaldocTrace.Version=${VERSION}" \
    -o /out/maldoctrace ./cmd/maldoctrace

FROM scratch
LABEL org.opencontainers.image.title="MaldocTrace" \
      org.opencontainers.image.description="Static analysis of malicious documents and scripts; nothing is executed" \
      org.opencontainers.image.source="https://github.com/debugactiveprocess/MaldocTrace" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/maldoctrace /maldoctrace
# An unprivileged user; the service writes nothing to disk.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/maldoctrace"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
