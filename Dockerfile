############################
# STEP 1 build executable binary
############################
# Runs on the platform of the build machine and cross-compiles for the target
# platform, which is much faster than emulating the target with QEMU.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

WORKDIR /src

# Cache dependencies as a separate layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /gcp-wli-token-fetcher

############################
# STEP 2 build a small image
############################
FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /gcp-wli-token-fetcher /gcp-wli-token-fetcher
# Non-root by default. The IDs are numeric because there is no /etc/passwd here.
# Without a group, Docker would use the root group.
USER 65532:65532
ENTRYPOINT ["/gcp-wli-token-fetcher"]
