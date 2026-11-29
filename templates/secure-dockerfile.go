# syntax=docker/dockerfile:1.7
# ==============================================================================
# Hardened Multi-Stage Distroless Static Non-Root Dockerfile for Go on Cloud Run/GKE
# Security controls:
# - Static binary (CGO_ENABLED=0, stripped symbols, reproducible -trimpath)
# - Distroless static non-root runtime (~2MB, UID 65532, zero shell/libc/curl)
# - Lockfile-verified modules (go.mod + go.sum, -mod=readonly)
# - Zero secrets baked into layers (use BuildKit --mount=type=secret for GOPRIVATE)
# ==============================================================================

# --- Stage 1: Build Static Binary ---
FROM golang:1.23-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

# --- Stage 2: Minimal Non-Root Distroless Static Runtime ---
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
WORKDIR /
COPY --from=builder --chown=nonroot:nonroot /out/server /server

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["/server"]
