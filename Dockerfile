# syntax=docker/dockerfile:1.7
#
# Zoneforge container image.
#
# Two build stages and one runtime image: the web interface is built with
# Vite and embedded into the Go binary. No Node process runs at runtime and
# there is exactly one artefact.
#
# The build runs only what an image needs. Tests, linters and static analysis
# run before delivery in the development environment, never here.
#
# Build context is the root of the repository.

############################################
# Stage 1 — web-build
############################################
FROM node:22-bookworm-slim AS web-build

WORKDIR /build/web

# Dependency manifest and lockfile first, so the install layer stays cached
# while only application code changes. The lockfile pins every transitive
# dependency; npm ci refuses to run when it does not match package.json.
# Install scripts of dependencies are not executed.
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --ignore-scripts --no-audit --no-fund

COPY web/ ./
# The language pack is shared with the Go server and lives at the root.
COPY locales/ /build/locales/

# Logo, favicons and manifest are kept with the Go assets; Vite copies
# everything from public/ next to the bundle unchanged.
RUN mkdir -p public
COPY internal/ui/assets/logo-192.png internal/ui/assets/logo-512.png \
     internal/ui/assets/favicon.ico internal/ui/assets/favicon-16.png \
     internal/ui/assets/favicon-32.png internal/ui/assets/apple-touch-icon.png \
     internal/ui/assets/manifest.json ./public/

RUN npm run build


############################################
# Stage 2 — go-build
############################################
FROM golang:1.27-bookworm AS go-build

WORKDIR /src

# Module download before the source copy, so it stays cached when only
# application code changes. go.sum pins the checksum of every module.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# The built web interface comes from the Node stage.
COPY --from=web-build /build/web/dist/ ./internal/ui/dist/

# Provided by BuildKit. The image is built natively for the host architecture.
ARG TARGETOS
ARG TARGETARCH

# VERSION is the single maintained version number. It is read from the file
# rather than passed in, so the image can never disagree with the source.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    VERSION="$(tr -d ' \t\r\n' < VERSION)"; \
    BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" \
    go build \
      -trimpath \
      -buildvcs=false \
      -ldflags "-s -w -X main.version=${VERSION} -X main.buildDate=${BUILD_DATE}" \
      -o /out/zoneforge \
      ./cmd/zoneforge

# Skeleton for the data directory. Docker initialises a fresh named volume
# from the image content at the mount point, including ownership — that is
# what makes the volume writable for the non-root user without a root
# entrypoint that would have to chown it.
RUN mkdir -p /image-skel/var/lib/zoneforge \
 && touch /image-skel/var/lib/zoneforge/.keep

############################################
# Stage 3 — runtime
############################################
# distroless/static: no shell, no package manager, no libc surface.
# The :nonroot variant runs as fixed uid/gid 65532:65532 — the runtime
# identity the secret file permissions on the host must match.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

ARG VERSION_LABEL=dev
LABEL org.opencontainers.image.title="Zoneforge" \
      org.opencontainers.image.description="PowerDNS management and cluster orchestration" \
      org.opencontainers.image.authors="Nassi" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION_LABEL}"

# Copied explicitly rather than relying on what the base image happens to
# ship, so outbound TLS and time zone handling stay predictable.
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-build /usr/share/zoneinfo /usr/share/zoneinfo

COPY --from=go-build --chown=65532:65532 /image-skel/var/lib/zoneforge/ /var/lib/zoneforge/
COPY --from=go-build /out/zoneforge /usr/local/bin/zoneforge

USER 65532:65532
WORKDIR /

# Informational only — the container is reached through its Docker network,
# not through a published host port.
EXPOSE 8080

# Self-contained: no curl or wget in the image just for Docker.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/zoneforge", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/zoneforge"]
CMD ["serve"]
