# syntax=docker/dockerfile:1
# One image recipe for every Go service; docker-compose.yml picks the package with SERVICE.

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG SERVICE
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ./${SERVICE}
# Mount point for the IdP's signing-key volume; a fresh named volume inherits this ownership.
RUN mkdir -p /out/keys

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
COPY --from=build --chown=nonroot:nonroot /out/keys /keys
USER nonroot:nonroot
ENTRYPOINT ["/app"]
