# Build the static binary, then ship it on a minimal runtime image.
FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/appsec-engine ./cmd/appsec-engine

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/appsec-engine /usr/local/bin/appsec-engine

USER nonroot:nonroot
EXPOSE 8080

# Secrets scanning needs a Gitleaks binary: mount it and set GITLEAKS_PATH.
ENTRYPOINT ["/usr/local/bin/appsec-engine"]
CMD ["serve"]
