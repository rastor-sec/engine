# Build the static binary, then ship it on a minimal runtime image.
FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/rastro ./cmd/rastro

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/rastro /usr/local/bin/rastro

USER nonroot:nonroot
EXPOSE 8080

# Secrets scanning needs a Gitleaks binary: mount it and set GITLEAKS_PATH.
ENTRYPOINT ["/usr/local/bin/rastro"]
CMD ["serve"]
