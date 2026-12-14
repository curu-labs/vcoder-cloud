# VCoder Cloud SWE Control Plane (`ghcr.io/curu-labs/vcoder-cloudd`)
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/vcoder-cloudd ./cmd/vcoder-cloudd

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /out/vcoder-cloudd /usr/local/bin/vcoder-cloudd
EXPOSE 8788
ENTRYPOINT ["vcoder-cloudd"]
