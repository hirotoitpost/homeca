FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/caserver ./cmd/caserver \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/rootca ./cmd/rootca

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata wget
COPY --from=build /out/ /usr/local/bin/
ENV TZ=Asia/Tokyo CA_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080 8443
HEALTHCHECK --interval=1m --timeout=5s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["caserver"]
