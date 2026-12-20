# CyberEye-aiguard Gateway — image chạy gateway (cybereye-aiguard gateway). Build: docker build -t vncybereye/cybereye-aiguard-gateway ai-guard/agent
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /cybereye-aiguard .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates poppler-utils && adduser -D -H -u 10001 aigw
COPY --from=build /cybereye-aiguard /usr/local/bin/cybereye-aiguard
USER aigw
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/cybereye-aiguard"]
CMD ["gateway", "-config", "/etc/cybereye-aiguard-gateway/gateway.yml"]
