FROM golang:1.26.11-alpine@sha256:ae52b5bc6ed045a9ed26ab03dc19327a802a9cc9aa8b27ed57f5c6b60579b0bb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN GOMAXPROCS=1 GOGC=40 go test -p 1 ./...
RUN GOMAXPROCS=1 GOGC=40 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/prevention-gateway .

FROM scratch
COPY --from=build /out/prevention-gateway /prevention-gateway
USER 10001:10001
EXPOSE 8082
ENTRYPOINT ["/prevention-gateway"]
