FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /bin/wba-server ./cmd/wba-server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=builder /bin/wba-server /usr/local/bin/wba-server
EXPOSE 8080
ENTRYPOINT ["wba-server"]
