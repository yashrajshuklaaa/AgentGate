FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /agentgate .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /agentgate /agentgate
ENTRYPOINT ["/agentgate"]
