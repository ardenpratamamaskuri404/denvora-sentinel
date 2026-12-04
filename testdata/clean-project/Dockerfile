FROM golang:1.24-alpine
RUN addgroup -S app && adduser -S app -G app
USER app
CMD ["/app/dvs", "--help"]
