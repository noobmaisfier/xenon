FROM gcr.io/distroless/nodejs24-debian13:nonroot
WORKDIR /app
COPY --chown=65532:65532 server.js /app/server.js
USER 65532:65532
EXPOSE 8000
CMD ["/app/server.js"]
