# The demo app: a static page served by busybox httpd on Alpine.
FROM alpine:3.22
RUN adduser -D -H app
COPY index.html /srv/index.html
USER app
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/srv"]
