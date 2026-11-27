# syntax=docker/dockerfile:1.7
FROM alpine:3.20

RUN apk add --no-cache \
    tor \
    netcat-openbsd \
    && mkdir -p /var/lib/tor /etc/tor \
    && chown -R tor:tor /var/lib/tor /etc/tor

COPY --chown=tor:tor torrc.template /etc/tor/torrc.template
COPY --chown=tor:tor entrypoint.sh /entrypoint.sh

# Belt-and-suspenders LF normalization for Windows checkouts before dropping privileges.
RUN sed -i 's/\r$//' /entrypoint.sh /etc/tor/torrc.template \
    && chmod +x /entrypoint.sh

USER tor

EXPOSE 9050 9051 8118

HEALTHCHECK --interval=10s --timeout=5s --start-period=90s --retries=12 \
    CMD ["/entrypoint.sh", "healthcheck"]

ENTRYPOINT ["/entrypoint.sh"]
