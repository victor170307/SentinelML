FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends rsyslog \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/sentinel

COPY rsyslog.conf /etc/rsyslog.conf

CMD ["rsyslogd", "-n"]
