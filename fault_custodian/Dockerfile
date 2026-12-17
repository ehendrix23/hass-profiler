ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:3.23
FROM ${BUILD_FROM}
RUN apk add --no-cache python3
COPY server.py /opt/hass-profiler-custodian.py
COPY history_custody.py /opt/history_custody.py
ENTRYPOINT ["python3", "-u", "/opt/hass-profiler-custodian.py"]
