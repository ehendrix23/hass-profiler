# Reuse the same cached stock release layers on this HAOS target; this image
# runs only the observer process and never replaces the Supervisor Core image.
FROM ghcr.io/home-assistant/qemux86-64-homeassistant:2026.12.2
WORKDIR /opt/hass-profiler-stock
COPY __init__.py collector.py kernel.py ledger.py protocol.py ./startup_attribution/
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/python3", "-B", "-u", "-m", "startup_attribution.collector"]
CMD []
