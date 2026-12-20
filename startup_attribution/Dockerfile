# Reuse the same cached stock release layers on this HAOS target; this image
# runs only the observer process and never replaces the Supervisor Core image.
FROM ghcr.io/home-assistant/qemux86-64-homeassistant:2026.12.2
WORKDIR /opt/hass-profiler-stock
COPY __init__.py collector.py kernel.py ledger.py protocol.py health.py ./startup_attribution/
HEALTHCHECK --interval=60s --start-period=15s --start-interval=2s --timeout=3s --retries=2 CMD ["/usr/local/bin/python3", "-B", "-m", "startup_attribution.health"]
ENTRYPOINT ["/usr/local/bin/python3", "-B", "-u", "-m", "startup_attribution.collector"]
CMD []
