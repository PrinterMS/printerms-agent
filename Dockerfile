# Runtime image for the PrinterMS agent. GoReleaser builds the static binary and passes it to this
# Dockerfile (use: buildx). To build the image locally, put a linux printerms-agent binary in agent/
# and run docker build there.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY printerms-agent /usr/bin/printerms-agent

# The data directory is created owned by nonroot. A new named volume copies this ownership when it is
# first mounted, so the agent can write its device token and outbox. Without it the volume is owned
# by root and every write fails.
COPY --chown=nonroot:nonroot packaging/docker-data/ /var/lib/printerms-agent/

# The agent needs no config file: with -e DCA_ENROLLMENT_CODE and -e DCA_SERVER_URL it reads its
# settings from the environment and keeps its state in DCA_DATA_DIR. A mounted config
# (-v /host/agent.json:/etc/printerms-agent/agent.json) also works, but DCA_DATA_DIR overrides its
# data_dir, so set DCA_DATA_DIR as well to move the state.
ENV DCA_DATA_DIR=/var/lib/printerms-agent
ENV DCA_RUNTIME_MODE=container
# A container does not inherit the host's timezone. This keeps report_time and the billing day in
# Budapest time, PrinterMS's default; set -e DCA_TIMEZONE=Area/City for another zone.
ENV DCA_TIMEZONE=Europe/Budapest
VOLUME ["/var/lib/printerms-agent"]

ENTRYPOINT ["/usr/bin/printerms-agent"]
CMD ["--config", "/etc/printerms-agent/agent.json"]
