# VEXORA updater agent: the only component with Docker access (opt-in compose profile).
FROM docker:27.5.1-cli
ARG VEXORA_VERSION=source
LABEL org.opencontainers.image.title="vexora-updater" \
      org.opencontainers.image.vendor="Clarus-IT" \
      org.opencontainers.image.version="${VEXORA_VERSION}"
RUN apk add --no-cache python3 py3-cryptography git openssh-client
WORKDIR /app
COPY updater.py /app/updater.py
ENV PYTHONUNBUFFERED=1
CMD ["python3", "/app/updater.py", "run"]
