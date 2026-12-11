FROM python:3.11-slim

# stdlib-only service: no pip installs needed
WORKDIR /app
COPY app/ /app/

# Ensure the non-root runtime user can traverse/read the copied sources even
# when the build context carried restrictive directory modes.
RUN chmod -R a+rX /app

RUN useradd --system --uid 10001 seedbox \
    && mkdir -p /data \
    && chown -R seedbox:seedbox /data

USER seedbox
VOLUME ["/data"]
EXPOSE 8080

ENV SEEDBOX_DATA=/data SEEDBOX_PORT=8080

CMD ["python3", "/app/main.py", "--data", "/data", "--host", "0.0.0.0", "--port", "8080"]
