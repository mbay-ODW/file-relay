FROM python:3.12-slim
COPY --chmod=0755 env-secrets.sh /usr/local/bin/env-secrets
RUN useradd --system --uid 10001 --home /app relay
WORKDIR /app
COPY pyproject.toml .
COPY src/ src/
RUN pip install --no-cache-dir . && mkdir -p /data && chown relay /data
USER relay
ENV RELAY_DATA_DIR=/data PORT=8000 LOG_LEVEL=INFO
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"
ENTRYPOINT ["/usr/local/bin/env-secrets"]
CMD ["file-relay"]
