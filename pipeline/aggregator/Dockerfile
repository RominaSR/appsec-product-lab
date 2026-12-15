FROM python:3.12-slim
WORKDIR /app
COPY aggregator/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aggregator/appsec_aggregator ./appsec_aggregator
COPY db ./db
# Run as an unprivileged user, not root.
RUN useradd --create-home appuser
USER appuser
ENTRYPOINT ["python", "-m", "appsec_aggregator"]
