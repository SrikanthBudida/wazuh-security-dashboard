FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 LOAD_DEMO_DATA=true
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY wazuh_dashboard ./wazuh_dashboard
COPY sample_data ./sample_data
RUN useradd --create-home appuser && mkdir -p /app/data && chown -R appuser /app
USER appuser
EXPOSE 8000
CMD ["sh", "-c", "if [ \"$LOAD_DEMO_DATA\" = \"true\" ]; then python -m wazuh_dashboard.cli ingest sample_data/alerts.json; fi && exec uvicorn wazuh_dashboard.api:app --host 0.0.0.0 --port 8000"]
