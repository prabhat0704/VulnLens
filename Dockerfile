FROM python:3.12-slim
WORKDIR /app
COPY requirements*.txt ./
ARG SEMANTIC=false
RUN if [ "$SEMANTIC" = "true" ]; then pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu && pip install --no-cache-dir -r requirements-semantic.txt; else pip install --no-cache-dir -r requirements.txt; fi
COPY vulnlens ./vulnlens
COPY frontend ./frontend
COPY data ./data
RUN useradd --create-home appuser && mkdir -p /app/.runtime && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000 8501
CMD ["uvicorn","vulnlens.main:app","--host","0.0.0.0","--port","8000"]
