FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py analyzer.py gemini.py ./
COPY templates templates
COPY static static
RUN useradd --create-home appuser
USER appuser
CMD exec gunicorn --bind :$PORT --workers 1 --threads 8 --timeout 60 app:app
