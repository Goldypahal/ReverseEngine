FROM python:3.12-slim

RUN useradd -m -u 1000 runner && pip install --no-cache-dir fastapi uvicorn httpx pydantic
WORKDIR /app

COPY app.py /app/app.py

USER 1000:1000
EXPOSE 8100
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8100"]
