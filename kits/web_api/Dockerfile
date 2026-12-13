FROM python:3.12-slim

RUN useradd -m -u 1000 probeuser && pip install --no-cache-dir httpx
WORKDIR /kit

COPY web_api/ /kit/
COPY runner_entrypoint.py /kit/runner_entrypoint.py

USER 1000:1000
ENTRYPOINT ["python", "/kit/runner_entrypoint.py"]
