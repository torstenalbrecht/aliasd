FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends gnupg openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /app aliasd

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

USER aliasd
ENV PYTHONUNBUFFERED=1
EXPOSE 8000 20381
CMD ["aliasd", "serve-web"]
