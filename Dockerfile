FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md MANIFEST.in LICENSE ./
COPY yandexcaptcha ./yandexcaptcha
RUN pip install .

ENTRYPOINT ["yandexcaptcha"]
CMD ["--help"]
