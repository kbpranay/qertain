# Debian 13 (trixie) ships OpenSSL 3.5.x, which has native ML-KEM hybrid groups (X25519MLKEM768).
FROM python:3.13-slim-trixie
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Fail the build if this OpenSSL cannot do X25519MLKEM768.
RUN openssl version
RUN openssl list -kem-algorithms | grep -qi "MLKEM768"
WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY scanner.py main.py ./
RUN useradd -r -u 10001 scanner && python -c "import tldextract; print(tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)('app.example.co.uk'))"
USER scanner
EXPOSE 8080
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080} --no-server-header --log-level warning"]
