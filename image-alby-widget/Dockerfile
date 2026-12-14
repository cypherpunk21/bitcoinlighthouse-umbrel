FROM python:3.12-slim-bookworm

# embit liefert secp256k1 (Schnorr-Signaturen und ECDH für Nostr Wallet Connect).
# Version und Prüfsumme sind festgenagelt.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt \
    && useradd --system --uid 1000 --no-create-home lightning

COPY alby_widget.py /app/alby_widget.py

# Läuft ohne Root-Rechte. In /data liegen nur die Einstellungen.
USER 1000
ENV PYTHONUNBUFFERED=1 PORT=8080 DATA_DIR=/data
EXPOSE 8080
CMD ["python3", "/app/alby_widget.py"]
