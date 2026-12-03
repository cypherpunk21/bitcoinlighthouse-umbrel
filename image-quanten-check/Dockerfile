FROM python:3.12-slim-bookworm

# embit leitet Adressen aus xpubs ab. Version und Prüfsumme sind festgenagelt.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt \
    && useradd --system --uid 1000 --no-create-home quanten

COPY quanten_check.py /app/quanten_check.py

# Läuft ohne Root-Rechte und braucht kein Volume: Es wird nichts gespeichert.
USER 1000
ENV PYTHONUNBUFFERED=1 PORT=8080
EXPOSE 8080
CMD ["python3", "/app/quanten_check.py"]
