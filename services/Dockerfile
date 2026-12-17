FROM python:3.15-slim
# Exact versions with hashes: every build installs the same, verified packages.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && useradd -u 10001 -m app \
 && mkdir -p /data && chown 10001:10001 /data
ARG SERVICE
WORKDIR /app
COPY ${SERVICE}/ /app/
USER 10001
