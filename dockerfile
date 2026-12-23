FROM python:3.11-slim-bookworm

WORKDIR /app

# --- Zabbix Agent 2 -----------------------------------------------------
# Lets the Zabbix server run passive checks against this container
# (connects IN on :10050). Version pinned to match a Zabbix 7.0 server —
# if your Zabbix server is a different major version, change ZABBIX_VERSION
# accordingly (agent should be <= server version).
ARG ZABBIX_VERSION=7.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends wget gnupg ca-certificates \
    && wget -q "https://repo.zabbix.com/zabbix/${ZABBIX_VERSION}/debian/pool/main/z/zabbix-release/zabbix-release_latest_${ZABBIX_VERSION}+debian12_all.deb" -O /tmp/zabbix-release.deb \
    && dpkg -i /tmp/zabbix-release.deb \
    && apt-get update \
    && apt-get install -y --no-install-recommends zabbix-agent2 \
    && apt-get purge -y --auto-remove wget gnupg \
    && rm -rf /var/lib/apt/lists/* /tmp/zabbix-release.deb
# --------------------------------------------------------------------------

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8000 10050

ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "webapp.py"]
