# Data Sentinel Vantage V2 scan worker 2026.49.4 - worker core standard 2026-48-37 §2, with the changes of 2026-49-105
# Builds for linux/amd64 and linux/arm64, wheels only. No Java, no Oracle client, no ODBC, no Rust, no compiler.
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg DS_UID=<uid> --build-arg DS_GID=<gid> -t ds_scan:2026.49.4 .
# ds_rows, scan's own compiled walk of xlsx sheets (note 2026-49-180 §3), is installed from wheels/ with its hash on
# linux/amd64, its one release platform. On any other platform the image is built without it and the worker reads
# every workbook the present way; its report says ds_rows isn't loaded. Its source is in ds_rows/.
FROM python:3.13-slim-trixie

ARG DS_UID=10001
ARG DS_GID=10001

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DS_SERVICE_EXTERNAL_PORT=5540 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt requirements-libraries.txt ./
COPY wheels/ ./wheels/
ARG TARGETARCH
RUN pip install --only-binary=:all: --no-deps -r requirements.txt \
    && case "${TARGETARCH:-$(uname -m)}" in \
         amd64|x86_64) pip install --require-hashes --only-binary=:all: --no-deps --no-index --find-links ./wheels \
                           -r requirements-libraries.txt ;; \
         *) echo "ds_rows: no wheel for this platform; the present walk reads workbooks" ;; \
       esac \
    && pip check \
    && rm -rf ./wheels

COPY ds_scan.py ds_connect_lib.py main.py release_notes.json ./

RUN groupadd --gid ${DS_GID} ds \
    && useradd --uid ${DS_UID} --gid ${DS_GID} --no-create-home --shell /usr/sbin/nologin ds \
    && mkdir -p /mnt/logs /mnt/datasets /mnt/scan_tmp \
    && chown ${DS_UID}:${DS_GID} /mnt/logs /mnt/datasets /mnt/scan_tmp

USER ${DS_UID}:${DS_GID}

# one port (standard 2026-49-105 §1): the worker listens on DS_SERVICE_EXTERNAL_PORT inside the container and gives the
# same number at check-in; the stack publishes it on both sides. The health check reads the same variable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os,sys,urllib.request; p=os.environ.get('DS_SERVICE_EXTERNAL_PORT','5540'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:'+p+'/health', timeout=4).status==200 else 1)"]

STOPSIGNAL SIGTERM

CMD ["python", "main.py"]
