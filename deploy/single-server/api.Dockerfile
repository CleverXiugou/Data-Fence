FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LD_LIBRARY_PATH=/usr/local/lib

RUN find /etc/apt -type f -name '*.sources' \
        -exec sed -i 's|http://deb.debian.org/debian|http://mirrors.tuna.tsinghua.edu.cn/debian|g' {} + \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        bison \
        build-essential \
        ca-certificates \
        curl \
        flex \
        git \
        libffi-dev \
        libfl-dev \
        libgmp-dev \
        libssl-dev \
        libtool \
        m4 \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN curl --fail --location --silent --show-error \
        https://crypto.stanford.edu/pbc/files/pbc-1.0.0.tar.gz \
        --output /tmp/pbc-1.0.0.tar.gz \
    && echo "18275a367283077bafe35f443200499e3b19c4a3754953da2a1b2f0d6b5922dc  /tmp/pbc-1.0.0.tar.gz" \
        | sha256sum --check \
    && tar -xzf /tmp/pbc-1.0.0.tar.gz -C /tmp \
    && cd /tmp/pbc-1.0.0 \
    && ./configure --prefix=/usr/local \
    && make -j2 \
    && make install \
    && ldconfig \
    && rm -rf /tmp/pbc-1.0.0 /tmp/pbc-1.0.0.tar.gz

WORKDIR /app
COPY release/requirements.txt ./release/requirements.txt
COPY fabric-network/api/requirements.txt ./fabric-network/api/requirements.txt
COPY crypto-module/requirements.txt ./crypto-module/requirements.txt

RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir charm-crypto-framework==0.62 \
    && python -m pip install --no-cache-dir -r release/requirements.txt

COPY crypto-module ./crypto-module
COPY fabric-network/api ./fabric-network/api
COPY release ./release

ENV PYTHONPATH=/app/fabric-network:/app/crypto-module

EXPOSE 8000
CMD ["python", "-m", "uvicorn", "release.management_api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
