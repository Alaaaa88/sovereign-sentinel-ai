FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt-get/lists/*

WORKDIR /app

COPY . .

RUN mkdir -p build && cd build && cmake .. && make

ENTRYPOINT ["python3", "scanner_engine.py"]