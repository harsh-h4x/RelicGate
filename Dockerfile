FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/harsh-h4x/RelicGate"
WORKDIR /opt/relicgate
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && rm -rf src
USER 65532:65532
ENTRYPOINT ["relicgate"]
