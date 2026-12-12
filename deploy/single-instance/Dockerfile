# Build explicitly against the cached Linux development base.
FROM python@sha256:ff83a535339812dd72e69c93b3c48ddf7c85a324d6330af5797c82a255dbeef4 AS runtime
COPY supervisor.py /opt/supervisor.py
USER 65532:65532
WORKDIR /artifacts
ENTRYPOINT ["python3", "-I", "-B", "/opt/supervisor.py"]
