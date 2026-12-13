FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir pillow chardet \
    && useradd -r -u 10002 -s /usr/sbin/nologin sandbox
COPY pyproject.toml ./
COPY obol_sandbox ./obol_sandbox
USER sandbox
EXPOSE 9000
ENTRYPOINT ["python", "-m", "obol_sandbox.app"]
