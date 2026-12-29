FROM python:3.13-alpine
RUN apk add --no-cache iproute2
WORKDIR /app
COPY app/ .
ARG COMMIT=""
RUN printf '{"built": "%s", "commit": "%s"}' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$COMMIT" > build.json
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=60s CMD wget -qO /dev/null http://127.0.0.1:${PORT:-8470}/ || exit 1
CMD ["python3", "server.py"]
