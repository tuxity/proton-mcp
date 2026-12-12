FROM python:3.15-alpine3.25 AS build
COPY requirements.txt .
# Isolated venv, copied alone into the final image (no build leftovers, no pip cache).
RUN python -m venv --without-pip /venv \
 && pip --python /venv/bin/python install --no-cache-dir -r requirements.txt

# Tests: `docker build --target test mail` (not part of the published image).
FROM build AS test
COPY requirements-dev.txt .
RUN pip --python /venv/bin/python install --no-cache-dir -r requirements-dev.txt
WORKDIR /app
COPY server.py draft_card.html ./
COPY tests/ tests/
RUN /venv/bin/python -m pytest -q -p no:cacheprovider tests

FROM python:3.15-alpine3.25
ENV PYTHONUNBUFFERED=1 PATH=/venv/bin:$PATH
RUN addgroup -g 10001 app && adduser -u 10001 -G app -H -D -s /sbin/nologin app
COPY --from=build /venv /venv
WORKDIR /app
COPY --chmod=0644 server.py draft_card.html ./

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3).status==200 else 1)"

CMD ["python", "server.py"]

