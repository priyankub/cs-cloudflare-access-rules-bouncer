# Stdlib-only Python: nothing to install, so the image is the base plus one file.
FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
COPY bouncer.py /app/bouncer.py
USER nobody
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s CMD ["python", "/app/bouncer.py", "--healthcheck"]
ENTRYPOINT ["python", "/app/bouncer.py"]
