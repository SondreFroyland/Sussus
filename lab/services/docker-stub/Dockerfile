# STUB, NOT A DOCKER DAEMON. Serves a fixed Docker Engine API /version body
# so the docker-api-exposed check can be tested without giving anything in
# the lab control over a real Docker daemon. STUB_MODE=open answers like an
# unprotected daemon; STUB_MODE=denied answers 401 to everything.
FROM python:3.12.7-alpine3.20
COPY docker_stub.py /docker_stub.py
USER nobody
CMD ["python", "-I", "/docker_stub.py"]
