# STUB, NOT KUBERNETES. Serves fixed kubelet (/pods) and API server
# (/api/v1/namespaces) answers so kubernetes-anonymous-access can be tested
# without running a cluster in the lab. STUB_MODE=open answers like a kubelet
# left at its defaults and an API server with a role bound to anonymous users;
# STUB_MODE=denied answers 401/403 and has no read-only port.
FROM python:3.12.7-alpine3.20
RUN apk add --no-cache openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=lab-k8s-stub" \
      -keyout /stub.key -out /stub.crt \
 && chmod 0444 /stub.key
COPY k8s_stub.py /k8s_stub.py
USER nobody
CMD ["python", "-I", "/k8s_stub.py"]
