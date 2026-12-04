# ASP.NET (System.Web) on Mono 6.8 from Ubuntu 24.04 universe: nginx in front of
# fastcgi-mono-server4 (packages mono-fastcgi-server4 4.2-2.5,
# libmono-system-web4.0-cil 6.8.0.105+dfsg-3.6ubuntu2). xsp4 from the same
# release does not start (TypeLoadException on Mono.Security.Protocol.Tls).
# Mono maps trace.axd to System.Web.Handlers.TraceHandler in its machine-level
# web.config (mono/mono data/net_4_5/web.config). TRACE_CONFIG picks the
# application's <trace> element: weak (enabled, localOnly=false) or localonly
# (enabled, localOnly=true: remote clients get 403 "Trace Error").
# BASE only exists so a sandbox behind a TLS-inspecting proxy can swap in an
# image that trusts its CA; the lab uses the default.
ARG BASE=ubuntu:noble-20261110.1
FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      mono-fastcgi-server4 nginx-light curl \
 && rm -rf /var/lib/apt/lists/*
ARG TRACE_CONFIG=weak
COPY app/ /srv/app/
COPY config/web.${TRACE_CONFIG}.config /srv/app/web.config
COPY nginx.conf /etc/nginx/lab-aspnet.conf
COPY start.sh /start.sh
RUN useradd --system --home /srv/app aspnet
USER aspnet
ENV HOME=/srv/app
EXPOSE 8080
CMD ["/start.sh"]
