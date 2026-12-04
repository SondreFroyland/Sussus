# Classic ELMAH (System.Web) on Mono 6.8 from Ubuntu 24.04 universe, the stack of
# lab/debug/aspnet: nginx in front of fastcgi-mono-server4 (mono-fastcgi-server4
# 4.2-2.5, libmono-system-web4.0-cil 6.8.0.105+dfsg-3.6ubuntu2), plus Mono's
# MVC 3 (libmono-system-web-mvc3.0-cil) for Elmah.MVC.
# Elmah.dll is lib/Elmah.dll of NuGet elmah.corelibrary 1.2.2 (ELMAH 1.2 SP2, file
# version 1.2.14706.955); Elmah.Mvc.dll is lib/net40/Elmah.Mvc.dll of elmah.mvc
# 2.1.2. Both packages are fetched from api.nuget.org and pinned by sha256.
# ELMAH_MODE (start.sh) picks the configuration at run time.
# BASE only exists so a sandbox behind a TLS-inspecting proxy can swap in an
# image that trusts its CA; the lab uses the default.
ARG BASE=ubuntu:noble-20261110.1
FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      mono-fastcgi-server4 libmono-system-web-mvc3.0-cil nginx-light curl unzip \
 && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:44b110422a3fdbb788fe5c497d2d1e3752c6edc2095ae4cfa5316b5c7e63ad03 \
    https://api.nuget.org/v3-flatcontainer/elmah.corelibrary/1.2.2/elmah.corelibrary.1.2.2.nupkg \
    /tmp/elmah.nupkg
ADD --checksum=sha256:6cf71147d01d30fa7eb53469d897037f5f834e798772cdcc7adf6065c2f3de7c \
    https://api.nuget.org/v3-flatcontainer/elmah.mvc/2.1.2/elmah.mvc.2.1.2.nupkg \
    /tmp/elmah-mvc.nupkg
COPY app/ /srv/app/
COPY config/ /srv/config/
RUN mkdir -p /srv/app/bin /srv/app/App_Data /srv/mvc \
 && unzip -j -d /srv/app/bin /tmp/elmah.nupkg lib/Elmah.dll \
 && unzip -j -d /srv/mvc /tmp/elmah-mvc.nupkg lib/net40/Elmah.Mvc.dll \
 && rm /tmp/elmah.nupkg /tmp/elmah-mvc.nupkg \
 && useradd --system --home /srv/app aspnet \
 && touch /srv/app/web.config \
 && chown aspnet /srv/app/web.config /srv/app/bin /srv/app/App_Data
COPY nginx.conf /etc/nginx/lab-elmah.conf
COPY start.sh state.sh /lab/
USER aspnet
ENV HOME=/srv/app ELMAH_MODE=classic-open PLANT=3
EXPOSE 8080
CMD ["/lab/start.sh"]
