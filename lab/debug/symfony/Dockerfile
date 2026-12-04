# Symfony 6.4 (FrameworkBundle, TwigBundle, WebProfilerBundle) from Ubuntu 24.04's
# packages (php-symfony-* 6.4.5+dfsg-3ubuntu3, php8.3-cli), no Composer: the
# packages' autoload.php files load everything. PHP's built-in server sends every
# path to public/index.php, which logs each request to /tmp/access.log.
#   LAB_ENV=dev    debug mode with the web profiler and its routes (the weak twin)
#   LAB_ENV=prod   no profiler (the hardened twin)
#   LAB_PROFILER_ROUTES=0 with dev: the profiler collects (X-Debug-Token) but its
#   routes are not imported, so /_profiler/ is the app's 404
# BASE only exists so a sandbox behind a TLS-inspecting proxy can swap in an
# image that trusts its CA; the lab uses the default.
ARG BASE=ubuntu:noble-20261110.1
FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      php8.3-cli php-symfony-framework-bundle php-symfony-twig-bundle \
      php-symfony-web-profiler-bundle php-twig curl \
 && rm -rf /var/lib/apt/lists/*
COPY app/ /srv/app/
RUN useradd --system --home /srv/app symfony
USER symfony
ENV LAB_ENV=prod LAB_PROFILER_ROUTES=1
EXPOSE 8080
CMD ["php", "-d", "expose_php=0", "-S", "0.0.0.0:8080", "-t", "/srv/app/public", "/srv/app/public/index.php"]
