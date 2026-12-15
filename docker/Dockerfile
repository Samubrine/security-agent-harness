# syntax=docker/dockerfile:1
#
# The app image: Laravel web UI + queue worker + scheduler, the Python harness the worker runs
# investigations with, and the Layer 1 SIEM collector. One image, one role per container (see
# compose.yaml and docker/entrypoint.sh). Build from the repository root:
#
#   docker build -f docker/Dockerfile -t sah-app:local .
#
# Debian trixie ships PHP 8.4 and Python 3.13, the versions CI already tests (ci.yml), so no
# extension is compiled and the runtime matches the merge gate. Bump base images together with CI.

ARG DEBIAN_IMAGE=debian:trixie-slim
ARG NODE_IMAGE=node:24-alpine
ARG COMPOSER_IMAGE=composer:2
ARG DOCKER_CLI_IMAGE=docker:28-cli

FROM ${COMPOSER_IMAGE} AS composer
FROM ${DOCKER_CLI_IMAGE} AS docker-cli

# --------------------------------------------------------------------------- runtime base
FROM ${DEBIAN_IMAGE} AS base
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      php8.4-cli php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip \
      php8.4-bcmath php8.4-intl \
      python3 python3-venv \
      nmap ca-certificates curl tini \
 && rm -rf /var/lib/apt/lists/*

# --------------------------------------------------------------------------- PHP dependencies
FROM base AS vendor
COPY --from=composer /usr/bin/composer /usr/bin/composer
WORKDIR /app/web
COPY web/composer.json web/composer.lock ./
# No dev packages: the seeder uses no factories, and the image never runs the test suite.
RUN composer install --no-dev --no-interaction --no-progress --prefer-dist --no-scripts --no-autoloader
COPY web/ ./
RUN composer dump-autoload --no-dev --optimize --no-scripts

# --------------------------------------------------------------------------- frontend assets
FROM ${NODE_IMAGE} AS assets
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# Tailwind scans vendor views (pagination etc.), so build against the installed PHP packages.
COPY --from=vendor /app/web/vendor ./vendor
RUN npm run build

# --------------------------------------------------------------------------- final image
FROM base AS app
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

# Unprivileged runtime user. uid 1000 is the usual first user on a Linux host, so bind-mounted
# lab logs and named volumes need no special ownership in the common case.
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin app
ENV HOME=/home/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

# The harness lives in harness/.venv, the path web/config/agent.php already resolves, and is
# installed editable so the runner finds tests/fixtures (offline CVE snapshot, nmap fixtures)
# next to the package, exactly as in a source checkout.
COPY --chown=app:app harness/ harness/
RUN python3 -m venv harness/.venv \
 && harness/.venv/bin/pip install --no-cache-dir -e harness \
 && chown -R app:app harness/.venv

COPY --chown=app:app web/ web/
COPY --from=vendor --chown=app:app /app/web/vendor web/vendor
COPY --from=assets --chown=app:app /app/web/public/build web/public/build
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/sah-entrypoint
COPY --chmod=0755 docker/bootstrap-lab.sh /usr/local/bin/bootstrap-lab

# Mount points for the named volumes and the read-only lab-log bind. Creating them here as `app`
# makes Docker copy that ownership into a fresh named volume.
RUN mkdir -p /app/runs/lab-logs /app/harness/runs/siem \
             /home/app/.config/security-agent-harness \
             web/storage/app/public web/storage/framework/cache web/storage/framework/sessions \
             web/storage/framework/views web/storage/logs web/bootstrap/cache \
 && chown -R app:app /app/runs /app/harness/runs /home/app/.config web/storage web/bootstrap/cache \
 && chmod 0700 /home/app/.config/security-agent-harness

USER app
RUN cd web && php artisan package:discover --ansi

EXPOSE 8000
ENTRYPOINT ["tini", "--", "sah-entrypoint"]
CMD ["web"]
