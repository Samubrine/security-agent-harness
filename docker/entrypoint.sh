#!/usr/bin/env bash
# One image, one role per container: web | queue | scheduler | siem | <any command>.
#
# First boot of `web` creates everything the stack needs and persists it in named volumes:
#   * APP_KEY and the Tier 2 approval HMAC secret (storage volume) unless they are set in the env,
#   * the scope keypair and the signed lab scope (authority volume, outside the app tree),
#   * the SQLite database, migrated, and the demo accounts when SAH_SEED_DEMO=true.
# `queue` and `scheduler` start only once `web` is healthy (compose.yaml), so they read the same
# secrets instead of racing to create them.
set -euo pipefail

ROLE="${1:-web}"
[[ $# -gt 0 ]] && shift

APP=/app
WEB="$APP/web"
HARNESS="$APP/harness"
PY="$HARNESS/.venv/bin/python"
AUTHORITY="${XDG_CONFIG_HOME:-$HOME/.config}/security-agent-harness"
SECRETS="$WEB/storage/app/.docker-secrets"

log() { printf '[sah-%s] %s\n' "$ROLE" "$*" >&2; }

# Read a persisted secret, creating it first when this role is allowed to.
secret() {
    local name="$1" create="$2" file="$SECRETS/$1"
    if [[ ! -s "$file" ]]; then
        if [[ "$create" != yes ]]; then
            log "waiting for $name (created by the web container on first boot)"
            for _ in $(seq 1 60); do [[ -s "$file" ]] && break; sleep 2; done
            [[ -s "$file" ]] || { log "missing $file"; exit 1; }
        else
            mkdir -p "$SECRETS" && chmod 0700 "$SECRETS"
            case "$name" in
                app_key) php -r 'echo "base64:".base64_encode(random_bytes(32));' >"$file" ;;
                *) php -r 'echo bin2hex(random_bytes(32));' >"$file" ;;
            esac
            chmod 0600 "$file"
            log "generated $name"
        fi
    fi
    cat "$file"
}

load_secrets() {
    # Persisted secrets are also written to this container's web/.env, so admin commands run with
    # `docker compose exec web php artisan ...` (which skip this entrypoint) see the same values.
    # A value set in the environment always wins: Laravel never overrides a real env var from .env.
    local create="$1" env_file="$WEB/.env" value
    : >"$env_file" && chmod 0600 "$env_file"
    if [[ -z "${APP_KEY:-}" ]]; then
        value="$(secret app_key "$create")"  # an assignment, so a failure stops the script
        printf 'APP_KEY=%s\n' "$value" >>"$env_file"
    fi
    if [[ -z "${HARNESS_APPROVAL_HMAC_SECRET:-}" ]]; then
        value="$(secret approval_hmac_secret "$create")"
        printf 'HARNESS_APPROVAL_HMAC_SECRET=%s\n' "$value" >>"$env_file"
    fi
}

ensure_authority() {
    # Same commands as `make scope` / scripts/setup.py. The private key never leaves the
    # authority volume; Laravel signs per-account scopes with it (HARNESS_PRIVATE_KEY) so they
    # verify against the public key the harness is given.
    (cd "$HARNESS" && "$PY" -m scripts.gen_scope_keypair --skip-if-exists >/dev/null)
    if [[ ! -s "$AUTHORITY/lab_scope.signed.json" ]]; then
        (cd "$HARNESS" && "$PY" -m scripts.sign_lab_scope >/dev/null)
        log "signed the lab scope into $AUTHORITY"
    fi
}

ensure_database() {
    local db="${DB_DATABASE:-$WEB/database/database.sqlite}"
    local fresh=no
    if [[ ! -e "$db" ]]; then
        mkdir -p "$(dirname "$db")"
        touch "$db"
        fresh=yes
    fi
    (cd "$WEB" && php artisan migrate --force --no-interaction)
    if [[ "$fresh" == yes && "${SAH_SEED_DEMO:-false}" == true ]]; then
        (cd "$WEB" && php artisan db:seed --force --no-interaction)
        log "seeded the demo accounts (password: password) - change them before sharing the URL"
    fi
}

siem_config() {
    # The collector refuses plain HTTP to anything but a loopback or RFC 1918 *address* (ING-06),
    # so it reaches Laravel through the host loopback (it runs in the host network namespace).
    # Relative paths in the config resolve against its own directory, so the runtime copy is
    # written next to it.
    local src="$HARNESS/config/${SAH_SIEM_CONFIG:-siem.example.yaml}"
    local out="$HARNESS/config/siem.runtime.yaml"
    local url="${SAH_INGEST_URL:-http://127.0.0.1:8000/api/v1/alerts/ingest}"
    sed -E "s#^(  url: )[^ ]+#\1${url}#" "$src" >"$out"
    printf '%s' "$out"
}

case "$ROLE" in
    web)
        load_secrets yes
        ensure_authority
        ensure_database
        cd "$WEB"
        php artisan optimize:clear >/dev/null
        exec php artisan serve --host=0.0.0.0 --port=8000 --no-reload
        ;;
    queue)
        load_secrets no
        cd "$WEB"
        exec php artisan queue:work --sleep=2 --tries=1 --timeout="${SAH_QUEUE_TIMEOUT:-300}"
        ;;
    scheduler)
        load_secrets no
        cd "$WEB"
        exec php artisan schedule:work
        ;;
    siem)
        tokens="$AUTHORITY/siem.env"
        log "waiting for $tokens (docker compose exec web bootstrap-lab)"
        until [[ -s "$tokens" ]]; do sleep 5; done
        if [[ -S /var/run/docker.sock && ! -r /var/run/docker.sock ]]; then
            log "cannot read /var/run/docker.sock: set DOCKER_GID to its group id" \
                "(stat -c %g /var/run/docker.sock); docker_logs/docker_ps sources will fail"
        fi
        set -a
        # shellcheck disable=SC1090
        . "$tokens"
        set +a
        config="$(siem_config)"
        cd "$HARNESS"
        exec "$HARNESS/.venv/bin/harness" siem run -c "$config"
        ;;
    *)
        exec "$ROLE" "$@"
        ;;
esac
