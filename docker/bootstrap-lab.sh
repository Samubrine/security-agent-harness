#!/usr/bin/env bash
# Register the Docker lab for one account and hand the SIEM collector its ingest tokens.
#
#   docker compose exec web bootstrap-lab [owner-email]      # default: test@example.com
#
# Safe to re-run. It:
#   1. registers lab-web-01, lab-web-02, dvwa, juice-shop and docker-lab for the account
#      (kind docker_local) and verifies them with local Owner consent (OWN-06), which mints the
#      account's signed scope;
#   2. gives the account a `lab-logs` filesystem alias. ScopeMinter only grants a log path inside
#      the account's own partition (storage/app/server-logs/user-<id>, #47), so that partition is
#      made a symlink to the read-only lab-log mount. Without the alias every lab alert is triaged
#      out_of_scope ("log_alias 'lab-logs' is not an authorised filesystem alias");
#   3. issues one ingest token + HMAC secret per host alias and writes them to siem.env in the
#      authority volume, which the `siem` container reads. Existing tokens are kept unless
#      SAH_ROTATE_TOKENS=1 (revoke old ones with `php artisan aegis:ingest-token-revoke <id>`).
set -euo pipefail

EMAIL="${1:-${SAH_LAB_OWNER:-test@example.com}}"
WEB=/app/web
AUTHORITY="${XDG_CONFIG_HOME:-$HOME/.config}/security-agent-harness"
LAB_LOGS=/app/runs/lab-logs
# Static labnet addresses from lab/docker-compose.yml; docker-lab is the lab host (drift alerts).
SERVERS=(lab-web-01:10.77.0.11 lab-web-02:10.77.0.12 dvwa:10.77.0.13 juice-shop:10.77.0.14 docker-lab:10.77.0.1)

cd "$WEB"
say() { printf '==> %s\n' "$*"; }

user_id="$(SAH_EMAIL="$EMAIL" php artisan tinker --execute='echo optional(App\Models\User::where("email", getenv("SAH_EMAIL"))->first())->id;' | tr -dc '0-9')"
if [[ -z "$user_id" ]]; then
    echo "No account with email $EMAIL. Register one in the UI (or start web with SAH_SEED_DEMO=true)." >&2
    exit 1
fi
say "account $EMAIL (id $user_id)"

for spec in "${SERVERS[@]}"; do
    alias="${spec%%:*}" address="${spec#*:}"
    if ! php artisan aegis:server-register "$EMAIL" "$alias" "$address" --kind=docker_local --no-interaction >/dev/null 2>&1; then
        say "$alias already registered"
    else
        say "registered $alias ($address)"
    fi
done

partition="$WEB/storage/app/server-logs/user-$user_id"
mkdir -p "$(dirname "$partition")"
if [[ ! -L "$partition" ]]; then
    [[ -d "$partition" ]] && rmdir "$partition"  # refuses (and stops) if it holds real logs
    ln -s "$LAB_LOGS" "$partition"
fi
SAH_EMAIL="$EMAIL" SAH_LOG_PATH="$partition" php artisan tinker --execute='
    $user = App\Models\User::where("email", getenv("SAH_EMAIL"))->firstOrFail();
    $server = App\Models\Server::whereBelongsTo($user)->where("alias", "lab-web-02")->firstOrFail();
    $meta = is_array($server->metadata) ? $server->metadata : [];
    $meta["log_path"] = getenv("SAH_LOG_PATH");
    $meta["log_alias"] = "lab-logs";
    $server->metadata = $meta;
    $server->save();
' >/dev/null
say "lab-logs alias -> $LAB_LOGS"

for spec in "${SERVERS[@]}"; do
    php artisan aegis:server-verify "$EMAIL" "${spec%%:*}" --local-consent --no-interaction >/dev/null
done
php artisan aegis:scope-mint "$EMAIL" --no-interaction | tail -n 1

tokens="$AUTHORITY/siem.env"
if [[ -s "$tokens" && "${SAH_ROTATE_TOKENS:-0}" != 1 ]]; then
    say "keeping the collector tokens in $tokens (SAH_ROTATE_TOKENS=1 issues new ones)"
    exit 0
fi
tmp="$(mktemp "$AUTHORITY/.siem.env.XXXXXX")"
chmod 0600 "$tmp"
for spec in "${SERVERS[@]}"; do
    alias="${spec%%:*}"
    suffix="$(printf '%s' "$alias" | tr 'a-z-' 'A-Z_')"
    php artisan aegis:ingest-token "$EMAIL" "$alias" --name=docker-siem --no-interaction \
        | sed -n -e "s/^AEGIS_INGEST_TOKEN=/AEGIS_INGEST_TOKEN_${suffix}=/p" \
                 -e "s/^AEGIS_INGEST_SECRET=/AEGIS_INGEST_SECRET_${suffix}=/p" >>"$tmp"
done
if [[ "$(grep -c '=' "$tmp")" -ne $((2 * ${#SERVERS[@]})) ]]; then
    rm -f "$tmp"
    echo "token issuing failed; nothing was written" >&2
    exit 1
fi
mv "$tmp" "$tokens"
say "wrote ${#SERVERS[@]} ingest tokens to $tokens; the siem container picks them up within 5 s"
