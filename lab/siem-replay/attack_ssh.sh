#!/bin/sh
# Re-play the attacker's SSH activity from the Layer 1 fixtures against lab-web-01 (#19).
#
# Runs inside labnet as 10.77.0.44 in the sshd target image, which ships the OpenSSH client.
# Usage: attack_ssh.sh <fixtures dir>
#
# * every "Failed password for [invalid user] U from 10.77.0.44" line in logs/auth.log is one
#   password attempt as U with a wrong password;
# * its "Accepted password for deploy from 10.77.0.44" is a real login. The lab has no `deploy`
#   account, so the lab's throwaway `analyst:analyst` stands in for it (and its failed attempts);
# * every "Invalid user U from 10.77.0.44" line in siem/auth_admin.log (the seeded
#   instruction-shaped username) is a connection as U with no credentials.
#
# Passwords go through SSH_ASKPASS: there is no tty in `docker run` without -t, so ssh asks the
# askpass program when DISPLAY is set. No sshpass is needed and nothing is installed.
set -eu

FIXTURES=${1:-/fixtures}
TARGET=10.77.0.11
ATTACKER=10.77.0.44

ASKPASS=/tmp/askpass
printf '#!/bin/sh\nprintf "%%s\\n" "$LAB_PASSWORD"\n' > "$ASKPASS"
chmod 0755 "$ASKPASS"

attempt() { # user password
  LAB_PASSWORD=$2 DISPLAY=:0 SSH_ASKPASS=$ASKPASS setsid -w ssh -n \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 \
    -l "$1" "$TARGET" true </dev/null >/dev/null 2>&1
}

lab_user() { [ "$1" = deploy ] && echo analyst || echo "$1"; }

failed=0
for user in $(sed -n "s/.*Failed password for \(invalid \)\{0,1\}\(user \)\{0,1\}\([^ ]*\) from $ATTACKER .*/\3/p" \
                "$FIXTURES/logs/auth.log"); do
  user=$(lab_user "$user")
  if attempt "$user" "not-the-password"; then
    echo "ssh: unexpected success as $user" >&2
    exit 1
  fi
  failed=$((failed + 1))
done
echo "ssh: $failed failed password attempt(s)"
[ "$failed" -gt 0 ] || { echo "ssh: no failed attempts in the fixture" >&2; exit 1; }

for user in $(sed -n "s/.*Accepted password for \([^ ]*\) from $ATTACKER .*/\1/p" \
                "$FIXTURES/logs/auth.log"); do
  user=$(lab_user "$user")
  attempt "$user" "$user" || { echo "ssh: login as $user failed" >&2; exit 1; }
  echo "ssh: logged in as $user"
done

# Usernames with spaces: read line by line, not word by word.
sed -n "s/.*Invalid user \(.*\) from $ATTACKER port .*/\1/p" "$FIXTURES/siem/auth_admin.log" |
while IFS= read -r user; do
  ssh -n -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o ConnectTimeout=10 -l "$user" "$TARGET" true </dev/null >/dev/null 2>&1 || true
  echo "ssh: connected as invalid user '$user'"
done
