#!/bin/bash
# Connect to a device (host OS or app container) over the VPN tunnel.
# SECURITY: all inputs are validated against strict character whitelists and
# quoted — these values originate from browser URL query parameters.

set -u

LOCALPORT="$1"
UUID="$2"
SSH_CONTAINER="$3"
USERNAME="$4"
SESSION_DIR="$5"

# --- validate inputs (fail closed) -----------------------------------------
fail() { echo "Session rejected: $1" >&2; exit 1; }

[[ "$LOCALPORT" =~ ^[0-9]{4,5}$ ]]   || fail "invalid port"
[[ "$UUID" =~ ^[0-9a-fA-F]{7,62}$ ]]  || fail "invalid uuid"
[[ -z "$SSH_CONTAINER" || "$SSH_CONTAINER" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || fail "invalid container name"
[[ "$USERNAME" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || fail "invalid username"
[[ "$SESSION_DIR" =~ ^/tmp/[0-9a-f-]{10,60}$ ]] || fail "invalid session dir"

[ -r "$SESSION_DIR/privateKey" ] || fail "missing private key"

# --- build the remote command (SSH_CONTAINER is validated, not arbitrary) ---
SSH_CMD="\
  stty sane; \
  export TMOUT=21600; \
  export TERM=linux; \
  export PS1='\[\033[01;32m\]${UUID:0:7}/host\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ ';"
if [ -z "$SSH_CONTAINER" ]; then
  SSH_CMD="${SSH_CMD} /bin/bash"
else
  SSH_CMD="${SSH_CMD} \
  export CONTAINER=\$(balena container ls -q --filter name=${SSH_CONTAINER}* | head -n 1); \
  if [ -z \"\$CONTAINER\" ]; then \
    echo 'Error: ${SSH_CONTAINER} container not found'; \
    exit 0; \
  fi; \
  balena exec -it \
    -e TMOUT=21600 \
    -e PROMPT_COMMAND='PS1=\"\[\033[01;32m\]\${BALENA_DEVICE_UUID:0:7}/\${BALENA_SERVICE_NAME}\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ \"' \
    \$CONTAINER /bin/bash"
fi

ssh -t "${USERNAME}@localhost" -i "$SESSION_DIR/privateKey" -p "$LOCALPORT" \
  -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no \
  -o ServerAliveInterval=10 -o LogLevel=ERROR "$SSH_CMD"

# keep the PTY open after the session ends so the client sees the logout
sleep infinity
