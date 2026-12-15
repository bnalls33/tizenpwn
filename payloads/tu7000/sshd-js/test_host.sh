#!/bin/sh
set -eu

# Host integration test for the pure-JS SSH daemon. Set NODE=/path/to/node to
# exercise the target's Node 4.4.3; otherwise the host node is used.

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
node_bin=${NODE:-node}
port=${PORT:-2244}
work=$(mktemp -d "${TMPDIR:-/tmp}/tizenpwn-sshd-js-test.XXXXXX")
server_pid=
worker_pid=

cleanup() {
    # SIGTERM both children; a wedged event loop (pending signal never
    # processed) must not hang the harness forever, so bound the wait and
    # force-kill anything still alive after 5s.
    if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
    if [ -n "$worker_pid" ]; then kill "$worker_pid" 2>/dev/null || true; fi
    for _ in $(seq 1 50); do
        alive=0
        if [ -n "$server_pid" ] && kill -0 "$server_pid" 2>/dev/null; then
            alive=1
        fi
        if [ -n "$worker_pid" ] && kill -0 "$worker_pid" 2>/dev/null; then
            alive=1
        fi
        [ "$alive" = 0 ] && break
        sleep 0.1
    done
    if [ -n "$server_pid" ]; then kill -9 "$server_pid" 2>/dev/null || true; fi
    if [ -n "$worker_pid" ]; then kill -9 "$worker_pid" 2>/dev/null || true; fi
    # KEEP_WORK=1 preserves the workdir (logs) for post-mortem inspection.
    if [ -z "${KEEP_WORK:-}" ]; then rm -rf "$work"; fi
}
trap cleanup EXIT INT TERM

ssh-keygen -q -t rsa -b 2048 -m PEM -N '' -f "$work/host_key"
ssh-keygen -q -t ecdsa -b 256 -m PEM -N '' -f "$work/client_key"
chmod 600 "$work/host_key" "$work/client_key"
cp "$work/client_key.pub" "$work/authorized_keys"
chmod 600 "$work/authorized_keys"

# server.js invokes GNU script as "-q -c CMD FILE"; BSD script (macOS host)
# takes "FILE CMD..." and chokes on pipe stdin. Emulate with a pty shim;
# the TV runs real GNU script.
cat > "$work/pty-run.py" <<'PY'
import os, pty, select, sys

pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
try:
    stdin_fd = sys.stdin.buffer.fileno()
except AttributeError:
    stdin_fd = -1
stdin_open = stdin_fd >= 0
while True:
    watch = [fd]
    if stdin_open:
        watch.append(stdin_fd)
    try:
        readable, _, _ = select.select(watch, [], [])
    except OSError:
        break
    if fd in readable:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    if stdin_open and stdin_fd in readable:
        try:
            data = os.read(stdin_fd, 4096)
        except OSError:
            data = b''
        if data:
            try:
                os.write(fd, data)
            except OSError:
                stdin_open = False
        else:
            stdin_open = False
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
PY
# The worker calls the script binary as "-q -e -c CMD FILE"; pick out the -c
# argument and run it under a pty, propagating the child's exit code.
printf '#!/bin/sh\ncmd=""\nprev=""\nfor a in "$@"; do\n    if [ "$prev" = "-c" ]; then cmd="$a"; fi\n    prev="$a"\ndone\nexec python3 %s /bin/bash -c "$cmd"\n' \
    "$work/pty-run.py" > "$work/script-shim.sh"
chmod 755 "$work/script-shim.sh"

# Start the bash execution worker the same way start-sshd.sh does on the TV.
mkdir -p "$work/var/worker"
SSH_WORKER_BASE="$work" SSH_WORKER_HOME="$HOME" \
    SSH_WORKER_SCRIPT="$work/script-shim.sh" SSH_WORKER_SHELL=/bin/bash \
    SSH_WORKER_USER="$(id -un)" \
    /bin/bash -c "$(cat "$here/ssh-exec-worker.sh")" \
    >"$work/worker.log" 2>&1 &
worker_pid=$!
for _ in $(seq 1 50); do
    if [ -p "$work/var/worker/ctrl.in" ] && [ -p "$work/var/worker/ctrl.out" ]; then
        break
    fi
    sleep 0.1
done

# Idle session readers each hold a threadpool thread blocked on their fifo;
# widen the pool so they cannot starve log writes or new sessions.
UV_THREADPOOL_SIZE=16 "$node_bin" "$here/server.js" \
    --listen "127.0.0.1:$port" \
    --host-key "$work/host_key" \
    --authorized-keys "$work/authorized_keys" \
    --log "$work/sshd.log" \
    --pid-file "$work/sshd.pid" \
    --user "$(id -un)" \
    --home "$HOME" \
    --script "$work/script-shim.sh" \
    --worker-run "$work/var/worker" \
    --log-commands &
server_pid=$!

common="-o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa -i $work/client_key -p $port"
# sftp and scp take -P for the port; ssh takes -p.
xfer_common="-o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa -i $work/client_key -P $port"
SSH="ssh $common $(id -un)@127.0.0.1"

ready=0
for _ in $(seq 1 50); do
    if timeout 5 $SSH true >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
if [ "$ready" != 1 ]; then
    echo "server did not become ready" >&2
    cat "$work/sshd.log" >&2 || true
    exit 1
fi

timeout 20 $SSH 'id; uname -a; echo EXEC_OK' >"$work/exec.out"
grep -q 'EXEC_OK' "$work/exec.out"

timeout 20 $SSH -tt 'tty; echo PTY_OK' </dev/null >"$work/pty.out" 2>&1
grep -q 'PTY_OK' "$work/pty.out"
# Linux gives /dev/pts/N; macOS gives /dev/ttysN.
grep -qE '/dev/(pts|ttys)[0-9]*' "$work/pty.out"

# Empty-command PTY frame: a real login shell driven over stdin.
printf 'echo LOGIN_SHELL_OK\nexit\n' |
    timeout 20 ssh $common "$(id -un)@127.0.0.1" -tt >"$work/loginpty.out" 2>&1 || true
grep -q 'LOGIN_SHELL_OK' "$work/loginpty.out"

# Exit-code propagation through script -e / the pty shim. (rc=0 guard so
# set -e does not abort on the expected non-zero status before we capture it.)
rc=0
timeout 20 $SSH 'exit 7' || rc=$?
[ "$rc" -eq 7 ] || { echo "exec exit code not propagated (rc=$rc)" >&2; exit 1; }

printf 'put %s %s\nget %s %s\nrm %s\n' \
    "$work/client_key.pub" "$work/uploaded.pub" \
    "$work/uploaded.pub" "$work/downloaded.pub" \
    "$work/uploaded.pub" |
    timeout 20 sftp -q $xfer_common "$(id -un)@127.0.0.1"
cmp "$work/client_key.pub" "$work/downloaded.pub"

timeout 20 scp -q $xfer_common "$work/client_key.pub" "$(id -un)@127.0.0.1:$work/scp.pub"
cmp "$work/client_key.pub" "$work/scp.pub"
rm -f "$work/scp.pub"

timeout 20 scp -O -q $xfer_common "$work/client_key.pub" "$(id -un)@127.0.0.1:$work/scp-legacy.pub"
cmp "$work/client_key.pub" "$work/scp-legacy.pub"
rm -f "$work/scp-legacy.pub"

if ssh -o BatchMode=yes -o IdentitiesOnly=yes \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o ConnectTimeout=3 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa \
    -p "$port" "$(id -un)@127.0.0.1" true 2>/dev/null; then
    echo "password authentication unexpectedly succeeded" >&2
    exit 1
fi

if ssh -o BatchMode=yes -o IdentitiesOnly=yes \
    -o PubkeyAuthentication=no -o ConnectTimeout=3 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o HostKeyAlgorithms=+ssh-rsa \
    -p "$port" "$(id -un)@127.0.0.1" true 2>/dev/null; then
    echo "keyless authentication unexpectedly succeeded" >&2
    exit 1
fi

echo "JS_HOST_TEST_OK"
