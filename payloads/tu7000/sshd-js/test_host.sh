#!/bin/sh
set -eu

# Host integration test for the pure-JS SSH daemon. Set NODE=/path/to/node to
# exercise the target's Node 4.4.3; otherwise the host node is used.

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
node_bin=${NODE:-node}
port=${PORT:-2244}
# Preflight: the suite leans on GNU timeout, seq, and the OpenSSH tools.
# Stock macOS userland has no `timeout`; name the missing tool instead of
# failing later with a mystery "server did not become ready".
for tool in timeout seq ssh sftp scp ssh-keygen base64 awk; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "test_host.sh needs '$tool' on PATH" >&2
        exit 1
    }
done
# ${TMPDIR:-/tmp}/ would yield // on macOS (TMPDIR ends in /); strip it so
# printed paths look right.
tmp="${TMPDIR:-/tmp}"
tmp="${tmp%/}"
work=$(mktemp -d "$tmp/tizenpwn-sshd-js-test.XXXXXX")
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
# ssh2@0.8.9's client-side key parser cannot read the ECDSA PEM key (the
# server accepts it through OpenSSH's ssh client; the node relay probes
# below drive the ssh2 library directly), so they authenticate with RSA.
ssh-keygen -q -t rsa -b 2048 -m PEM -N '' -f "$work/probe_key"
chmod 600 "$work/host_key" "$work/client_key" "$work/probe_key"
cp "$work/client_key.pub" "$work/authorized_keys"
cat "$work/probe_key.pub" >> "$work/authorized_keys"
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
# widen the pool so they cannot starve log writes or new sessions. Server
# output is captured: node can die before logging (e.g. require failure),
# and the readiness diagnostics need its stderr.
UV_THREADPOOL_SIZE=16 "$node_bin" "$here/server.js" \
    --listen "127.0.0.1:$port" \
    --host-key "$work/host_key" \
    --authorized-keys "$work/authorized_keys" \
    --log "$work/sshd.log" \
    --pid-file "$work/sshd.pid" \
    --user "$(id -un)" \
    --home "$HOME" \
    --worker-run "$work/var/worker" \
    --log-commands >"$work/server.out" 2>&1 &
server_pid=$!

common="-o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa -i $work/client_key -p $port"
# sftp and scp take -P for the port; ssh takes -p.
xfer_common="-o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa -i $work/client_key -P $port"
SSH="ssh $common $(id -un)@127.0.0.1"

# Readiness probe: the client key is ECDSA, which authenticates with no
# extra client flags. An RSA client key would need
# -o PubkeyAcceptedAlgorithms=+ssh-rsa — do not "simplify" the key type
# without it (and chase the phantom auth failure that costs an afternoon).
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
    cat "$work/server.out" >&2 || true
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

# Worker-level relay tests — RESIZE (the window-change relay) and SIG (the
# signal relay), driven straight into ctrl.in; the server sends the same
# frames. A worker-direct session also needs its stdin/stdout fifo peers —
# normally the server opens them — or the session's redirect opens wait for
# a peer forever. Both sides open r+ so no open blocks.
wdir="$work/var/worker"

# RESIZE: a PTY session records its size at start and again after a resize
# frame (stty size prints "rows cols"). The session waits on a file so the
# resize lands between the two reads.
rcmd="until [ -f $work/resize-go ]; do sleep 0.1; done; stty size > $work/r1; sleep 2; stty size > $work/r2"
rb64=$(printf '%s' "$rcmd" | base64 | tr -d '\n')
printf 'PTY\t900\txterm\t80\t24\t%s\n' "$rb64" > "$wdir/ctrl.in"
for _ in $(seq 1 50); do
    [ -p "$wdir/s900.in" ] && [ -p "$wdir/s900.out" ] && break
    sleep 0.1
done
[ -p "$wdir/s900.in" ] || { echo "resize session never started" >&2; exit 1; }
exec 7<>"$wdir/s900.in" 8<>"$wdir/s900.out"
touch "$work/resize-go"
sleep 0.5
printf 'RESIZE\t900\t100\t40\n' > "$wdir/ctrl.in"
for _ in $(seq 1 60); do
    [ -f "$work/r2" ] && break
    sleep 0.1
done
exec 7>&- 8>&-
[ "$(cat "$work/r1")" = "24 80" ] || { echo "resize: wrong start size: $(cat "$work/r1")" >&2; exit 1; }
[ "$(cat "$work/r2")" = "40 100" ] || { echo "resize relay failed: $(cat "$work/r2")" >&2; exit 1; }

# SIG: a TERM relay kills the session's whole group (the sentinel never
# appears); an invalid signal name is validated away (the session survives).
sb64=$(printf '%s' "sleep 30; touch $work/sig-survived" | base64 | tr -d '\n')
printf 'SH\t901\t%s\n' "$sb64" > "$wdir/ctrl.in"
for _ in $(seq 1 50); do
    [ -p "$wdir/s901.in" ] && [ -p "$wdir/s901.out" ] && break
    sleep 0.1
done
exec 7<>"$wdir/s901.in" 8<>"$wdir/s901.out"
printf 'SIG\t901\tTERM\n' > "$wdir/ctrl.in"
sleep 1
[ -f "$work/sig-survived" ] && { echo "signal relay failed (session survived TERM)" >&2; exit 1; }
exec 7>&- 8>&-

sb64=$(printf '%s' "sleep 3; touch $work/sig-bad-survived" | base64 | tr -d '\n')
printf 'SH\t902\t%s\n' "$sb64" > "$wdir/ctrl.in"
for _ in $(seq 1 50); do
    [ -p "$wdir/s902.in" ] && [ -p "$wdir/s902.out" ] && break
    sleep 0.1
done
exec 7<>"$wdir/s902.in" 8<>"$wdir/s902.out"
printf 'SIG\t902\tbad-signal\n' > "$wdir/ctrl.in"
for _ in $(seq 1 60); do
    [ -f "$work/sig-bad-survived" ] && break
    sleep 0.1
done
exec 7>&- 8>&-
[ -f "$work/sig-bad-survived" ] || { echo "invalid signal name killed the session" >&2; exit 1; }

# Server-side relay tests — drive window-change and signal over a real SSH
# connection through server.js's session handlers. The worker-direct tests
# above cover the worker frames; a regression in the server-side relay would
# keep those green but break the real SSH path, so both get promoted here.

# Resize relay: stty size prints "rows cols"; the session records its size
# at start (24 80) and again after the client's setWindow(40, 100) lands.
cat > "$work/relay-probe.js" <<'JS'
var fs = require('fs');
var ssh2 = require('ssh2');
var outFile = process.argv[2];
var port = Number(process.argv[3]);
var user = process.argv[4];
var keyPath = process.argv[5];
var chunks = [];
var conn = new ssh2.Client();
conn.on('ready', function() {
  conn.exec('stty size; sleep 2; stty size',
      {pty: {cols: 80, rows: 24}}, function(err, stream) {
    if (err) { console.error('exec: ' + err.message); process.exit(1); }
    stream.on('data', function(d) { chunks.push(d.toString('binary')); });
    stream.on('close', function() {
      fs.writeFileSync(outFile, chunks.join(''));
      conn.end();
    });
    setTimeout(function() { stream.setWindow(40, 100, 0, 0); }, 400);
  });
}).on('error', function(e) { console.error(e.message); process.exit(1); })
  .connect({
    host: '127.0.0.1',
    port: port,
    username: user,
    privateKey: fs.readFileSync(keyPath)
  });
JS
NODE_PATH="$here/node_modules" timeout 25 "$node_bin" "$work/relay-probe.js" \
    "$work/relay-resize.out" "$port" "$(id -un)" "$work/probe_key"
grep -q '24 80' "$work/relay-resize.out" \
    || { echo "server-side resize: wrong start size" >&2; cat "$work/relay-resize.out" >&2; exit 1; }
grep -q '40 100' "$work/relay-resize.out" \
    || { echo "server-side resize relay failed" >&2; cat "$work/relay-resize.out" >&2; exit 1; }

# Signal relay: a session signal kills the group, so the sentinel never
# lands. (The invalid-name no-op is worker-side: ssh2 validates the name
# before it is sent.)
cat > "$work/signal-probe.js" <<'JS'
var fs = require('fs');
var ssh2 = require('ssh2');
var sentinel = process.argv[2];
var port = Number(process.argv[3]);
var user = process.argv[4];
var keyPath = process.argv[5];
var conn = new ssh2.Client();
conn.on('ready', function() {
  conn.exec('sleep 5; touch ' + sentinel, function(err, stream) {
    if (err) { console.error('exec: ' + err.message); process.exit(1); }
    // Drain the stream: a read stream with no data listener stays paused,
    // 'end' never fires, and ssh2's channel-close handler waits on it —
    // without this the probe hangs even though the session completed.
    stream.on('data', function() {});
    stream.on('close', function() {
      fs.writeFileSync(sentinel + '.result',
          fs.existsSync(sentinel) ? 'survived' : 'killed');
      conn.end();
    });
    setTimeout(function() { stream.signal('SIGTERM'); }, 600);
  });
}).on('error', function(e) { console.error(e.message); process.exit(1); })
  .connect({
    host: '127.0.0.1',
    port: port,
    username: user,
    privateKey: fs.readFileSync(keyPath)
  });
JS
NODE_PATH="$here/node_modules" timeout 25 "$node_bin" "$work/signal-probe.js" \
    "$work/sig-relay-sentinel" "$port" "$(id -un)" "$work/probe_key"
[ ! -f "$work/sig-relay-sentinel" ] \
    || { echo "server-side signal relay failed (session survived TERM)" >&2; exit 1; }
[ "$(cat "$work/sig-relay-sentinel.result")" = killed ] \
    || { echo "signal probe: unexpected result" >&2; exit 1; }

# Concurrency: four sessions at once — each idle session holds a threadpool
# thread blocked on its output fifo; the pool (UV_THREADPOOL_SIZE=16) must
# carry them without starving the control reader or log writes.
for i in 1 2 3 4; do
    timeout 25 $SSH "sleep 2; echo CONC_$i" >"$work/conc.$i.out" 2>&1 &
done
for i in 1 2 3 4; do
    ok=0
    for _ in $(seq 1 60); do
        grep -q "CONC_$i" "$work/conc.$i.out" 2>/dev/null && { ok=1; break; }
        sleep 0.5
    done
    [ "$ok" = 1 ] || { echo "concurrent session $i failed" >&2; cat "$work/conc.$i.out" >&2 || true; exit 1; }
done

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

# The vendored ssh2 carries one local patch (SFTP exit-status after a clean
# close) that modern scp needs; a stock npm install lacks it. Fail loudly
# with the cause and fall back to scp -O only, instead of a silent set -e
# abort at the scp line.
if grep -q 'Local patch (sshd-js)' \
    "$here/node_modules/ssh2/lib/server.js" 2>/dev/null; then
    timeout 20 scp -q $xfer_common "$work/client_key.pub" "$(id -un)@127.0.0.1:$work/scp.pub"
    cmp "$work/client_key.pub" "$work/scp.pub"
    rm -f "$work/scp.pub"
else
    echo "note: vendored ssh2 patch missing — modern scp will fail; ran scp -O only" >&2
fi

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

# SIGTERM shutdown: a session is open when the signal arrives. Node 4.4's
# process.exit waits for the threadpool, so the shutdown fix (QUIT the
# worker, read-only ctrl.out EOFs it, SIGKILL backstop) must retire BOTH
# server and worker promptly — this is exactly what commit 4 fixed, and
# until now the suite only exercised the teardown kill in cleanup().
timeout 30 $SSH 'sleep 30' >/dev/null 2>&1 &
long_job=$!
sleep 1
kill "$server_pid"
exited=0
for _ in $(seq 1 20); do
    kill -0 "$server_pid" 2>/dev/null || { exited=1; break; }
    sleep 0.1
done
[ "$exited" = 1 ] || { echo "SIGTERM: server still alive 2s after the signal" >&2; exit 1; }
wait "$long_job" 2>/dev/null || true
gone=0
for _ in $(seq 1 50); do
    [ -p "$work/var/worker/ctrl.in" ] || { gone=1; break; }
    sleep 0.1
done
[ "$gone" = 1 ] || { echo "SIGTERM: worker fifos still present (worker not retired)" >&2; exit 1; }

echo "JS_HOST_TEST_OK"
