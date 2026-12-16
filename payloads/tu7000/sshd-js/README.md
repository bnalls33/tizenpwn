# TU7000 pure-JS SSH daemon

Status: live and persistent. The worker backend (below) executes all
shell/exec/PTY; the service auto-starts at cold boot and SSH answers without
a Remote PC run. Host suite green; cold-boot persistence verified. See
[`docs/TU7000_PERSISTENCE_STATUS.md`](../../../docs/TU7000_PERSISTENCE_STATUS.md).

This daemon exists because UEP blocks unsigned native code on the target,
including `.so` `dlopen` and unsigned binaries run through `ld.so`. The target's
signed Node 4.4.3 runtime can execute JavaScript as data, so the SSH server is
implemented in JS:

- `ssh2@0.8.9` server, vendored under `node_modules`;
- key-only public-key auth;
- one allowed user, default `root`;
- exec and PTY shell (`/usr/bin/script` provides the PTY);
- SFTP served by `ssh2-streams`;
- modern `scp` (SFTP) and legacy `scp -O`;
- no password, keyboard-interactive, certificate, or no-auth login;
- no port forwarding, agent forwarding, X11, or tunnels;
- logs to a file or stderr, never to the SSH channel.

## Worker backend (Node 4.4 spawn abort)

On the target's Node v4.4.3 / libuv 1.8.0, `child_process.spawn` aborts the
process — `uv_close: Assertion '0' failed` (rc=134) — and the child never
executes, so every exec/PTY session (and the remote `scp -t` of a legacy
transfer) would die on the first remote command. SFTP is the exception:
`ssh2-streams` serves it in-process, so it never spawned anything and never
hit the abort. The abort is in the shared libuv layer: `ProcessWrap` never calls
`uv_process_init`, so the process handle type stays `UV_UNKNOWN` until
`uv_spawn`, and `uv_close` then hits `default: assert(0)`. A fresh `Process`
closed without spawning crashes too, and the child never runs — so the crash
is sidestepped, not root-caused.

`server.js` therefore drops `child_process` entirely and delegates all
shell/exec/PTY to a **resident bash worker** (`ssh-exec-worker.sh`, started via
`setsid /bin/bash -c` — the same executor path as the Route D root route) over
control FIFOs (`ctrl.in`/`ctrl.out` plus a per-session `s<N>.in`/`s<N>.out`).
The session stdout FIFO is opened `'r'` and its fds close only from the
reader's `'end'` handler. `UV_THREADPOOL_SIZE=16` is set on the server and the
route process, and the server caps concurrent sessions (`MAX_SESSIONS = 14`)
so the pool cannot exhaust. The worker's `quote()` (`printf '%q'`) re-parses a
command as one word whatever it contains, so multi-command exec works.
`start-sshd.sh` retires an impostor pidfile holder (cmdline-checked), takes an
atomic start lock against concurrent invocations, and `ensure_worker` waits
for the NEW worker (pid + cmdline + fresh control FIFOs) before starting node;
a listener that exits rc=3 (port already served) retires instead of fighting
a concurrent starter.

This keeps `ssh2`'s external SSH contract unchanged — only the internal
execution path differs — so the host suite (exec, PTY, login-shell PTY,
exit-code propagation, SFTP, SCP both modes, auth rejection, SIGTERM) is the
regression gate.

## Target constraints and key types

- Node must be the target's **v4.4.3** (or another Node supported by
  `ssh2@0.8.9`). The file starts with `Buffer` compatibility shims for Node 4.4.
- The host key must be an **RSA private key in PEM**. Node 4's OpenSSL/`ssh2`
  stack cannot parse the ECDSA/Ed25519 private-key formats used for host keys.
- Client keys: **ECDSA** works without extra client flags. **RSA** works with
  `-o PubkeyAcceptedAlgorithms=+ssh-rsa`. **Ed25519 client keys did not
  authenticate** with this stack.
- Modern OpenSSH clients need `-o HostKeyAlgorithms=+ssh-rsa` for the RSA host
  key. KEX `diffie-hellman-group14-sha256` works without an override.
- PTY sessions start at 80x24. `window-change` is relayed end to end: the
  server writes a `RESIZE` frame and the session's resize reader applies `stty`
  to the PTY (verified `24 80` → `40 100` mid-session over real SSH).

## Why the vendored `ssh2` is patched

The SFTP subsystem in `ssh2@0.8.9` closes the channel without an
`exit-status`. Modern `scp` transfers the file but exits 1. The vendored
`node_modules/ssh2/lib/server.js` exposes the SFTP channel and sends
`exit-status 0` after a clean close. Do not replace the vendored tree with an
unpatched npm install without re-applying that change.

The change is committed as `ssh2-sftp-exit-status.patch` (a stock-vs-vendored
diff touching `lib/server.js` only). `node_modules` is gitignored; reinstall
and re-apply with:

```console
npm install --no-audit --no-fund
patch -p1 -d node_modules < ssh2-sftp-exit-status.patch
```

`test_host.sh` preflights the patch marker and, when it is missing, says so
and exercises legacy `scp -O` only instead of aborting silently at the modern
`scp` line.

## Run

The listener needs the worker, so the supported entry point is
`start-sshd.sh` (boot canary and manual runs): it retires an impostor pidfile,
takes a start lock, starts the worker, and supervises `server.js` (restart on
exit, retire on rc=3). It passes `--worker-run` and owns the pidfile; the
server runs with `--pid-file ""` so it never clobbers it.

```console
/opt/tizenpwn-ssh/start-sshd.sh
```

Direct invocation works once the worker is running (same FIFOs):

```console
UV_THREADPOOL_SIZE=16 node server.js \
  --listen 0.0.0.0:2222 \
  --host-key /opt/tizenpwn-ssh/etc/ssh_host_rsa_key \
  --authorized-keys /opt/tizenpwn-ssh/etc/authorized_keys \
  --log /opt/tizenpwn-ssh/var/sshd.log \
  --pid-file "" \
  --user root \
  --home /root \
  --shell /bin/bash \
  --worker-run /opt/tizenpwn-ssh/var/worker
```

With no worker running, the server retries the control-FIFO open 5 times (1 s
apart) and then exits rc=1 for the supervisor's restart loop. `--verbose`
adds the per-chunk debug lines (off by default, so the log stays small);
`--log-commands` additionally logs each remote command. Both are opt-in — the
production start passes neither and the log stays `0644` without commands in
it. The worker owns the script path (`SSH_WORKER_SCRIPT`); there is no
`--script` flag.

The host key and `authorized_keys` must be owned by the server user and must
not be group- or world-accessible. `--log -` writes to stderr; otherwise a
1 MiB rotating log is kept.

## Host test

```console
./test_host.sh                                   # host node
NODE=/path/to/node-v4.4.3/bin/node ./test_host.sh # target node
```

The suite needs `timeout`, `seq`, and the OpenSSH tools on PATH, plus the
patched vendored `ssh2` (see above; without the patch it says so and tests
legacy `scp -O` only). On macOS it emulates GNU `script` with a pty shim; the
TV runs real GNU `script`. Coverage: exec, PTY, login-shell PTY, exit-code
propagation, worker-direct RESIZE/SIG relay frames, server-side `window-change`
and signal relay (ssh2 client probes), four concurrent sessions, SFTP, modern
`scp` and legacy `scp -O`, password/keyless rejection, and SIGTERM shutdown
with a session open (server and worker must both retire). `JS_HOST_TEST_OK`
is the pass signal.

## Client examples

```console
# ECDSA client key, RSA host key
ssh -i ~/.ssh/tizenpwn_tv \
  -o HostKeyAlgorithms=+ssh-rsa \
  -o IdentitiesOnly=yes \
  -p 2222 root@TV 'id; uname -a'

# SFTP/SCP use the same host-key flag
sftp -i ~/.ssh/tizenpwn_tv -P 2222 \
  -o HostKeyAlgorithms=+ssh-rsa root@TV
scp -i ~/.ssh/tizenpwn_tv -P 2222 \
  -o HostKeyAlgorithms=+ssh-rsa local-file root@TV:/tmp/
```

## Security

This is a persistent root backdoor by design. Use a dedicated ECDSA/RSA key,
trusted LAN/VPN only, and never expose port 2222 to the Internet. Node 4.4.3 is
end-of-life; the server is a custom JS implementation, not OpenSSH or Dropbear.
No UEP change or firmware modification is made.

## Licensing

The daemon source is part of this repository (Unlicense). Vendored dependencies
retain their licenses:

- `ssh2`, `ssh2-streams`, `asn1`, `streamsearch`: MIT
- `bcrypt-pbkdf`: BSD-style (Blowfish portions; see its `LICENSE`)
- `safer-buffer`: MIT
- `tweetnacl`: public domain / Unlicense

See the `LICENSE` files under `node_modules/`.
