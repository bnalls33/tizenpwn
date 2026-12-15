#!/bin/sh
# Idempotent sshd-js starter; run at boot (canary marker) and by hand.
BASE=/opt/tizenpwn-ssh
PIDF=$BASE/var/sshd.pid
LOG=$BASE/var/sshd.log
if [ -f "$PIDF" ]; then
    old=$(cat "$PIDF" 2>/dev/null)
    # A reused pid must not fool the check: the real supervisor's cmdline
    # carries its script text; an impostor's does not.
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null && \
       grep -q tizenpwn-ssh "/proc/$old/cmdline" 2>/dev/null; then
        exit 0
    fi
fi
mkdir -p "$BASE/var" "$BASE/var/worker" 2>/dev/null || :
HOME_DIR=/root
[ -d "$HOME_DIR" ] || HOME_DIR="$BASE/var"
# Supervisor loop: ensure the bash execution worker is up, then run the node
# listener; restart both if either dies. node 4.x libuv aborts can still kill
# the listener, and the worker cannot spawn for node, so the worker is
# re-checked before every node start. The supervisor owns the pid file;
# server.js runs with --pid-file "" so it never clobbers or unlinks it.
HOME_DIR="$HOME_DIR" setsid /bin/sh -c '
    BASE=/opt/tizenpwn-ssh
    LOG=$BASE/var/sshd.log
    PIDF=$BASE/var/sshd.pid
    RUN=$BASE/var/worker
    printf "%s\n" "$$" > "$PIDF"
    chmod 644 "$PIDF" 2>/dev/null || :
    ensure_worker() {
        if [ -f "$RUN/worker.pid" ]; then
            w=$(cat "$RUN/worker.pid" 2>/dev/null)
            # A pid alone can be an impostor: a reused pid answers kill -0
            # and stale control FIFOs persist on /opt. Only the real worker
            # cmdline carries its script text (WORKER_START); an impostor
            # cmdline does not.
            if [ -n "$w" ] && kill -0 "$w" 2>/dev/null && \
               grep -q WORKER_START "/proc/$w/cmdline" 2>/dev/null && \
               [ -p "$RUN/ctrl.in" ] && [ -p "$RUN/ctrl.out" ]; then
                return 0
            fi
        fi
        mkdir -p "$RUN" 2>/dev/null || :
        SSH_WORKER_BASE="$BASE" SSH_WORKER_HOME="$HOME_DIR" \
            setsid /bin/bash -c "$(cat "$BASE/ssh-exec-worker.sh")" \
            >> "$LOG" 2>&1 &
        i=0
        while [ "$i" -lt 20 ]; do
            if [ -p "$RUN/ctrl.in" ] && [ -p "$RUN/ctrl.out" ]; then
                return 0
            fi
            sleep 1
            i=$((i + 1))
        done
        printf "supervisor: worker fifo timeout\n" >> "$LOG"
    }
    while :; do
        ensure_worker
        # Idle session readers each hold a threadpool thread blocked on
        # their fifo; widen the pool so they cannot starve log writes.
        UV_THREADPOOL_SIZE=16 /usr/bin/node "$BASE/server.js" \
            --listen 0.0.0.0:2222 \
            --host-key "$BASE/etc/ssh_host_rsa_key" \
            --authorized-keys "$BASE/etc/authorized_keys" \
            --log "$LOG" \
            --pid-file "" \
            --user root \
            --home "$HOME_DIR" \
            --shell /bin/bash \
            --script /usr/bin/script \
            --worker-run "$RUN" \
            --log-commands >> "$LOG" 2>&1
        printf "supervisor: sshd exited; restarting in 2s\n" >> "$LOG"
        sleep 2
    done
' >> "$LOG" 2>&1 &
sleep 1
chmod 644 "$LOG" 2>/dev/null || :
