#!/bin/sh
# Idempotent sshd-js starter; run at boot (canary marker) and by hand.
BASE=/opt/tizenpwn-ssh
PIDF=$BASE/var/sshd.pid
LOG=$BASE/var/sshd.log
LOCK=$BASE/var/start.lock
if [ -f "$PIDF" ]; then
    old=$(cat "$PIDF" 2>/dev/null)
    # A reused pid must not fool the check: the real supervisor's cmdline
    # carries its script text; an impostor's does not.
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
        if grep -q tizenpwn-ssh "/proc/$old/cmdline" 2>/dev/null; then
            exit 0
        fi
        # An impostor holds the pid slot: retire it so the real supervisor
        # can start. (A dead pid needs no kill — the pidfile is rewritten.)
        kill "$old" 2>/dev/null || :
    fi
fi
mkdir -p "$BASE/var" "$BASE/var/worker" 2>/dev/null || :
# Concurrent-invocation guard: the boot canary and a manual run must not
# stack supervisors fighting over port 2222. mkdir is atomic; the lock
# records the holder so a crashed holder's lock is reclaimable, and a live
# holder means another start-sshd.sh is mid-start (wait for its pidfile,
# then defer to it).
got_lock=0
i=0
while [ "$i" -lt 12 ]; do
    if mkdir "$LOCK" 2>/dev/null; then got_lock=1; break; fi
    holder=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$holder" ] && kill -0 "$holder" 2>/dev/null; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            [ -f "$PIDF" ] && exit 0
            sleep 1
        done
        got_lock=1
        break
    fi
    # Stale lock (holder dead, or an empty lock mid-write): reclaim, retry.
    rm -f "$LOCK/pid" 2>/dev/null || :
    rmdir "$LOCK" 2>/dev/null || :
    i=$((i + 1))
done
[ "$got_lock" = 1 ] || exit 0
printf '%s\n' "$$" > "$LOCK/pid" 2>/dev/null || :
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
    # True when the recorded worker pid is the REAL worker: alive, with its
    # script text in the cmdline, and with control FIFOs present. A pid alone
    # can be an impostor (pid reuse), and stale FIFOs survive a SIGKILLed
    # worker — node would open them with no writer (a blocking open that
    # wedges the event loop before any log line).
    worker_is_live() {
        [ -f "$RUN/worker.pid" ] || return 1
        w=$(cat "$RUN/worker.pid" 2>/dev/null)
        [ -n "$w" ] || return 1
        kill -0 "$w" 2>/dev/null || return 1
        grep -q WORKER_START "/proc/$w/cmdline" 2>/dev/null || return 1
        [ -p "$RUN/ctrl.in" ] && [ -p "$RUN/ctrl.out" ] || return 1
        return 0
    }
    ensure_worker() {
        worker_is_live && return 0
        mkdir -p "$RUN" 2>/dev/null || :
        SSH_WORKER_BASE="$BASE" SSH_WORKER_HOME="$HOME_DIR" \
            setsid /bin/bash -c "$(cat "$BASE/ssh-exec-worker.sh")" \
            >> "$LOG" 2>&1 &
        i=0
        while [ "$i" -lt 20 ]; do
            # Wait for the NEW worker (pid + cmdline + fresh FIFOs), not
            # mere FIFO existence: a SIGKILLed previous worker leaves stale
            # FIFOs behind, and the worker recreates them a moment after it
            # starts.
            worker_is_live && return 0
            sleep 1
            i=$((i + 1))
        done
        printf "supervisor: worker fifo timeout\n" >> "$LOG"
    }
    while :; do
        ensure_worker
        # Idle session readers each hold a threadpool thread blocked on
        # their fifo; widen the pool so they cannot starve log writes.
        # server.js caps open sessions below the pool ceiling (MAX_SESSIONS)
        # so the pool cannot exhaust.
        UV_THREADPOOL_SIZE=16 /usr/bin/node "$BASE/server.js" \
            --listen 0.0.0.0:2222 \
            --host-key "$BASE/etc/ssh_host_rsa_key" \
            --authorized-keys "$BASE/etc/authorized_keys" \
            --log "$LOG" \
            --pid-file "" \
            --user root \
            --home "$HOME_DIR" \
            --shell /bin/bash \
            --worker-run "$RUN" >> "$LOG" 2>&1
        rc=$?
        if [ "$rc" = 3 ]; then
            # Another listener already owns port 2222 (a concurrent starter
            # slipped through the lock): retire instead of fighting it.
            printf "supervisor: port already served; retiring\n" >> "$LOG"
            exit 0
        fi
        printf "supervisor: sshd exited (rc=%s); restarting in 2s\n" "$rc" >> "$LOG"
        sleep 2
    done
' >> "$LOG" 2>&1 &
# Release the start lock now that the supervisor is launched; it owns the
# pidfile from here on.
rm -f "$LOCK/pid" 2>/dev/null || :
rmdir "$LOCK" 2>/dev/null || :
sleep 1
chmod 644 "$LOG" 2>/dev/null || :