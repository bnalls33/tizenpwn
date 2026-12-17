#!/bin/bash
# tizenpwn sshd-js execution worker (bash side).
#
# Why this exists: node v4.4.3 / libuv 1.8.0 on this TV cannot spawn children
# (uv_spawn reports a uniform -13 for every target and closing the process
# handle aborts in uv_close's default case). bash CAN spawn, so server.js
# delegates every shell/exec/PTY request to this worker over two control
# FIFOs and never touches child_process itself.
#
# Started by start-sshd.sh as root:
#   SSH_WORKER_BASE=... SSH_WORKER_HOME=... \
#       setsid /bin/bash -c "$(cat ssh-exec-worker.sh)"
#
# Frame protocol (tab-separated lines over ctrl.in / ctrl.out):
#   server -> worker:  HELLO                              probe; answered READY
#   server -> worker:  PTY <seq> <term> <cols> <rows> <b64cmd>
#   server -> worker:  SH  <seq> <b64cmd>                empty b64 = login shell
#   server -> worker:  RESIZE <seq> <cols> <rows>        resize a running PTY session
#   server -> worker:  SIG <seq> <name>                  signal a session's group
#   server -> worker:  KILL <seq>                        kill a session's group
#   server -> worker:  QUIT                              worker exits
#   worker -> server:  READY <uid> <gid> <pid>
#   worker -> server:  OK <seq> <PTY|SH>                session fifos exist
#   worker -> server:  EXIT <seq> <code>                session finished
#   worker -> server:  ERR <seq> <message>              frame/launch problem
# Session fifos live in $RUN: s<seq>.in (server writes, session reads) and
# s<seq>.out (session writes, server reads); s<seq>.pid holds the session
# process-group id used by KILL and SIG. PTY sessions also get s<seq>.rs:
# the session's resize reader lives on it, and the session container writes a
# 'q' there when the session exits. Every side opens its fifos r+ so no open
# ever blocks and no reader/writer count can strand a fifo.
set -u
umask 077
BASE=${SSH_WORKER_BASE:-/opt/tizenpwn-ssh}
RUN=$BASE/var/worker
SCRIPT_BIN=${SSH_WORKER_SCRIPT:-/usr/bin/script}
SHELL_BIN=${SSH_WORKER_SHELL:-/bin/bash}
WD=${SSH_WORKER_HOME:-/root}
WUSER=${SSH_WORKER_USER:-root}
# Seconds the worker keeps the session's writer side open after the OK frame
# and defers fifo cleanup, so the listener's opens cannot race a fast exit.
GRACE=${SSH_WORKER_GRACE:-0.3}
[ -d "$WD" ] || WD="$RUN"
mkdir -p "$RUN" 2>/dev/null || exit 1
cd "$RUN" || exit 1
rm -f ctrl.in ctrl.out worker.pid s*.in s*.out s*.pid s*.rs s*.btime
mkfifo -m 600 ctrl.in ctrl.out || exit 1
exec 8<>ctrl.in
exec 9<>ctrl.out
printf 'WORKER_START pid=%s base=%s shell=%s script=%s home=%s\n' \
    "$$" "$BASE" "$SHELL_BIN" "$SCRIPT_BIN" "$WD"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME="$WD" USER="$WUSER" LOGNAME="$WUSER" SHELL="$SHELL_BIN" \
    LANG=C HISTFILE=/dev/null
cleanup() {
    trap - EXIT TERM INT HUP
    local f sp
    for f in "$RUN"/s*.pid; do
        [ -e "$f" ] || continue
        sp=$(cat "$f" 2>/dev/null)
        [ -n "$sp" ] && kill -9 -- "-$sp" 2>/dev/null
    done
    rm -f "$RUN/ctrl.in" "$RUN/ctrl.out" "$RUN/worker.pid" \
        "$RUN"/s*.in "$RUN"/s*.out "$RUN"/s*.pid "$RUN"/s*.rs \
        "$RUN"/s*.btime
    exit 0
}
trap 'cleanup' TERM INT HUP
trap cleanup EXIT
printf '%s\n' "$$" > worker.pid
printf 'READY\t%s\t%s\t%s\n' "$(id -u)" "$(id -g)" "$$" >&9
# quote <string>: bash-quoted form, re-parsed as ONE word whatever the
# command contains. printf '%q' does the escaping — one less subprocess per
# session start than the old sed pipeline. The quoting is mandatory: an
# unwrapped command string would let the outer shell split it at the first
# space/semicolon and exec would run only the first word.
quote() { printf '%q' "$1"; }
start_session() {
    # start_session <seq> <PTY|SH> <command|''> <term> <cols> <rows>
    seq=$1 mode=$2 cmd=$3 term=$4 cols=$5 rows=$6
    case "$term" in ''|*[!A-Za-z0-9._-]*) term=xterm ;; esac
    case "$cols" in ''|*[!0-9]*) cols=80 ;; esac
    case "$rows" in ''|*[!0-9]*) rows=24 ;; esac
    wdq=$(quote "$WD")
    if [ -n "$cmd" ]; then
        sq=$(quote "$cmd")
        run="cd $wdq 2>/dev/null || :; exec $SHELL_BIN -c $sq"
    else
        run="cd $wdq 2>/dev/null || :; exec $SHELL_BIN -l"
    fi
    resize_reader=''
    if [ "$mode" = PTY ]; then
        if [ -n "$cmd" ]; then
            body="exec $SHELL_BIN -c $sq"
        else
            body="exec $SHELL_BIN -l"
        fi
        # The session's resize reader: it runs under script's child, so its
        # stdin is the session's PTY and stty resizes that PTY (TIOCSWINSZ ->
        # SIGWINCH to the foreground group). RESIZE frames arrive on the
        # session's resize fifo; the container writes a 'q' there when the
        # session exits and the reader retires with it. The path expands now
        # (the inner shell has no $RUN); $rc/$rr stay for the session.
        resize_reader="( exec 4<>\"$RUN/s$seq.rs\"
while read -r rc rr <&4; do
    case \"\$rc\" in \"\"|*[!0-9]*) break ;; esac
    # -f /dev/tty: a background job's stdin is /dev/null when job control is
    # off (bash), so stty must name the session's tty explicitly — /dev/tty is
    # the session's PTY under both GNU script (TV) and the host's pty shim.
    stty -f /dev/tty cols \"\$rc\" rows \"\$rr\" 2>/dev/null || :
done ) & "
        inner="cd $wdq 2>/dev/null || :; $resize_reader stty cols $cols rows $rows 2>/dev/null; export TERM='$term' COLUMNS='$cols' LINES='$rows'; $body"
    fi
    rm -f "$RUN/s$seq.in" "$RUN/s$seq.out" "$RUN/s$seq.pid" "$RUN/s$seq.rs"
    mkfifo -m 600 "$RUN/s$seq.in" "$RUN/s$seq.out" || {
        printf 'ERR\t%s\tmkfifo failed\n' "$seq" >&9
        return 1
    }
    if [ "$mode" = PTY ]; then
        mkfifo -m 600 "$RUN/s$seq.rs" || {
            printf 'ERR\t%s\tmkfifo failed\n' "$seq" >&9
            return 1
        }
    fi
    printf 'WORKER_SESSION pid=%s seq=%s mode=%s\n' "$$" "$seq" "$mode"
    (
        # set -m makes the session job its own process-group leader so KILL
        # and a relayed signal can take out the whole tree (script + child,
        # bash + children, the resize reader).
        set -m
        # Pre-open both session fifos (r+ never waits for a peer) so the
        # child's redirect opens resolve instantly and the OK frame means
        # "redirects exist" — the server's subsequent opens cannot wedge the
        # event loop on a missing peer. The container's copies retire right
        # after OK; the child drops its inherited copies too (7>&- 8>&-): an
        # inherited r+ fd on s<seq>.in is a live write side, so the session's
        # stdin would never see the server's EOF and scp -t would hang on the
        # closed channel waiting for input that is already done.
        exec 7<>"$RUN/s$seq.in"
        exec 8<>"$RUN/s$seq.out"
        if [ "$mode" = PTY ]; then
            # r+ so this open never waits for a peer; the container writes the
            # reader's 'q' here once the session exits.
            exec 6<>"$RUN/s$seq.rs"
            env SHELL="$SHELL_BIN" "$SCRIPT_BIN" -q -e -c "$inner" /dev/null \
                < "$RUN/s$seq.in" > "$RUN/s$seq.out" 2>&1 7>&- 8>&- &
        else
            /bin/bash -c "$run" < "$RUN/s$seq.in" > "$RUN/s$seq.out" 2>&1 7>&- 8>&- &
        fi
        spid=$!
        printf '%s\n' "$spid" > "$RUN/s$seq.pid"
        # Group start time (field 22 of /proc/stat): KILL/SIG/RESIZE re-check
        # it, so a stale pid file plus pid reuse cannot signal (or resize) an
        # unrelated group as root. Empty where /proc is absent — the host
        # test runs on macOS, where the check degrades to kill -0 alone.
        awk '{print $22}' "/proc/$spid/stat" > "$RUN/s$seq.btime" 2>/dev/null || :
        printf 'OK\t%s\t%s\n' "$seq" "$mode" >&9
        # Grace window for the listener's opens. A trivial command can exit
        # before the server reads this OK frame — frame delivery on node 4.4
        # takes longer than the command runs — and the server's opens then
        # race this worker's cleanup: the output fifo's read-only open finds
        # no writer and blocks the event loop until the listener wedges, or
        # the rm beats the open and the session reports ENOENT (rc=1) instead
        # of its real exit status. Keep the writer side (fd 8) open and defer
        # the cleanup by GRACE seconds so both opens land inside the window.
        # fd 7 still closes immediately: an inherited r+ writer on stdin
        # would keep scp -t waiting for an EOF that already arrived.
        exec 7>&-
        sleep "$GRACE" 2>/dev/null || :
        exec 8>&-
        wait "$spid" 2>/dev/null
        printf 'EXIT\t%s\t%s\n' "$seq" "$?" >&9
        if [ "$mode" = PTY ]; then
            printf 'q\n' >&6 2>/dev/null || :
            exec 6>&- 2>/dev/null || :
            rm -f "$RUN/s$seq.rs"
        fi
        sleep "$GRACE" 2>/dev/null || :
        rm -f "$RUN/s$seq.in" "$RUN/s$seq.out" "$RUN/s$seq.pid" \
            "$RUN/s$seq.btime"
    ) &
    return 0
}
# session_alive <seq>: true when s<seq>.pid names a live process AND the
# group's recorded start time still matches (the pid-reuse check; empty
# btime files degrade to kill -0 alone, e.g. the macOS host test). Sets
# $sp for the caller's signal/kill.
session_alive() {
    sp=$(cat "$RUN/s$1.pid" 2>/dev/null)
    [ -n "$sp" ] || return 1
    kill -0 "$sp" 2>/dev/null || return 1
    bt=$(cat "$RUN/s$1.btime" 2>/dev/null)
    now=$(awk '{print $22}' "/proc/$sp/stat" 2>/dev/null)
    if [ -n "$bt" ] && [ -n "$now" ] && [ "$bt" != "$now" ]; then
        return 1
    fi
    return 0
}
while IFS=$'\t' read -r kind seq a b c d <&8 || [ -n "$kind" ]; do
    # seq is interpolated into file paths; ctrl.in is root-0600 so this is
    # not exploitable today, but the guard removes the path-traversal class
    # entirely. HELLO/QUIT carry no seq.
    if [ "$kind" != HELLO ] && [ "$kind" != QUIT ]; then
        case "$seq" in
        ''|*[!0-9]*) printf 'ERR\t%s\tinvalid seq\n' "$seq" >&9; continue ;;
        esac
    fi
    case "$kind" in
    HELLO)
        printf 'READY\t%s\t%s\t%s\n' "$(id -u)" "$(id -g)" "$$" >&9
        ;;
    PTY)
        start_session "$seq" PTY \
            "$(printf '%s' "$d" | base64 -d 2>/dev/null)" "$a" "$b" "$c"
        ;;
    SH)
        start_session "$seq" SH \
            "$(printf '%s' "$a" | base64 -d 2>/dev/null)" "" "" ""
        ;;
    RESIZE)
        # Relay of a window-change request: cols/rows for a running PTY
        # session, written to its resize fifo (the session's reader applies
        # stty). Only while the session lives — an open for write would
        # otherwise wait for a reader that is gone. NOTE: this single worker
        # loop writing the fifo cannot block today only because the session
        # container holds fd 6 on s<seq>.rs for the session's whole life;
        # closing that fd earlier would wedge the dispatcher here.
        if session_alive "$seq"; then
            printf '%s %s\n' "$a" "$b" >"$RUN/s$seq.rs" 2>/dev/null || :
        fi
        ;;
    SIG)
        # Relay of an SSH signal request: to the session's process group, so
        # the whole tree (script + child, bash + children) gets it. The name
        # is validated — kill -s takes a bare alnum name (SIGINT or INT).
        if session_alive "$seq"; then
            case "$a" in
            ''|*[!A-Za-z0-9]*) : ;;
            *) kill -s "$a" -- "-$sp" 2>/dev/null ;;
            esac
        fi
        ;;
    KILL)
        # Liveness + start-time check first: a stale pid file plus pid reuse
        # would SIGKILL an unrelated process group as root.
        if session_alive "$seq"; then
            kill -9 -- "-$sp" 2>/dev/null
        fi
        ;;
    QUIT) cleanup ;;
    *) printf 'ERR\t%s\tunknown frame %s\n' "$seq" "$kind" >&9 ;;
    esac
done