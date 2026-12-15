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
#   server -> worker:  KILL <seq>                        kill a session's group
#   server -> worker:  QUIT                              worker exits
#   worker -> server:  READY <uid> <gid> <pid>
#   worker -> server:  OK <seq> <PTY|SH>                session fifos exist
#   worker -> server:  EXIT <seq> <code>                session finished
#   worker -> server:  ERR <seq> <message>              frame/launch problem
# Session fifos live in $RUN: s<seq>.in (server writes, session reads) and
# s<seq>.out (session writes, server reads); s<seq>.pid holds the session
# process-group id used by KILL. Every side opens its fifos r+ so no open
# ever blocks and no reader/writer count can strand a fifo.
set -u
umask 077
BASE=${SSH_WORKER_BASE:-/opt/tizenpwn-ssh}
RUN=$BASE/var/worker
SCRIPT_BIN=${SSH_WORKER_SCRIPT:-/usr/bin/script}
SHELL_BIN=${SSH_WORKER_SHELL:-/bin/bash}
WD=${SSH_WORKER_HOME:-/root}
WUSER=${SSH_WORKER_USER:-root}
[ -d "$WD" ] || WD="$RUN"
mkdir -p "$RUN" 2>/dev/null || exit 1
cd "$RUN" || exit 1
rm -f ctrl.in ctrl.out worker.pid s*.in s*.out s*.pid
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
        "$RUN"/s*.in "$RUN"/s*.out "$RUN"/s*.pid
    exit 0
}
trap 'cleanup' TERM INT HUP
trap cleanup EXIT
printf '%s\n' "$$" > worker.pid
printf 'READY\t%s\t%s\t%s\n' "$(id -u)" "$(id -g)" "$$" >&9
# quote <string>: single-quote it for /bin/sh, escaping embedded quotes.
# The wrapping quotes are mandatory: an unwrapped command string would let
# the outer shell split it at the first space/semicolon and exec would run
# only the first word.
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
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
    if [ "$mode" = PTY ]; then
        if [ -n "$cmd" ]; then
            inner="cd $wdq 2>/dev/null || :; stty cols $cols rows $rows 2>/dev/null; export TERM='$term' COLUMNS='$cols' LINES='$rows'; exec $SHELL_BIN -c $sq"
        else
            inner="cd $wdq 2>/dev/null || :; stty cols $cols rows $rows 2>/dev/null; export TERM='$term' COLUMNS='$cols' LINES='$rows'; exec $SHELL_BIN -l"
        fi
    fi
    rm -f "$RUN/s$seq.in" "$RUN/s$seq.out" "$RUN/s$seq.pid"
    mkfifo -m 600 "$RUN/s$seq.in" "$RUN/s$seq.out" || {
        printf 'ERR\t%s\tmkfifo failed\n' "$seq" >&9
        return 1
    }
    printf 'WORKER_SESSION pid=%s seq=%s mode=%s\n' "$$" "$seq" "$mode"
    (
        # set -m makes the session job its own process-group leader so KILL
        # can take out the whole tree (script + child, bash + children).
        set -m
        if [ "$mode" = PTY ]; then
            env SHELL="$SHELL_BIN" "$SCRIPT_BIN" -q -e -c "$inner" /dev/null \
                < "$RUN/s$seq.in" > "$RUN/s$seq.out" 2>&1 &
        else
            /bin/bash -c "$run" < "$RUN/s$seq.in" > "$RUN/s$seq.out" 2>&1 &
        fi
        spid=$!
        printf '%s\n' "$spid" > "$RUN/s$seq.pid"
        printf 'OK\t%s\t%s\n' "$seq" "$mode" >&9
        wait "$spid" 2>/dev/null
        printf 'EXIT\t%s\t%s\n' "$seq" "$?" >&9
        rm -f "$RUN/s$seq.in" "$RUN/s$seq.out" "$RUN/s$seq.pid"
    ) &
    return 0
}
while IFS=$'\t' read -r kind seq a b c d <&8 || [ -n "$kind" ]; do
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
    KILL)
        sp=$(cat "$RUN/s$seq.pid" 2>/dev/null)
        [ -n "$sp" ] && kill -9 -- "-$sp" 2>/dev/null
        ;;
    QUIT) cleanup ;;
    *) printf 'ERR\t%s\tunknown frame %s\n' "$seq" "$kind" >&9 ;;
    esac
done