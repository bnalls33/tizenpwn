// Node 4 compatibility shims. The target's signed Node is v4.4.3.
(function() {
  var needsFrom = false;
  try { Buffer.from('x', 'ascii'); } catch (error) { needsFrom = true; }
  function from(value, encoding) {
    if (Buffer.isBuffer(value)) {
      var copy = new Buffer(value.length);
      value.copy(copy);
      return copy;
    }
    if (Array.isArray(value)) return new Buffer(value);
    if (value && value.buffer && value.byteLength !== undefined) {
      return new Buffer(value);
    }
    return new Buffer(value, encoding);
  }
  function alloc(size, fill) {
    var buffer = new Buffer(size);
    if (fill !== undefined) buffer.fill(fill);
    return buffer;
  }
  function allocUnsafe(size) { return new Buffer(size); }
  if (needsFrom) {
    Object.defineProperty(Buffer, 'from', { value: from, writable: true, configurable: true });
  }
  if (typeof Buffer.alloc !== 'function') {
    Object.defineProperty(Buffer, 'alloc', { value: alloc, writable: true, configurable: true });
  }
  if (typeof Buffer.allocUnsafe !== 'function') {
    Object.defineProperty(Buffer, 'allocUnsafe', { value: allocUnsafe, writable: true, configurable: true });
  }
})();

var fs = require('fs');
var crypto = require('crypto');
var path = require('path');
var ssh2 = require('ssh2');
var utils = ssh2.utils;
var SFTPStream = require('ssh2-streams').SFTPStream;
var STATUS = ssh2.SFTP_STATUS_CODE;
var OPEN_MODE = ssh2.SFTP_OPEN_MODE;

var config = {
  listen: '0.0.0.0:2222',
  hostKey: '/opt/tizenpwn-ssh/etc/ssh_host_rsa_key',
  authorizedKeys: '/opt/tizenpwn-ssh/etc/authorized_keys',
  log: '/opt/tizenpwn-ssh/var/sshd.log',
  pidFile: '/opt/tizenpwn-ssh/var/sshd.pid',
  user: 'root',
  shell: '/bin/bash',
  home: '/root',
  workerRun: '/opt/tizenpwn-ssh/var/worker',
  logCommands: false,
  verbose: false
};

function parseArgs(argv) {
  for (var i = 2; i < argv.length; i++) {
    var arg = argv[i];
    if (arg === '--version') { console.log('tizenpwn-sshd-js 0.2.0'); process.exit(0); }
    if (arg === '--log-commands') { config.logCommands = true; continue; }
    if (arg === '--verbose') { config.verbose = true; continue; }
    var value = argv[++i];
    switch (arg) {
      case '--listen': config.listen = value; break;
      case '--host-key': config.hostKey = value; break;
      case '--authorized-keys': config.authorizedKeys = value; break;
      case '--log': config.log = value; break;
      case '--pid-file': config.pidFile = value; break;
      case '--user': config.user = value; break;
      case '--shell': config.shell = value; break;
      case '--home': config.home = value; break;
      case '--worker-run': config.workerRun = value; break;
      default:
        console.error('unknown argument: ' + arg);
        process.exit(2);
    }
  }
}

parseArgs(process.argv);

function writeLine(line) {
  var text = new Date().toISOString() + ' ' + line + '\n';
  try {
    if (config.log !== '-') {
      var directory = path.dirname(config.log);
      if (!fs.existsSync(directory)) fs.mkdirSync(directory, 0700);
      try {
        if (fs.statSync(config.log).size > 1048576) {
          fs.renameSync(config.log, config.log + '.1');
        }
      } catch (ignore) {}
      fs.appendFileSync(config.log, text);
    } else {
      process.stderr.write(text);
    }
  } catch (error) {
    process.stderr.write('log error: ' + error.message + '\n');
  }
}

function log(message) { writeLine(message); }

// Verbose-only diagnostics. Per-chunk/per-frame detail used to log
// unconditionally (~390 lines per 3 MB of exec output, all synchronous on
// the event loop); --verbose opts back in.
function dbg(message) {
  if (config.verbose) writeLine(message);
}

function requirePrivateFile(filename) {
  var stat = fs.statSync(filename);
  if (stat.mode & 077) {
    throw new Error(filename + ' must not be group- or world-accessible');
  }
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error(filename + ' must be owned by the server user');
  }
}

function loadAuthorizedKeys(filename) {
  requirePrivateFile(filename);
  var text = fs.readFileSync(filename, 'utf8');
  var keys = [];
  var lines = text.split('\n');
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, '');
    if (!line || line.charAt(0) === '#') continue;
    keys.push(utils.parseKey(line));
  }
  if (!keys.length) throw new Error('authorized_keys contains no keys');
  return keys;
}

function fingerprint(data) {
  return crypto.createHash('sha256').update(data).digest('base64')
    .replace(/=+$/, '');
}

function modeString(mode) {
  var type = '-';
  if ((mode & 0170000) === 0040000) type = 'd';
  else if ((mode & 0170000) === 0120000) type = 'l';
  var text = type;
  var bits = [0400, 0200, 0100, 0040, 0020, 0010, 0004, 0002, 0001];
  var chars = ['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'];
  for (var i = 0; i < bits.length; i++) {
    text += (mode & bits[i]) ? chars[i] : '-';
  }
  return text;
}

function attrsFromStats(stats) {
  return {
    mode: stats.mode,
    uid: stats.uid,
    gid: stats.gid,
    size: stats.size,
    atime: Math.floor(stats.atime.getTime() / 1000),
    mtime: Math.floor(stats.mtime.getTime() / 1000)
  };
}

function longname(name, stats) {
  return modeString(stats.mode) + ' 1 ' + stats.uid + ' ' + stats.gid + ' ' +
    stats.size + ' ' + stats.mtime.toUTCString() + ' ' + name;
}

function openFlags(flags) {
  var converted = SFTPStream.flagsToString(flags);
  if (converted) return converted;
  var read = flags & OPEN_MODE.READ;
  var write = flags & OPEN_MODE.WRITE;
  var append = flags & OPEN_MODE.APPEND;
  var create = flags & OPEN_MODE.CREAT;
  var truncate = flags & OPEN_MODE.TRUNC;
  var exclusive = flags & OPEN_MODE.EXCL;
  if (read && write) {
    if (append) return 'a+';
    if (truncate) return 'w+';
    if (create) return 'a+';
    return 'r+';
  }
  if (write) {
    if (append) return 'a';
    if (exclusive) return 'wx';
    if (truncate || create) return 'w';
    return 'r+';
  }
  return 'r';
}

function statusFor(error) {
  if (!error) return STATUS.FAILURE;
  if (error.code === 'ENOENT') return STATUS.NO_SUCH_FILE;
  if (error.code === 'EACCES' || error.code === 'EPERM') {
    return STATUS.PERMISSION_DENIED;
  }
  return STATUS.FAILURE;
}

// Execution backend. This node build (v4.4.3 / libuv 1.8.0) cannot spawn
// children: uv_spawn reports a uniform -13 for every target and closing the
// process handle aborts inside uv_close. A bash worker (ssh-exec-worker.sh,
// started by start-sshd.sh before this process) does all the spawning. The
// server talks to it over two control FIFOs using plain fs reads/writes,
// which node 4 handles correctly (verified on-device).
var worker = {
  seq: 0,
  fin: null,
  fout: null,
  reader: null,
  buf: '',
  ready: false,
  helloWaiters: [],
  sessions: {}
};

// Control frames are serialized through a one-slot queue: they go to the
// libuv threadpool, and two concurrent writes can complete out of order (a
// PTY frame followed by its RESIZE could be delivered reversed, and the
// resize would land on a fifo that does not exist yet). Short writes — fs.write
// on a FIFO can write fewer bytes than requested — re-queue the remainder so
// the tab-separated line protocol never desyncs.
var workerWriteQueue = [];
var workerWriteActive = false;

function workerSend() {
  workerWriteQueue.push(
      Array.prototype.slice.call(arguments).join('\t') + '\n');
  pumpWorkerWrite();
}

function workerWriteDone(error, written, buffer) {
  workerWriteActive = false;
  if (error) {
    log('worker write error: ' + error.message);
    workerWriteQueue.shift();
  } else if (written < buffer.length) {
    workerWriteQueue[0] = buffer.slice(written).toString('utf8');
  } else {
    workerWriteQueue.shift();
  }
  pumpWorkerWrite();
}

function pumpWorkerWrite() {
  if (workerWriteActive || !workerWriteQueue.length) return;
  workerWriteActive = true;
  var data = new Buffer(workerWriteQueue[0], 'utf8');
  try {
    fs.write(worker.fin, data, 0, data.length, null, workerWriteDone);
  } catch (error) {
    workerWriteActive = false;
    log('worker write error: ' + error.message);
    workerWriteQueue.shift();
    pumpWorkerWrite();
  }
}

function workerFrame(line) {
  var fields = line.split('\t');
  var kind = fields[0];
  var session;
  if (kind === 'READY') {
    worker.ready = true;
    log('worker ready uid=' + fields[1] + ' pid=' + fields[3]);
    var waiters = worker.helloWaiters;
    worker.helloWaiters = [];
    for (var i = 0; i < waiters.length; i++) waiters[i]();
    return;
  }
  if (kind === 'OK') {
    session = worker.sessions[fields[1]];
    if (session) sessionOpened(session);
    return;
  }
  if (kind === 'EXIT') {
    session = worker.sessions[fields[1]];
    if (!session) return;
    var code = parseInt(fields[2], 10);
    dbg('session-exit seq=' + fields[1] + ' code=' + fields[2]);
    sessionFinished(session, isNaN(code) ? 1 : code);
    return;
  }
  if (kind === 'ERR') {
    // Keep the whole tab-separated remainder (a message may contain tabs),
    // and fail the affected channel: one bad session start is a per-channel
    // event, not a daemon-wide one.
    var detail = fields.length > 2 ? fields.slice(2).join('\t') : '';
    log('worker error seq=' + fields[1] + ': ' + detail);
    session = worker.sessions[fields[1]];
    if (session && !session.finished) sessionFinished(session, 1);
    return;
  }
  log('worker frame: ' + line);
}

function workerFeed(chunk) {
  worker.buf += chunk.toString('utf8');
  var newline = worker.buf.indexOf('\n');
  while (newline >= 0) {
    var line = worker.buf.slice(0, newline);
    worker.buf = worker.buf.slice(newline + 1);
    if (line) workerFrame(line);
    newline = worker.buf.indexOf('\n');
  }
}

function workerStart() {
  worker.fin = fs.openSync(config.workerRun + '/ctrl.in', 'r+');
  // Read-only, unlike ctrl.in: the server never writes ctrl.out, and a
  // read-only open gets EOF when the worker exits and closes its side —
  // which lets the blocked fifo-read thread finish. Node 4.4's process.exit
  // waits for the threadpool, so a fifo read that never EOFs hangs the exit
  // (the half-dead server after SIGTERM: shutdown ran, exit was called, the
  // process lived — the read stream kept one thread blocked forever).
  worker.fout = fs.openSync(config.workerRun + '/ctrl.out', 'r');
  // autoClose:false — the explicit closeSync calls below own this fd; a
  // stream-closed fd plus a manual close is a double close (EBADF on every
  // completed session, and on node 4.4 a raw double close can hit a reused
  // descriptor).
  worker.reader = fs.createReadStream(null, { fd: worker.fout, autoClose: false });
  worker.reader.on('data', function(chunk) {
    dbg('worker-frame-chunk bytes=' + chunk.length);
    workerFeed(chunk);
  });
  worker.reader.on('end', function() {
    dbg('worker reader end');
    // The worker closed its side of ctrl.out: it exited. Re-probe once with
    // a short timeout and exit only if it does not answer — sub-second-ish
    // recovery via the supervisor, instead of every session hanging on a
    // dead worker before the watchdog fires.
    worker.ready = false;
    workerSend('HELLO');
    setTimeout(function() {
      if (!worker.ready) {
        log('worker did not answer the re-probe; exiting for supervisor restart');
        die(1);
      } else {
        log('worker answered the re-probe; continuing');
      }
    }, 2000);
  });
  worker.reader.on('close', function() {
    dbg('worker reader close');
  });
  worker.reader.on('error', function(error) {
    log('worker reader error: ' + error.message);
  });
}

// Single exit path: QUIT the worker, release the control fds, exit. Node
// 4.4's process.exit waits for the threadpool, and a fifo read that never
// EOFs hangs the exit (the half-dead-server bug), so every exit path goes
// through here. writeSync for the QUIT: a queued fs.write would race the
// fd closes below it.
function die(code) {
  dbg('die code=' + code);
  try { fs.writeSync(worker.fin, 'QUIT\n'); } catch (ignore) {}
  try { if (worker.reader) worker.reader.destroy(); } catch (ignore) {}
  try { if (worker.fin !== null) fs.closeSync(worker.fin); } catch (ignore) {}
  try { if (worker.fout !== null) fs.closeSync(worker.fout); } catch (ignore) {}
  process.exit(code);
}

var bootRetries = 0;

function bootServer() {
  try {
    workerStart();
  } catch (error) {
    bootRetries++;
    if (bootRetries > 5) {
      // The fifos are not coming back (the worker died while the supervisor
      // waits on this process): exit for the supervisor's restart loop
      // instead of retrying forever with no listener and no log traffic.
      log('worker fifo not ready after ' + bootRetries +
          ' retries; exiting for supervisor restart');
      die(1);
    }
    log('worker fifo not ready (' + error.message + '); retrying in 1s');
    setTimeout(bootServer, 1000);
    return;
  }
  workerSend('HELLO');
  worker.helloWaiters.push(function() {
    server.listen(listenPort, listenHost, function() {
      log('listening on ' + listenHost + ':' + listenPort + ' as ' +
          config.user + '; host key SHA256:' +
          fingerprint(hostKeyObject.getPublicSSH()) + '; ' +
          keys.length + ' authorized key(s)');
    });
  });
  setTimeout(function() {
    if (!worker.ready) {
      log('worker did not answer HELLO; exiting for supervisor restart');
      die(1);
    }
  }, 5000);
}

function sessionOpened(session) {
  if (session.watchdog) {
    clearTimeout(session.watchdog);
    session.watchdog = null;
  }
  session.opened = true;
  var base = config.workerRun;
  try {
    session.fin = fs.openSync(base + '/s' + session.seq + '.in', 'r+');
  } catch (error) {
    log('session stdin open failed: ' + error.message);
    sessionFinished(session, 1);
    return;
  }
  // Read-only open: when the session closes its write end the fifo returns
  // real EOF and the reader ends; with r+ the server's own fd counts as a
  // writer, EOF never arrives and the pending read wedges every later close.
  // The open pairs with the session's "> s<seq>.out" writer open, which the
  // worker launches before sending the OK frame that triggers this.
  try {
    session.fout = fs.openSync(base + '/s' + session.seq + '.out', 'r');
  } catch (error) {
    // Fail the channel: a session that never outputs and silently skips
    // RESIZE is worse than a clear exit status.
    log('session stdout open failed: ' + error.message);
    sessionFinished(session, 1);
    return;
  }
  wireSession(session);
}

function wireSession(session) {
  var stream = session.stream;
  stream.on('error', function(error) {
    log('channel error: ' + error.message);
  });
  stream.on('data', function(chunk) {
    if (!session.fin || session.stdinClosed) return;
    // Serialize writes into the FIFO; pause the channel while one is pending
    // so a fast client cannot outrun the session's stdin buffer.
    stream.pause();
    fs.write(session.fin, chunk.toString('binary'), null, 'binary',
        function(error) {
      if (error) log('session stdin write: ' + error.message);
      if (!session.stdinClosed) stream.resume();
    });
  });
  stream.on('end', function() {
    dbg('stream end seq=' + session.seq);
    // Client EOF: drop our write side so the session sees stdin EOF.
    if (session.fin && !session.stdinClosed) {
      session.stdinClosed = true;
      fs.close(session.fin, function() {});
    }
  });
  stream.on('finish', function() {
    dbg('stream finish seq=' + session.seq);
  });
  stream.on('close', function() {
    dbg('stream close seq=' + session.seq);
    workerSend('KILL', session.seq);
    dbg('stream-close kill-sent seq=' + session.seq);
    sessionCleanup(session);
    dbg('stream-close cleanup-done seq=' + session.seq);
  });
  if (session.fout) {
    // autoClose:false — closeSessionFout owns this fd (same double-close
    // reasoning as the worker reader).
    session.reader = fs.createReadStream(null, { fd: session.fout, autoClose: false });
    session.reader.on('data', function(chunk) {
      dbg('reader data seq=' + session.seq + ' bytes=' + chunk.length);
    });
    session.reader.on('end', function() {
      dbg('reader end seq=' + session.seq);
      // Real EOF: no reads are pending, so the fd can be closed safely.
      closeSessionFout(session);
    });
    session.reader.on('close', function() {
      dbg('reader close seq=' + session.seq);
    });
    session.reader.on('error', function(error) {
      dbg('reader error seq=' + session.seq + ': ' + error.message);
    });
    session.reader.pipe(stream, { end: false });
  }
}

function sessionFinished(session, code) {
  if (session.finished) return;
  session.finished = true;
  var stream = session.stream;
  dbg('exit-status seq=' + session.seq + ' code=' + code);
  try { stream.exit(code); } catch (ignore) {}
  dbg('exit-status-done seq=' + session.seq);
  setTimeout(function() {
    dbg('stream-end-timer seq=' + session.seq);
    try {
      if (stream.writable !== false) stream.end();
    } catch (ignore) {}
  }, 50);
  // Let the output pipe drain buffered bytes, then release the session fds.
  setTimeout(function() {
    dbg('cleanup-timer seq=' + session.seq);
    sessionCleanup(session);
  }, 300);
}

function closeSessionFout(session) {
  session.readerEnded = true;
  if (!session.fout || session.foutClosed) return;
  session.foutClosed = true;
  try { fs.closeSync(session.fout); } catch (ignore) {}
  dbg('fout closed seq=' + session.seq);
}

function sessionCleanup(session) {
  if (session.cleaned) return;
  session.cleaned = true;
  dbg('cleanup seq=' + session.seq);
  if (session.watchdog) clearTimeout(session.watchdog);
  if (session.fin && !session.stdinClosed) {
    session.stdinClosed = true;
    // Async close: a pending fifo write finishes first (drains or EPIPEs),
    // and closeSync on this fd would wait on it.
    try {
      fs.close(session.fin, function(error) {
        if (error) log('session fin close: ' + error.message);
      });
    } catch (ignore) {}
  }
  dbg('cleanup fin-closed seq=' + session.seq);
  // The output fd is closed by the reader's 'end' handler once the session
  // closes its write end (real EOF). closeSync on a fd with a pending fifo
  // read hangs forever, so cleanup never closes it directly unless that
  // already happened; a session that never exits keeps its fd, which is the
  // same leak class as its still-running process.
  if (session.readerEnded) closeSessionFout(session);
  dbg('cleanup done seq=' + session.seq);
  delete worker.sessions[session.seq];
}

// Each open session parks one threadpool thread blocked on its output fifo
// (session-stdin writes need one too); UV_THREADPOOL_SIZE=16 is exhausted at
// ~15 open sessions, after which stdin writes and new sessions stop
// completing for everyone. Cap below the cliff and fail new channels with a
// clear exit status instead of stalling the whole daemon.
var MAX_SESSIONS = 14;

function startCommand(stream, command, ptyInfo) {
  var seq = ++worker.seq;
  var session = {
    seq: seq,
    stream: stream,
    pty: !!ptyInfo,
    opened: false,
    finished: false,
    cleaned: false,
    stdinClosed: false,
    readerEnded: false,
    foutClosed: false,
    fin: null,
    fout: null,
    reader: null,
    watchdog: null
  };
  var active = 0;
  for (var key in worker.sessions) {
    if (worker.sessions.hasOwnProperty(key)) active++;
  }
  if (active >= MAX_SESSIONS) {
    log('session cap reached (' + MAX_SESSIONS + ' open); failing seq=' +
        seq);
    sessionFinished(session, 1);
    return session;
  }
  worker.sessions[seq] = session;
  var commandB64 = command === null
      ? ''
      : new Buffer(command, 'utf8').toString('base64');
  dbg('session seq=' + seq + ' kind=' + (ptyInfo ? 'pty' : 'exec') +
      ' command=' + (command === null ? '(login shell)' : command));
  if (ptyInfo) {
    workerSend('PTY', seq, ptyInfo.term || 'xterm',
        ptyInfo.cols || 80, ptyInfo.rows || 24, commandB64);
  } else {
    workerSend('SH', seq, commandB64);
  }
  session.watchdog = setTimeout(function() {
    if (!session.opened) {
      // Fail this channel, not the daemon: the worker-death path (reader
      // 'end' re-probe) owns daemon-wide exits.
      log('session seq=' + seq + ' never started; failing the channel');
      sessionFinished(session, 1);
    }
  }, 5000);
  // Returned so the SSH session can relay window-change/signal requests to it.
  return session;
}

function handleSFTP(sftp) {
  var handles = {};
  var nextHandle = 1;

  function putHandle(value) {
    var handle = new Buffer(4);
    handle.writeUInt32BE(nextHandle, 0, true);
    handles[nextHandle] = value;
    nextHandle++;
    return handle;
  }

  function getHandle(handle) {
    if (!Buffer.isBuffer(handle) || handle.length !== 4) return null;
    return handles[handle.readUInt32BE(0, true)] || null;
  }

  function closeHandle(handle) {
    var entry = getHandle(handle);
    if (!entry) return;
    if (entry.type === 'file') {
      try { fs.closeSync(entry.fd); } catch (ignore) {}
    }
    delete handles[handle.readUInt32BE(0, true)];
  }

  function replyError(reqid, error) {
    sftp.status(reqid, statusFor(error), error ? error.message : undefined);
  }

  sftp.on('OPEN', function(reqid, filename, flags, attrs) {
    try {
      var flagString = openFlags(flags);
      if (!flagString) {
        log('open unsupported flags=' + flags + ' path=' + filename);
        return sftp.status(reqid, STATUS.FAILURE);
      }
      var mode = attrs && attrs.mode ? (attrs.mode & 0777) : 0666;
      try {
        var fd = fs.openSync(filename, flagString, mode);
        sftp.handle(reqid, putHandle({ type: 'file', fd: fd }));
      } catch (openError) {
        log('open failed path=' + filename + ' flags=' + flags +
            ' mode=' + flagString + ' error=' + openError.message);
        replyError(reqid, openError);
      }
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('READ', function(reqid, handle, offset, length) {
    try {
      var entry = getHandle(handle);
      if (!entry || entry.type !== 'file') {
        return sftp.status(reqid, STATUS.FAILURE);
      }
      var buffer = new Buffer(length);
      var read = fs.readSync(entry.fd, buffer, 0, length, offset);
      if (read <= 0) return sftp.status(reqid, STATUS.EOF);
      sftp.data(reqid, buffer.slice(0, read));
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('WRITE', function(reqid, handle, offset, data) {
    try {
      var entry = getHandle(handle);
      if (!entry || entry.type !== 'file') {
        return sftp.status(reqid, STATUS.FAILURE);
      }
      fs.writeSync(entry.fd, data, 0, data.length, offset);
      sftp.status(reqid, STATUS.OK);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('FSTAT', function(reqid, handle) {
    try {
      var entry = getHandle(handle);
      if (!entry || entry.type !== 'file') {
        return sftp.status(reqid, STATUS.FAILURE);
      }
      sftp.attrs(reqid, attrsFromStats(fs.fstatSync(entry.fd)));
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('FSETSTAT', function(reqid, handle, attrs) {
    try {
      var entry = getHandle(handle);
      if (!entry || entry.type !== 'file') {
        return sftp.status(reqid, STATUS.FAILURE);
      }
      if (attrs.mode !== undefined) fs.fchmodSync(entry.fd, attrs.mode & 07777);
      if (attrs.uid !== undefined || attrs.gid !== undefined) {
        var stat = fs.fstatSync(entry.fd);
        fs.fchownSync(
          entry.fd,
          attrs.uid !== undefined ? attrs.uid : stat.uid,
          attrs.gid !== undefined ? attrs.gid : stat.gid
        );
      }
      if (attrs.atime !== undefined || attrs.mtime !== undefined) {
        var current = fs.fstatSync(entry.fd);
        fs.futimesSync(
          entry.fd,
          attrs.atime !== undefined ? attrs.atime : current.atime,
          attrs.mtime !== undefined ? attrs.mtime : current.mtime
        );
      }
      sftp.status(reqid, STATUS.OK);
    } catch (error) { log('fsetstat/setstat error: ' + error.message); replyError(reqid, error); }
  });

  sftp.on('CLOSE', function(reqid, handle) {
    try { closeHandle(handle); sftp.status(reqid, STATUS.OK); }
    catch (error) { replyError(reqid, error); }
  });

  sftp.on('OPENDIR', function(reqid, dirname) {
    try {
      var names = ['.', '..'].concat(fs.readdirSync(dirname));
      var entries = [];
      for (var i = 0; i < names.length; i++) {
        var full = path.join(dirname, names[i]);
        try {
          var stats = fs.lstatSync(full);
          entries.push({
            filename: names[i],
            longname: longname(names[i], stats),
            attrs: attrsFromStats(stats)
          });
        } catch (ignore) {}
      }
      sftp.handle(reqid, putHandle({
        type: 'dir', entries: entries, sent: false
      }));
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('READDIR', function(reqid, handle) {
    try {
      var entry = getHandle(handle);
      if (!entry || entry.type !== 'dir') {
        return sftp.status(reqid, STATUS.FAILURE);
      }
      if (entry.sent) return sftp.status(reqid, STATUS.EOF);
      entry.sent = true;
      sftp.name(reqid, entry.entries);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('LSTAT', function(reqid, filename) {
    try {
      sftp.attrs(reqid, attrsFromStats(fs.lstatSync(filename)));
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('STAT', function(reqid, filename) {
    try {
      sftp.attrs(reqid, attrsFromStats(fs.statSync(filename)));
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('REMOVE', function(reqid, filename) {
    try { fs.unlinkSync(filename); sftp.status(reqid, STATUS.OK); }
    catch (error) { replyError(reqid, error); }
  });

  sftp.on('RMDIR', function(reqid, dirname) {
    try { fs.rmdirSync(dirname); sftp.status(reqid, STATUS.OK); }
    catch (error) { replyError(reqid, error); }
  });

  sftp.on('REALPATH', function(reqid, filename) {
    try {
      var resolved = fs.realpathSync(filename || config.home);
      sftp.name(reqid, [{ filename: resolved, longname: resolved }]);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('READLINK', function(reqid, filename) {
    try {
      var target = fs.readlinkSync(filename);
      sftp.name(reqid, [{ filename: target, longname: target }]);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('SETSTAT', function(reqid, filename, attrs) {
    try {
      if (attrs.mode !== undefined) fs.chmodSync(filename, attrs.mode & 07777);
      if (attrs.uid !== undefined || attrs.gid !== undefined) {
        var stat = fs.statSync(filename);
        fs.chownSync(
          filename,
          attrs.uid !== undefined ? attrs.uid : stat.uid,
          attrs.gid !== undefined ? attrs.gid : stat.gid
        );
      }
      if (attrs.atime !== undefined || attrs.mtime !== undefined) {
        var current = fs.statSync(filename);
        fs.utimesSync(
          filename,
          attrs.atime !== undefined ? attrs.atime : current.atime,
          attrs.mtime !== undefined ? attrs.mtime : current.mtime
        );
      }
      sftp.status(reqid, STATUS.OK);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('MKDIR', function(reqid, dirname, attrs) {
    try {
      fs.mkdirSync(dirname, attrs && attrs.mode ? (attrs.mode & 0777) : 0777);
      sftp.status(reqid, STATUS.OK);
    } catch (error) { replyError(reqid, error); }
  });

  sftp.on('RENAME', function(reqid, oldPath, newPath) {
    try { fs.renameSync(oldPath, newPath); sftp.status(reqid, STATUS.OK); }
    catch (error) { replyError(reqid, error); }
  });

  sftp.on('SYMLINK', function(reqid, linkPath, targetPath) {
    try { fs.symlinkSync(targetPath, linkPath); sftp.status(reqid, STATUS.OK); }
    catch (error) { replyError(reqid, error); }
  });

  sftp.on('error', function(error) { log('sftp error: ' + error.message); });
}

var keys = loadAuthorizedKeys(config.authorizedKeys);
requirePrivateFile(config.hostKey);
var hostKey = fs.readFileSync(config.hostKey);
var hostKeyObject = utils.parseKey(hostKey);
var listenParts = config.listen.split(':');
var listenHost = listenParts.length > 1 ? listenParts.slice(0, -1).join(':') : '0.0.0.0';
var listenPort = parseInt(listenParts[listenParts.length - 1], 10);
if (!listenPort) throw new Error('invalid listen address');

var server = new ssh2.Server({
  hostKeys: [hostKey],
  ident: 'tizenpwn_0.2',
  algorithms: {
    kex: ['diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1'],
    cipher: ['aes128-ctr', 'aes256-ctr'],
    hmac: ['hmac-sha2-256', 'hmac-sha1'],
    serverHostKey: ['ssh-rsa'],
    compress: ['none']
  }
}, function(client) {
  client.on('authentication', function(ctx) {
    if (ctx.username !== config.user || ctx.method !== 'publickey') {
      return ctx.reject();
    }
    var data = ctx.key.data;
    var allowed = null;
    for (var i = 0; i < keys.length; i++) {
      if (keys[i].type === ctx.key.algo &&
          keys[i].getPublicSSH().equals(data)) {
        allowed = keys[i];
        break;
      }
    }
    if (!allowed) return ctx.reject();
    if (ctx.signature && allowed.verify(ctx.blob, ctx.signature) !== true) {
      return ctx.reject();
    }
    log('login user=' + ctx.username + ' key=SHA256:' + fingerprint(data) +
        ' from=' + (client._sock ? client._sock.remoteAddress : 'unknown'));
    ctx.accept();
  }).on('ready', function() {
    var sock = client._sock;
    if (sock) {
      sock.on('close', function() { dbg('sock close'); });
      sock.on('end', function() { dbg('sock end'); });
      sock.on('error', function(error) {
        dbg('sock error: ' + error.message);
      });
    }
    client.on('session', function(accept, reject) {
      var session = accept();
      session.on('error', function(error) {
        log('session error: ' + error.message);
      });
      var ptyInfo = null;
      // The worker session backing this SSH session (set when a shell/exec
      // starts), so window-change and signal requests can be relayed to it.
      var workerSession = null;
      session.on('pty', function(acceptPty, rejectPty, info) {
        ptyInfo = info;
        acceptPty();
      });
      session.on('window-change', function(acceptWindow, rejectWindow, info) {
        if (acceptWindow) acceptWindow();
        // Relay: a running PTY session applies the new size (stty on its tty,
        // over the worker's per-session resize fifo). Requests before the
        // shell starts are covered by the PTY frame's initial dimensions.
        if (workerSession && workerSession.pty && !workerSession.finished && info) {
          workerSend('RESIZE', workerSession.seq, info.cols || 80, info.rows || 24);
        }
      });
      session.on('env', function(acceptEnv) {
        if (acceptEnv) acceptEnv();
      });
      session.on('shell', function(acceptShell) {
        var stream = acceptShell();
        workerSession = startCommand(stream, null, ptyInfo);
      });
      session.on('exec', function(acceptExec, rejectExec, info) {
        var stream = acceptExec();
        if (config.logCommands) log('exec: ' + info.command);
        workerSession = startCommand(stream, info.command, ptyInfo);
      });
      session.on('sftp', function(acceptSftp) {
        handleSFTP(acceptSftp());
      });
      session.on('x11', function(acceptX11, rejectX11) {
        if (rejectX11) rejectX11();
      });
      session.on('auth-agent', function(acceptAgent, rejectAgent) {
        if (rejectAgent) rejectAgent();
      });
      session.on('signal', function(acceptSignal, rejectSignal, info) {
        if (acceptSignal) acceptSignal();
        // Relay: the worker forwards the signal to the session's process
        // group, so the whole tree (script + child, bash + children) gets it.
        if (workerSession && !workerSession.finished && info && info.name) {
          workerSend('SIG', workerSession.seq, info.name);
        }
      });
    });
    client.on('tcpip', function(acceptTcpip, rejectTcpip) {
      if (rejectTcpip) rejectTcpip();
    });
  }).on('error', function(error) {
    log('client error: ' + error.message);
  }).on('end', function() {
    log('client disconnected');
  });
});

server.on('error', function(error) {
  log('server error: ' + error.message);
  // rc=3: another listener already owns the port (a concurrent starter
  // slipped through the start lock) — the supervisor retires on it instead
  // of fighting over the port forever.
  die(error.code === 'EADDRINUSE' ? 3 : 1);
});

// Make the log (and its directory) readable for diagnosis: the TV's var/
// directory is root 700, and the deploy runs here as root.
if (config.log !== '-') {
  try {
    var logDir = path.dirname(config.log);
    if (!fs.existsSync(logDir)) fs.mkdirSync(logDir, 0700);
    fs.chmodSync(logDir, 0755);
    fs.chmodSync(config.log, 0644);
  } catch (ignore) {}
}

if (config.pidFile) {
  try {
    var pidDir = path.dirname(config.pidFile);
    if (!fs.existsSync(pidDir)) fs.mkdirSync(pidDir, 0700);
    fs.writeFileSync(config.pidFile, String(process.pid) + '\n', { mode: 0644 });
  } catch (error) {
    log('pid file error: ' + error.message);
    process.exit(1);
  }
}

function shutdown() {
  log('shutting down');
  try {
    if (config.pidFile && fs.existsSync(config.pidFile)) {
      fs.unlinkSync(config.pidFile);
    }
  } catch (ignore) {}
  // Retire the worker: its ctrl.out writer side closes, the server's blocked
  // fifo read gets EOF, and the threadpool task that process.exit waits for
  // can finish (node 4.4 waits for the threadpool before exiting).
  try { workerSend('QUIT'); } catch (ignore) {}
  server.close(function() { process.exit(0); });
  // Backstop: SIGKILL self. process.exit can hang on node 4.4 while a
  // threadpool thread is still blocked (a fifo read that never EOFs), and
  // this server registers no 'exit' handlers, so nothing is lost.
  setTimeout(function() { process.kill(process.pid, 'SIGKILL'); }, 2000);
}

process.on('uncaughtException', function(error) {
  var detail = error && error.stack ? error.stack : String(error);
  log('uncaught exception: ' + detail);
  try {
    fs.writeFileSync(
      '/tmp/tizenpwn-sshd-crash',
      new Date().toISOString() + ' ' + detail + '\n',
      { mode: 0644 }
    );
  } catch (ignore) {}
  die(1);
});

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

bootServer();
