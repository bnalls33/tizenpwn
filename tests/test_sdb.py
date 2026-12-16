import base64
import re
import socket
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from tizenpwn import sdb as sdb_module
from tizenpwn.sdb import (
    SdbClient,
    SdbError,
    build_shell_injection,
    route_callback_host,
)


def test_shell_injection_round_trip() -> None:
    command = "id; uname -a"
    injection = build_shell_injection(command, gate_token="1234abcd")
    encoded = injection.split("%s${IFS}", 1)[1].split("|base64", 1)[0]
    script = base64.b64decode(encoded).decode()
    assert script == "/bin/mkdir /tmp/s-1234abcd 2>/dev/null&&{ id; uname -a;}"


def test_shell_injection_has_no_literal_space() -> None:
    injection = build_shell_injection("printf ok", gate_token="ab")
    assert " " not in injection


def test_require_device_accepts_ready_serial(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(
        ("sdb", "devices"),
        0,
        "List of devices attached\n192.0.2.50:26101\tdevice\tQN90F\n",
        "",
    )
    monkeypatch.setattr(client, "run", lambda *args, **kwargs: result)

    client.require_device()


def test_require_device_rejects_missing_serial(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(
        ("sdb", "devices"),
        0,
        "List of devices attached\n",
        "",
    )
    monkeypatch.setattr(client, "run", lambda *args, **kwargs: result)

    with pytest.raises(SdbError, match="not listed"):
        client.require_device()


def test_reported_model_parses_the_ready_serial(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(
        ("sdb", "devices"),
        0,
        "List of devices attached\n192.0.2.50:26101\tdevice\tUN65TU7000FXZA\n",
        "",
    )
    monkeypatch.setattr(client, "run", lambda *args, **kwargs: result)

    assert client.reported_model() == "UN65TU7000FXZA"


def test_reported_model_returns_none_for_an_unknown_serial(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(
        ("sdb", "devices"),
        0,
        "List of devices attached\n",
        "",
    )
    monkeypatch.setattr(client, "run", lambda *args, **kwargs: result)

    assert client.reported_model() is None


def test_require_shell_injection_accepts_closed_transport(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    injections: list[str] = []
    ticks = iter((0.0, 0.1, 1.0, 3.1))

    def inject(command: str, **kwargs) -> subprocess.CompletedProcess[str]:
        injections.append(command)
        return subprocess.CompletedProcess(("sdb",), 1, "", "closed\n")

    monkeypatch.setattr(client, "inject", inject)
    monkeypatch.setattr(sdb_module.time, "monotonic", lambda: next(ticks))

    client.require_shell_injection()

    assert len(injections) == 2
    # Tie the delayed probe to the constant (3 s since commit 2418316 —
    # the sdb relay's jitter made the 2 s delta unreliable on this TV), so
    # the test stays in step if the constant changes again.
    assert injections == [
        "/bin/true",
        f"/bin/sleep {sdb_module.SHELL_INJECTION_DELAY_SECONDS:g}",
    ]


def test_require_shell_injection_rejects_missing_delay(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(("sdb",), 1, "", "closed\n")
    ticks = iter((0.0, 0.1, 1.0, 1.2))
    monkeypatch.setattr(client, "inject", lambda *args, **kwargs: result)
    monkeypatch.setattr(sdb_module.time, "monotonic", lambda: next(ticks))

    with pytest.raises(SdbError, match="shell execution was not confirmed"):
        client.require_shell_injection()


def test_inject_rejects_oversized_appinstall_argument(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    monkeypatch.setattr(
        client,
        "run",
        lambda *args, **kwargs: pytest.fail("oversized injection must not run"),
    )

    with pytest.raises(SdbError, match="maximum safe size is 510"):
        client.inject("x" * 1000)


def test_push_rejects_sdb_error_with_zero_exit(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(
        ("sdb",),
        0,
        "pushed file 100%\n",
        "error: You cannot push files to this path.\n",
    )
    monkeypatch.setattr(client, "run", lambda *args, **kwargs: result)

    with pytest.raises(SdbError, match="cannot push files"):
        client.push(Path("probe"), Path("/invalid/probe"))


def test_capture_stages_oversized_command(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    staged: dict[str, object] = {}

    def push(local_path: Path, remote_path: Path) -> None:
        staged["script"] = local_path.read_text(encoding="utf-8")
        staged["remote_path"] = remote_path

    def inject(command: str, **kwargs) -> subprocess.CompletedProcess[str]:
        staged["launch"] = command
        script = str(staged["script"])
        match = re.search(r"/dev/tcp/127\.0\.0\.1/(\d+)", script)
        assert match is not None
        with socket.create_connection(("127.0.0.1", int(match.group(1)))) as peer:
            peer.sendall(b"staged probe output\n[exit:0]\n")
        return subprocess.CompletedProcess(("sdb",), 1, "", "closed\n")

    monkeypatch.setattr(client, "push", push)
    monkeypatch.setattr(client, "inject", inject)

    result = client.capture(
        "printf '" + ("x" * 1000) + "'",
        callback_host="127.0.0.1",
        bind_host="127.0.0.1",
        timeout=1.0,
    )

    assert result.output == "staged probe output\n[exit:0]\n"
    assert result.transport_returncode == 1
    assert str(staged["launch"]).startswith(". ")
    assert isinstance(staged["remote_path"], PurePosixPath)
    assert str(staged["remote_path"]).startswith(
        "/home/owner/share/tmp/sdk_tools/.tizenpwn-capture-"
    )
    assert str(staged["script"]).startswith(
        f"/bin/rm -f {staged['remote_path']}\n"
    )


def test_capture_timeout_reports_active_listener_and_injection_exit(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(("sdb",), 1, "", "closed\n")
    monkeypatch.setattr(client, "inject", lambda *args, **kwargs: result)
    listeners: list[tuple[str, str, int]] = []

    with pytest.raises(SdbError) as failure:
        client.capture(
            "id",
            callback_host="127.0.0.1",
            bind_host="127.0.0.1",
            timeout=0.01,
            on_listening=lambda callback, bind, port: listeners.append(
                (callback, bind, port)
            ),
        )

    message = str(failure.value)
    assert listeners and listeners[0][:2] == ("127.0.0.1", "127.0.0.1")
    assert f"127.0.0.1:{listeners[0][2]}" in message
    assert "listener" in message
    assert "SDB injection exited 1: closed" in message
    assert "inbound firewall" in message


def test_capture_timeout_surfaces_injection_failure(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    result = subprocess.CompletedProcess(("sdb",), 2, "", "rejected\n")
    monkeypatch.setattr(client, "inject", lambda *args, **kwargs: result)

    with pytest.raises(SdbError, match="SDB injection failed with exit 2: rejected"):
        client.capture(
            "id",
            callback_host="127.0.0.1",
            bind_host="127.0.0.1",
            timeout=0.01,
        )


def test_run_self_heals_a_stale_serial_with_one_connect(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    calls: list[tuple[str, ...]] = []

    def fake_run(command, **kwargs):
        arguments = tuple(command[1:])
        calls.append(arguments)
        if arguments[0] == "-s" and len(calls) == 1:
            return subprocess.CompletedProcess(command, 1, "", "target not found\n")
        return subprocess.CompletedProcess(command, 0, "ok\n", "")

    monkeypatch.setattr(sdb_module.subprocess, "run", fake_run)

    result = client.run(("-s", client.serial, "shell", "id"), check=True)

    # The stale serial triggers exactly one re-registration, then the
    # command itself is retried once — the happy path pays nothing.
    assert calls == [
        ("-s", client.serial, "shell", "id"),
        ("connect", client.serial),
        ("-s", client.serial, "shell", "id"),
    ]
    assert result.returncode == 0


def test_run_never_connects_for_excluded_subcommands(monkeypatch) -> None:
    client = SdbClient(Path("sdb"), "192.0.2.50")
    calls: list[tuple[str, ...]] = []

    def fake_run(command, **kwargs):
        calls.append(tuple(command[1:]))
        return subprocess.CompletedProcess(command, 1, "", "target not found\n")

    monkeypatch.setattr(sdb_module.subprocess, "run", fake_run)

    # The exclusion checks the subcommand position after an optional
    # "-s <serial>" pair: ("-s", serial, "disconnect") is disconnect, not
    # a command needing the self-heal (arguments[0] would misread it).
    client.run(("-s", client.serial, "disconnect"), check=False)
    client.run(("devices",), check=False)
    client.run(("connect", client.serial), check=False)

    assert calls == [
        ("-s", client.serial, "disconnect"),
        ("devices",),
        ("connect", client.serial),
    ]


def test_route_callback_host_override_wins(monkeypatch) -> None:
    monkeypatch.setenv("TIZENPWN_CALLBACK_HOST", "10.0.0.5")
    assert route_callback_host("127.0.0.1") == "10.0.0.5"


def test_route_callback_host_falls_back_to_the_route(monkeypatch) -> None:
    monkeypatch.delenv("TIZENPWN_CALLBACK_HOST", raising=False)
    # A UDP "connect" to loopback sets the peer without sending anything,
    # so getsockname() is the local routable address — deterministic here.
    assert route_callback_host("127.0.0.1") == "127.0.0.1"
