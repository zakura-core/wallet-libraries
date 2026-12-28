"""Run the Regtest scanner with only the two wallet service ports available."""
import ctypes
import errno
import os
import platform
import socket
import sys


def linux_ports(ports):
    """Landlock ABI 4 and later can restrict outbound TCP by destination port."""
    if platform.machine() not in {"x86_64", "aarch64"}:
        raise RuntimeError("unsupported architecture for Landlock syscall numbers")
    libc = ctypes.CDLL(None, use_errno=True)

    def checked(result):
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    create_ruleset, add_rule, restrict_self = 444, 445, 446
    connect_tcp = 1 << 1
    net_port = 2
    no_new_privs = 38
    pair = ctypes.c_uint64 * 2
    # Handle only TCP connections. Filesystem access remains unchanged.
    rules = pair(0, connect_tcp)
    fd = checked(libc.syscall(create_ruleset, ctypes.byref(rules), ctypes.sizeof(rules), 0))
    try:
        for port in ports:
            rule = pair(connect_tcp, port)
            checked(libc.syscall(add_rule, fd, net_port, ctypes.byref(rule), 0))
        checked(libc.prctl(no_new_privs, 1, 0, 0, 0))
        checked(libc.syscall(restrict_self, fd, 0))
    finally:
        os.close(fd)


def scanner(ports):
    """Run the denial check under the same policy as the scanner, before exec."""
    command = [sys.executable, os.path.abspath(__file__), os.environ["PQ_SHIELDED_WALLET"]]
    if sys.platform == "darwin":
        profile = "(version 1)(allow default)(deny network-outbound)"
        for port in ports:
            profile += f'(allow network-outbound (remote tcp "localhost:{port}"))'
        return ["sandbox-exec", "-p", profile, *command]
    if sys.platform == "linux":
        return [*command, *map(str, ports)]
    raise RuntimeError("requires macOS sandbox-exec or Linux Landlock ABI 4")


if __name__ == "__main__":
    if sys.platform == "linux":
        linux_ports([int(port) for port in sys.argv[2:]])
    with socket.socket() as probe:
        # Port 1 is outside the ephemeral range used by the services.
        if probe.connect_ex(("127.0.0.1", 1)) not in {errno.EPERM, errno.EACCES}:
            raise RuntimeError("wallet network sandbox did not deny the control connection")
    os.execv(sys.argv[1], [sys.argv[1]])
