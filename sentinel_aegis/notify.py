"""systemd notifications (sd_notify) from the standard library: READY, WATCHDOG, STOPPING. A no-op when not started by systemd."""
import os
import socket


def send(message):
    """Sends `message` (for example "READY=1") to systemd. Returns True when it was sent."""
    path = os.environ.get("NOTIFY_SOCKET")
    if not path:
        return False
    if path.startswith("@"):                      # abstract socket
        path = "\0" + path[1:]
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            s.connect(path)
            s.sendall(message.encode())
        finally:
            s.close()
        return True
    except OSError:
        return False


def ready():
    return send("READY=1")


def watchdog():
    return send("WATCHDOG=1")


def stopping():
    return send("STOPPING=1")
