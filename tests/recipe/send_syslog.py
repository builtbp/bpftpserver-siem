"""Sends messages to a syslog collector in the way the server does: over TLS, each with its length in front.

    python send_syslog.py HOST PORT FINGERPRINT FILE...

It sends nothing if the collector has another certificate. Each file has one message on a line and gets its own
connection. The messages go out in pieces of 1000 bytes, so that the collector has to put them together again.
"""
import contextlib
import hashlib
import pathlib
import re
import socket
import ssl
import sys
import time


def connect(host, port, attempts=12):
    """The server tries again every 5 seconds while the collector does not answer. This does so for a minute."""
    try:
        return socket.create_connection((host, port), timeout=30)
    except OSError:
        if attempts == 1:
            raise
        time.sleep(5)
        return connect(host, port, attempts - 1)


@contextlib.contextmanager
def trusted(host, port, fingerprint):
    """A TLS connection to the one collector that has this certificate."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # the fingerprint says more than a name
    with connect(host, int(port)) as plain, context.wrap_socket(plain) as connection:
        found = hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()
        if found != re.sub("[^0-9a-f]", "", fingerprint.lower()):
            raise SystemExit("the collector has another certificate: " + found)
        yield connection


def send(host, port, fingerprint, messages):
    with trusted(host, port, fingerprint) as connection:
        data = b"".join(b"%d %s" % (len(message), message) for message in messages)
        for start in range(0, len(data), 1000):
            connection.sendall(data[start:start + 1000])
        connection.unwrap()


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    for file in sys.argv[4:]:
        lines = pathlib.Path(file).read_bytes().splitlines()
        send(*sys.argv[1:4], lines)
        print("%d messages from %s" % (len(lines), file))
