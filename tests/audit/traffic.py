"""Real FTP traffic for the audit export test: one of each action that audit/export-events.ps1 saves.

The server is a throwaway one on loopback (tests/recipe/start_server.ps1). The account's password comes
from RECIPE_PASSWORD and is never printed.
"""
import ftplib
import io
import os
import pathlib
import socket
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "recipe"))
from recipe_settings import FTP_PORT  # noqa: E402

HOST, USER = "127.0.0.1", "recipe-user"
# A comma, a semicolon, two spaces and letters outside ASCII: a CSV file has to keep them.
FIRST = "audit/Año 2026, q4;  日本.txt"
SECOND = "audit/=renamed, ü.txt"


def login(password):
    ftp = ftplib.FTP()
    ftp.connect(HOST, FTP_PORT, timeout=60)
    ftp.login(USER, password)
    return ftp


def cut_off(ftp, command, data=b""):
    """Starts a transfer and resets its data connection, as a network failure would."""
    ftp.voidcmd("TYPE I")
    conn = ftp.transfercmd(command)
    if data:
        conn.sendall(data)
    else:
        conn.recv(4096)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
    conn.close()
    try:
        ftp.voidresp()
    except ftplib.all_errors as reply:
        return str(reply)[:3]
    return "completed"


password = os.environ["RECIPE_PASSWORD"]
ftp = login(password)
ftp.mkd("audit")
ftp.storbinary("STOR " + FIRST, io.BytesIO(b"x" * 5000))
got = io.BytesIO()
ftp.retrbinary("RETR " + FIRST, got.write)
assert got.getvalue() == b"x" * 5000
ftp.rename(FIRST, SECOND)
ftp.delete(SECOND)
ftp.storbinary("STOR audit/large.bin", io.BytesIO(bytes(64 * 1024 * 1024)))
print("upload cut off:", cut_off(ftp, "STOR audit/cut.bin", b"y" * 100000))
print("download cut off:", cut_off(ftp, "RETR audit/large.bin"))
ftp.quit()
try:
    login("not-the-password")
except ftplib.error_perm:
    print("wrong password refused")
else:
    sys.exit("a login with a wrong password was accepted")
