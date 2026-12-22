"""Real FTP, FTPS and SFTP traffic for the recipe test, against the throwaway server on loopback.

    python traffic.py protocols   login, upload, download and a wrong password over each protocol
    python traffic.py limits      traffic above the limit of each search

The account's password comes from RECIPE_PASSWORD and is never printed. Each run prints, as
JSON, what it did.
"""
import ftplib
import io
import json
import os
import socket
import ssl
import sys

import paramiko

from recipe_settings import FTP_PORT, SFTP_PORT

HOST, USER = "127.0.0.1", "recipe-user"
WRONG = "not-the-password"
MB = 1024 * 1024


class Ftps(ftplib.FTP_TLS):
    """The server starts TLS on the data connection before its 150 reply, so wrap it first."""

    def ntransfercmd(self, cmd, rest=None):
        conn = socket.create_connection(self.makepasv(), 30)
        conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)
        reply = self.sendcmd(cmd)
        if reply[0] != "1":
            raise ftplib.error_reply(reply)
        return conn, None

    def put(self, name, data):
        self.voidcmd("TYPE I")
        conn = self.transfercmd("STOR " + name)
        conn.sendall(data)
        conn.close()
        self.voidresp()

    def get(self, name):
        self.voidcmd("TYPE I")
        conn = self.transfercmd("RETR " + name)
        data = b"".join(iter(lambda: conn.recv(65536), b""))
        conn.close()
        self.voidresp()
        return data


def ftp_login(user, password, tls=False):
    if tls:
        # The test server's certificate is self-signed.
        ftp = Ftps(context=ssl._create_unverified_context())
    else:
        ftp = ftplib.FTP()
    ftp.connect(HOST, FTP_PORT, timeout=60)
    try:
        ftp.login(user, password)
        if tls:
            ftp.prot_p()
    except ftplib.all_errors:
        ftp.close()
        raise
    return ftp


def sftp_login(user, password):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(HOST, port=SFTP_PORT, username=user, password=password, allow_agent=False,
                       look_for_keys=False, timeout=60, banner_timeout=60, auth_timeout=60)
    except Exception:
        client.close()
        raise
    return client


def refused(login, *args):
    try:
        login(*args).close()
    except (ftplib.error_perm, paramiko.AuthenticationException):
        return True
    raise SystemExit("a login with a wrong password was accepted")


def protocols(password):
    data = os.urandom(4096)
    for name in ("FTP", "FTPS"):
        ftp, file = ftp_login(USER, password, name == "FTPS"), name.lower() + "-file.bin"
        if name == "FTPS":
            ftp.put(file, data)
            back = ftp.get(file)
        else:
            ftp.storbinary("STOR " + file, io.BytesIO(data))
            out = io.BytesIO()
            ftp.retrbinary("RETR " + file, out.write)
            back = out.getvalue()
        assert back == data, name
        ftp.close() if name == "FTPS" else ftp.quit()
        refused(ftp_login, USER, WRONG, name == "FTPS")
    client = sftp_login(USER, password)
    sftp = client.open_sftp()
    sftp.putfo(io.BytesIO(data), "sftp-file.bin")
    out = io.BytesIO()
    sftp.getfo("sftp-file.bin", out)
    assert out.getvalue() == data, "SFTP"
    client.close()
    refused(sftp_login, USER, WRONG)
    return {"protocols": ["FTP", "FTPS", "SFTP"], "bytes": len(data)}


def garbage(port, first=None):
    with socket.create_connection((HOST, port), 30) as sock:
        sock.recv(512)
        if first:
            sock.sendall(first)
            sock.recv(512)
        sock.sendall(b"\x16\x03\x01\x00\x05this is not a handshake\r\n\r\n")
        try:
            sock.recv(512)
        except OSError:
            pass


def limits(password):
    done = {"downloads": 120, "large_downloads": 11, "large_bytes": 100 * MB, "deletes": 60,
            "failed_logins_one_account": 12, "accounts_tried": 7}
    ftp = ftp_login(USER, password)
    ftp.storbinary("STOR small.bin", io.BytesIO(b"x" * 1024))
    for _ in range(done["downloads"]):
        ftp.retrbinary("RETR small.bin", lambda block: None)
    ftp.storbinary("STOR large.bin", io.BytesIO(bytes(done["large_bytes"])))
    for _ in range(done["large_downloads"]):
        ftp.retrbinary("RETR large.bin", lambda block: None)
    for n in range(done["deletes"]):
        ftp.storbinary("STOR delete-%02d.tmp" % n, io.BytesIO(b"y"))
    for n in range(done["deletes"]):
        ftp.delete("delete-%02d.tmp" % n)
    ftp.quit()
    garbage(FTP_PORT, b"AUTH TLS\r\n")
    garbage(SFTP_PORT)
    # Wrong passwords go last: the server stops an address after a few of them.
    for _ in range(done["failed_logins_one_account"]):
        refused(ftp_login, "recipe-victim", WRONG)
    for n in range(done["accounts_tried"]):
        refused(ftp_login, "recipe-guess-%d" % n, WRONG)
    return done


if __name__ == "__main__":
    print(json.dumps({"protocols": protocols, "limits": limits}[sys.argv[1]](os.environ["RECIPE_PASSWORD"])))
