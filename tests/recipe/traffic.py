"""Real FTP, FTPS and SFTP traffic for the recipe test, against the throwaway server on loopback.

    python traffic.py protocols   login, upload, download and a wrong password over each protocol
    python traffic.py limits      traffic above the limit of each search
    python traffic.py rare        what a server logs now and then: a ban, unknown SSH keys, failed handshakes, a refused
                                  new date for a file. It needs FTPS and SFTP

RECIPE_PROTOCOLS says which protocols the server has on. The account's password comes from
RECIPE_PASSWORD and is never printed. Each run prints, as JSON, what it did.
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
OTHER = "127.0.0.2"  # this machine too, but the server never counts the failed logins of 127.0.0.1
PROTOCOLS = os.environ.get("RECIPE_PROTOCOLS", "FTP FTPS SFTP").split()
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


def ftp_login(user, password, tls=False, source=""):
    if tls:
        # The test server's certificate is self-signed.
        ftp = Ftps(context=ssl._create_unverified_context())
    else:
        ftp = ftplib.FTP()
    ftp.connect(HOST, FTP_PORT, timeout=60, source_address=(source, 0))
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


def ftp_round(password, data):
    ftp, out = ftp_login(USER, password), io.BytesIO()
    ftp.storbinary("STOR ftp-file.bin", io.BytesIO(data))
    ftp.retrbinary("RETR ftp-file.bin", out.write)
    # An event shows these two names in another form. elastic.py knows which.
    ftp.storbinary("STOR a%20b.txt", io.BytesIO(b"x"))
    # A folder: make it, open it, rename a file in it, and delete both.
    ftp.mkd("folder")
    ftp.cwd("folder")
    ftp.storbinary("STOR old name.txt", io.BytesIO(b"x"))
    ftp.rename("old name.txt", "new name.txt")
    ftp.delete("new name.txt")
    ftp.cwd("..")
    ftp.rmd("folder")
    ftp.quit()
    refused(ftp_login, "bell\x07name", WRONG)
    refused(ftp_login, USER, WRONG)
    return out.getvalue()


def ftps_round(password, data):
    ftp = ftp_login(USER, password, True)
    ftp.put("ftps-file.bin", data)
    back = ftp.get("ftps-file.bin")
    ftp.close()
    refused(ftp_login, USER, WRONG, True)
    return back


def sftp_round(password, data):
    client, out = sftp_login(USER, password), io.BytesIO()
    sftp = client.open_sftp()
    sftp.putfo(io.BytesIO(data), "sftp-file.bin")
    sftp.getfo("sftp-file.bin", out)
    client.close()
    refused(sftp_login, USER, WRONG)
    return out.getvalue()


def protocols(password):
    data = os.urandom(4096)
    for name in PROTOCOLS:
        assert {"FTP": ftp_round, "FTPS": ftps_round, "SFTP": sftp_round}[name](password, data) == data, name
    return {"protocols": PROTOCOLS, "bytes": len(data)}


def garbage(port, first=None):
    """Not a TLS or SSH handshake: the server logs an FTPS or SFTP error."""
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


def aborted_download(ftp, name):
    ftp.voidcmd("TYPE I")
    conn = ftp.transfercmd("RETR " + name)
    conn.recv(1024)
    conn.close()
    try:
        ftp.voidresp()
    except ftplib.Error:  # 426, or 501 when Windows says that the connection was reset
        return
    raise SystemExit("the server did not notice the end of the download")


def refused_request(ftp, command):
    """A request of an account that may only read."""
    try:
        ftp.voidcmd("TYPE I")
        ftp.transfercmd(command).close() if command.startswith("STOR") else ftp.sendcmd(command)
    except ftplib.error_perm:
        return
    raise SystemExit("the read-only account could %s" % command)


def unknown_key(user):
    transport = paramiko.Transport((HOST, SFTP_PORT))
    try:
        transport.start_client(timeout=60)
        transport.auth_publickey(user, paramiko.RSAKey.generate(2048))
    except paramiko.BadAuthenticationType:
        raise SystemExit("the account takes no keys")
    except paramiko.AuthenticationException:
        return
    finally:
        transport.close()
    raise SystemExit("an unknown key was accepted")


def limits(password):
    # The searches count in fixed periods, and a burst can fall across two of them. Twice the
    # limit is always found.
    done = {"downloads": 200, "large_downloads": 11, "large_bytes": 100 * MB, "deletes": 100,
            "refused_changes": 4, "failed_logins_one_account": 20, "accounts_tried": 10}
    ftp = ftp_login(USER, password)
    ftp.storbinary("STOR small.bin", io.BytesIO(b"x" * 1024))
    for _ in range(done["downloads"]):
        ftp.retrbinary("RETR small.bin", lambda block: None)
    ftp.storbinary("STOR large.bin", io.BytesIO(bytes(done["large_bytes"])))
    for _ in range(done["large_downloads"]):
        ftp.retrbinary("RETR large.bin", lambda block: None)
    aborted_download(ftp, "large.bin")
    for n in range(done["deletes"]):
        ftp.storbinary("STOR delete-%03d.tmp" % n, io.BytesIO(b"y"))
    for n in range(done["deletes"]):
        ftp.delete("delete-%03d.tmp" % n)
    ftp.quit()
    ftp = ftp_login("recipe-reader", password)
    for command in ("STOR refused.bin", "DELE small.bin", "MKD refused", "RNFR small.bin"):
        refused_request(ftp, command)
    ftp.quit()
    if "FTPS" in PROTOCOLS:
        garbage(FTP_PORT, b"AUTH TLS\r\n")
    if "SFTP" in PROTOCOLS:
        garbage(SFTP_PORT)
    # Wrong passwords go last. After a few of them the server refuses this address for a while, and
    # still logs each attempt. The searches count two spellings of a name as one account.
    for n in range(done["failed_logins_one_account"]):
        refused(ftp_login, ("recipe-victim", "Recipe-Victim")[n % 2], WRONG)
    for n in range(done["accounts_tried"]):
        for name in "recipe-guess-%d", "Recipe-Guess-%d":
            refused(ftp_login, name % n, WRONG)
    return done


def rare(password):
    if not {"FTPS", "SFTP"} <= set(PROTOCOLS):
        raise SystemExit("this needs a server with FTPS and SFTP, and RECIPE_PROTOCOLS is " + " ".join(PROTOCOLS))
    done, answers = {"failed_handshakes": 22, "unknown_keys": 12, "logins_of_the_banned_address": 8}, []
    ftp = ftp_login("recipe-reader", password)
    refused_request(ftp, "MFMT 20200101000000 ftp-file.bin")
    ftp.quit()
    for _ in range(done["failed_handshakes"] // 2):
        garbage(FTP_PORT, b"AUTH TLS\r\n")
        garbage(SFTP_PORT)
    for _ in range(done["unknown_keys"]):
        unknown_key(USER)
    for _ in range(done["logins_of_the_banned_address"]):
        try:
            ftp_login(USER, WRONG, source=OTHER).close()
        except ftplib.Error as error:  # only an answer of the server counts
            answers.append(str(error)[:3])
            continue
        raise SystemExit("a login with a wrong password was accepted")
    # First it refuses the logins with 530. After the ban it answers each connection with 421.
    if set(answers) != {"530", "421"} or answers != sorted(answers, reverse=True):
        raise SystemExit("the server did not ban the address. Its answers: " + " ".join(answers))
    return done


if __name__ == "__main__":
    print(json.dumps({"protocols": protocols, "limits": limits, "rare": rare}[sys.argv[1]](os.environ["RECIPE_PASSWORD"])))
