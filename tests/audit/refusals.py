"""What the server refuses over FTP, for the audit export test. refusals.ps1 sets the server up for each group.

    python refusals.py changes       changes by an account that may only read
    python refusals.py reads         a download and a folder change by an account that may do neither
    python refusals.py connections   connections from an address that is banned or already connected, and a login
                                     when the server is full
    python refusals.py closed        a connection while the server is closed to new ones

Blocking an address that connects too often (events 4010 and 4015) is not here: the free trial does not have it.
"""
import ftplib
import io
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "recipe"))
from recipe_settings import FTP_PORT  # noqa: E402

HOST, PASSWORD = "127.0.0.1", os.environ["RECIPE_PASSWORD"]


def connect(source="127.0.0.1"):
    ftp = ftplib.FTP()
    ftp.connect(HOST, FTP_PORT, timeout=60, source_address=(source, 0))
    return ftp


def login(user, source="127.0.0.1"):
    ftp = connect(source)
    ftp.login(user, PASSWORD)
    return ftp


def refused(what, action, *args):
    """Runs the action, which the server has to refuse, and prints its answer. Closing the connection is an answer too. Every
    other error is one of the test: no server there, an address that this computer does not have, a timeout."""
    try:
        action(*args)
    except (ftplib.Error, EOFError, ConnectionResetError, ConnectionAbortedError) as reply:
        print("%-46s %s" % (what, str(reply)[:3] if isinstance(reply, ftplib.Error) else "connection closed"))
    else:
        sys.exit("the server allowed this: " + what)


def changes():
    ftp = login("recipe-user")
    ftp.storbinary("STOR refusals.txt", io.BytesIO(b"x" * 100))
    ftp.mkd("inner")
    ftp.quit()
    ftp = login("recipe-reader")
    refused("upload without the write right", ftp.storbinary, "STOR new.txt", io.BytesIO(b"x"))
    refused("delete without the delete right", ftp.delete, "refusals.txt")
    refused("rename without the right", ftp.rename, "refusals.txt", "other.txt")
    refused("new folder without the right", ftp.mkd, "new-folder")
    ftp.quit()


def reads():
    ftp = login("recipe-reader")
    refused("download without the read right", ftp.retrbinary, "RETR refusals.txt", lambda block: None)
    refused("folder outside the account's access", ftp.cwd, "inner")
    ftp.quit()


def connections():
    inside = login("recipe-user")
    refused("second connection from the same address", connect)
    refused("banned address", connect, "127.0.0.2")
    refused("login when the server is full", login, "recipe-user", "127.0.0.3")
    inside.quit()


def closed():
    refused("connection to a closed server", connect)


{"changes": changes, "reads": reads, "connections": connections, "closed": closed}[sys.argv[1]]()
