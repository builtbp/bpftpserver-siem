"""Settings for the throwaway test server: loopback only, FTP, explicit FTPS and SFTP, one folder, and a
new log file after each megabyte.

    python recipe_settings.py C:\\recipe\\server [SETTINGS]

SETTINGS is the folder for the settings of the server, if it is not in the other one.
"""
import datetime
import pathlib
import sys

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

FTP_PORT, SFTP_PORT, PASSIVE = 26121, 26222, (26130, 26149)

SETTINGS = """[FtpServer]
Port={ftp}
PASV_Mode=1
PASV_ModeIP=127.0.0.1
PASV_LowPort={low}
PASV_HighPort={high}
AutoStart=1
Closed=0
AllowMultipleInstance=1
WindowsSystemServiceEnabled=0
IP_Resolve=0
UserPass_Block=1
UserPass_Kick=1
UserPass_Ban=1
UserPass_Max=5
IP_Block=1

[FTPS]
Enabled=1
ExplicitEnabled=1
ImplicitEnabled=0
CertificateEnabled=1
CertificateCertFile={root}\\cert.pem
CertificatePvtKeyFile={root}\\key.pem
CertificatePassPhrase=

[SFTP]
Enabled=1
ServerIP=127.0.0.1
ServerPort={sftp}
ServerPrivateKeyUseFile=1
ServerPrivateKeyFile={root}\\sftp-host.key

[LogEventLog]
Enabled=1
TriedConnection=1
Connection=1
Disconnection=1
Upload=1
UploadClose=1
Download=1
DownloadClose=1
CmdDele=1
MakeDir=1
ChgDir=1

[LogOptions]
LogMaxSizeMB=1

[LogHealth]
HeartbeatMinutes=1

[SecurityAlerts]
AdminChangeDays={day}

[Multi-Homed IP]
Listen_OnSelectedIP=1
IPs=+127.0.0.1
"""


def write(root, settings=None):
    root = pathlib.Path(root)
    settings = pathlib.Path(settings or root / "settings")
    settings.mkdir(parents=True, exist_ok=True)
    (root / "home").mkdir(parents=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bpftp-recipe-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=60)).sign(key, hashes.SHA256()))
    (root / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (root / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    paramiko.RSAKey.generate(2048).write_private_key_file(str(root / "sftp-host.key"))
    # Today is not a working day of this server, so an admin change raises an alert.
    day = (datetime.date.today().isoweekday() + 2) % 7 + 1
    text = SETTINGS.format(root=root, ftp=FTP_PORT, sftp=SFTP_PORT, low=PASSIVE[0], high=PASSIVE[1], day=day)
    (settings / "bpftpserver.ini").write_bytes(text.replace("\n", "\r\n").encode("latin-1"))
    for other in ("bpftpserver-users.ini", "bpftpserver-groups.ini", "bpftpserver-ui.ini"):
        (settings / other).write_bytes(b"\r\n")


if __name__ == "__main__":
    write(*sys.argv[1:])
