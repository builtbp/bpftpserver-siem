"""Makes the recipe's scripts fit the build that customers can download today, in this checkout only.

Its trial allows one account, has no FTPS and no SFTP, and there is no JSON log yet. So there is one account, the two boxes
that this build already has on the page Settings, Logging, Settings are off at first, and of the rare things only the ban
is tried."""
import pathlib

HERE = pathlib.Path(__file__).resolve().parents[1] / "tests" / "recipe"


def change(name, old, new):
    path = HERE / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (name, old, text.count(old))
    path.write_bytes(text.replace(old, new).encode("utf-8"))


change("start_server.ps1", "foreach ($user in @('recipe-user', 'RWDAMLSK'), @('recipe-reader', 'RLS')) {",
       "foreach ($user in , @('recipe-user', 'RWDAMLSK')) {")
change("recipe_settings.py", "[FtpServer]\n", "[FtpServer]\nLoggingToScreen=0\nLoggingToFile=0\n")
change("traffic.py", """    ftp = ftp_login("recipe-reader", password)
    refused_request(ftp, "MFMT 20200101000000 ftp-file.bin")
    ftp.quit()
    for _ in range(done["failed_handshakes"] // 2):
        garbage(FTP_PORT, b"AUTH TLS\\r\\n")
        garbage(SFTP_PORT)
    for _ in range(done["unknown_keys"]):
        unknown_key(USER)
""", "")
print("The scripts fit the current build.")
