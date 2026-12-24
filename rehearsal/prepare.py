"""Makes the recipe's scripts fit the build that customers can download today, in this checkout only.

Its trial allows one account, and it has no JSON log. So there is one account, and the two boxes that this build already
has on the page Settings, Logging, Settings are off at first. A read-only account is not there, so nothing is refused to it."""
import pathlib

HERE = pathlib.Path(__file__).resolve().parents[1] / "tests" / "recipe"


def change(name, old, new):
    path = HERE / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (name, old, text.count(old))
    path.write_bytes(text.replace(old, new).encode("utf-8"))


change("start_server.ps1", "foreach ($user in @('recipe-user', 'RWDAMLSK'), @('recipe-reader', 'RLS')) {",
       "foreach ($user in , @('recipe-user', 'RWDAMLSK')) {")
change("recipe_settings.py", "[LogHealth]\n", "[LogOptions]\nLoggingToScreen=0\nLoggingToFile=0\n\n[LogHealth]\n")
change("traffic.py", """    ftp = ftp_login("recipe-reader", password)
    refused_request(ftp, "MFMT 20200101000000 ftp-file.bin")
    ftp.quit()
""", "")
print("The scripts fit the current build.")
