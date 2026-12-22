"""Changes values in the test server's settings file. The server must be stopped.

    python set_setting.py <bpftpserver.ini> <section> <name>=<value> [<name>=<value> ...]
"""
import pathlib
import re
import sys

path, section, pairs = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
text = path.read_bytes().decode("latin-1")
if "\n[%s]\r\n" % section not in "\n" + text:
    text = text.rstrip("\r\n") + "\r\n\r\n[%s]\r\n" % section
found = re.search(r"(?ms)^\[%s\]\r\n(.*?)(?=^\[|\Z)" % re.escape(section), text)
body = found.group(1)
for pair in pairs:
    body = re.sub(r"(?m)^%s=.*\r\n" % re.escape(pair.split("=", 1)[0]), "", body)
text = text[:found.start(1)] + "".join(pair + "\r\n" for pair in pairs) + body + text[found.end(1):]
path.write_bytes(text.encode("latin-1"))
print("[%s] %s" % (section, " ".join(pairs)))
