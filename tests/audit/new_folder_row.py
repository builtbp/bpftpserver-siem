"""Checks the row "Creating a new Folder/Directory" in the Windows Event Log column, in the settings file.

    python new_folder_row.py <bpftpserver.ini>
"""
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_bytes().decode("latin-1")
section = re.search(r"(?ms)^\[LogEventLog\]\r?\n(.*?)(?=^\[|\Z)", text)
if not section:
    sys.exit("no [LogEventLog] section")
body = re.sub(r"(?m)^MakeDir=.*\r?\n", "", section.group(1))
text = text[:section.start(1)] + "MakeDir=1\r\n" + body + text[section.end(1):]
path.write_bytes(text.encode("latin-1"))
print("MakeDir=1 in [LogEventLog]")
