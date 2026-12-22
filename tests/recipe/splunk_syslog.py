"""The Splunk side of the recipe test for syslog.

    python splunk_syslog.py command TEXT    print the commands of the README that contain TEXT
    python splunk_syslog.py check FOLDER    compare Splunk with the messages in FOLDER

A message has the values of a line of the JSON Lines log. So "check" makes that line of it, and splunk_json.py
says which fields and rows Splunk must have.
"""
import json
import re
import sys

import elastic_syslog
import splunk
import splunk_json
from elastic import readme_block
from elastic_json import lines_of

LINES = "index=bpftpserver sourcetype=bpftpserver:syslog "
PAGE = "splunk/syslog/README.md"
README = (splunk.REPO / PAGE).read_text(encoding="utf-8")
START = re.compile(r"<\d+>1 (\S+) (\S+) \S+ \S+ \S+ \[bpftp@67896")
COMMAND = re.compile(START.pattern + ' action="FTPClient_Protocol_')  # rsyslog leaves these out


def event(text, computer):
    """The same as splunk_json.event(), for a message. One that was cut off on its way has the values before the cut."""
    start, whole = START.match(text), elastic_syslog.MESSAGE.fullmatch(text)
    if not start:
        raise ValueError("not a message of the server")
    when, computer = start.groups()
    line = elastic_syslog.as_line(*whole.groups()[6:] if whole else (text[start.end():], ""), elastic_syslog.utc(when))
    for values in line, line["data"]:  # Splunk removes the spaces at both ends of a value
        values.update({name: value.strip() for name, value in values.items() if isinstance(value, str)})
    found, fields = splunk_json.event(json.dumps(line), computer)
    return found._replace(record=text), fields


if __name__ == "__main__":
    command, target = sys.argv[1:]
    if command == "command":
        print(readme_block("bash", target, PAGE))
    elif command == "check":
        sys.exit(splunk_json.compare("syslog", LINES, README, lines_of(target, "*.log"), COMMAND, event))
    else:
        sys.exit(__doc__)
