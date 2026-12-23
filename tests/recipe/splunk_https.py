"""The Splunk side of the recipe test for events that the server sends itself.

    python splunk_https.py token           make the token of step 3 in the README, and print it
    python splunk_https.py command TEXT    print the command of the README that contains TEXT
    python splunk_https.py check FOLDER    compare Splunk with the logs in FOLDER, after send_https.py has sent them

send_https.py sends every event twice. "check" works out the fields of every event and the rows of every search from
the logs, and it passes only when each search counts an event once.
"""
import collections
import json
import sys

import send_https
import splunk
import splunk_json
from elastic import readme_block

HOST = send_https.SERVER["splunk"]
INPUTS = "/servicesNS/nobody/splunk_httpinput/data/inputs/http"
PAGE = "splunk/https/README.md"


def token():
    """What the README does in Splunk Web: turn the collector on, and make a token for this one index."""
    splunk.call(INPUTS + "/http", {"disabled": 0, "output_mode": "json"})
    made = splunk.call(INPUTS, {"name": "bpftpserver", "index": "bpftpserver", "indexes": "bpftpserver", "output_mode": "json"})
    return made["entry"][0]["content"]["token"]


def check(folder):
    report = splunk.Report()
    texts = send_https.events_of(folder)
    sent = [text for text in texts if not splunk_json.COMMAND.match(text)]
    splunk.arrived(2 * len(sent), splunk_json.LINES)
    rows = splunk.run(splunk_json.LINES + "| table " + splunk.COLUMNS)[1]
    left, right = collections.Counter(sent + sent), collections.Counter(row["_raw"] for row in rows)
    report("Splunk has both copies of every event, without the commands", left == right,
           "%d events, %d without the commands, %d in Splunk" % (len(texts), len(sent), len(rows)))
    for name, some in ("not in Splunk", left - right), ("not in the log", right - left):
        for text in list(some.elements())[:3]:
            print("      %s: %s" % (name, text[:300]))

    lines, wanted, found = [], {}, {row["_raw"]: row for row in rows}
    for text in sent:
        if '"action":' in text:
            line, fields = splunk_json.event(text, HOST)
            lines.append(line)
            wanted[text] = line.time, {**fields, "bpftp_record_id": json.loads(text)["record_id"]}
    report.values(found, wanted)
    strange = [found.get(text, {}) for text in sent if text not in wanted]
    report("what is not an event of the server has no fields", len(strange) == 1 and "_raw" in strange[0]
           and not any(name.startswith("bpftp_") for name in strange[0]), "%d of %d" % (len(strange), len(sent)))
    hosts = {row["host"] for row in rows}
    report("every event has the name of its server", hosts == {HOST}, ", ".join(sorted(hosts)))
    report.searches([line for line in lines if line.id != splunk_json.NO_NUMBER])
    return report.end()


if __name__ == "__main__":
    if sys.argv[1:] == ["token"]:
        print(token())
    elif sys.argv[1:2] == ["command"]:
        print(readme_block("bash", sys.argv[2], PAGE))
    elif sys.argv[1:2] == ["check"]:
        sys.exit(check(sys.argv[2]))
    else:
        sys.exit(__doc__)
