"""Sends events to an HTTPS collector in the way the server does: over TLS, with many events in each request.

    python send_https.py splunk HOST PORT FINGERPRINT FILE...
    python send_https.py filebeat HOST PORT FINGERPRINT FILE...

Each file has lines of the JSON Lines log, and counts as one start of the server. The token for Splunk or the password
for Filebeat comes from HTTPS_SECRET. It sends nothing if the collector has another certificate.
Every request goes out twice, as when its answer gets lost on the way back. So the collector gets every event twice.
"""
import base64
import hashlib
import http.client
import json
import os
import pathlib
import sys

from elastic_json import lines_of, moment
from send_syslog import trusted

SERVER = {"splunk": "FTP01", "filebeat": "ftp01.example.com"}  # Splunk gets the short name, and the others the full one
MOST_EVENTS, MOST_BYTES = 500, 512 * 1024  # in one request


def is_object(line):
    """The server sends whole JSON objects only. The samples have cut-off lines too, and {}, which is no event."""
    try:
        return isinstance(json.loads(line), dict)
    except ValueError:
        return False


def numbered(lines, start):
    """The events of one start of the server, each with its record ID. The name of the start gives the first part of it."""
    start = hashlib.sha256(start.encode()).hexdigest()[:16]
    return ['%s"record_id":"%s-%d"}' % ("{" if line == "{}" else line[:-1] + ",", start, number)
            for number, line in enumerate(filter(is_object, lines), 1)]


def events_of(folder):
    """The events that the command line sends for the logs in this folder."""
    return [event for file in sorted(pathlib.Path(folder).glob("*.jsonl")) for event in numbered(lines_of(folder, file.name), file.name)]


def for_splunk(event, server):
    when = json.loads(event).get("time")
    return '{%s"host":"%s","source":"bpftpserver","sourcetype":"bpftpserver:json","index":"bpftpserver","event":%s}\n' % (
        '"time":%.3f,' % moment(when).timestamp() if when else "", server, event)


def for_filebeat(event, server):
    """One value of a JSON array. The brackets are added to the whole request."""
    return '%s,"computer":"%s"}' % (event[:-1], server)


# How each collector gets an event, what is between two of them, the path, and how the server signs in.
WAYS = {"splunk": (for_splunk, "%s", "", "/services/collector/event", lambda secret: "Splunk " + secret),
        "filebeat": (for_filebeat, "[%s]", ",", "/bpftpserver?wait_for_completion_timeout=20s",
                     lambda secret: "Basic " + base64.b64encode(("bpftpserver:" + secret).encode()).decode())}


def requests(way, events, server):
    """The bodies of the requests."""
    form, whole, between = WAYS[way][:3]
    batch, size = [], 0
    for text in [form(event, server) for event in events] + [None]:
        if batch and (text is None or len(batch) == MOST_EVENTS or size + len(text.encode()) + 1 > MOST_BYTES):
            yield (whole % between.join(batch)).encode("utf-8")
            batch, size = [], 0
        if text is not None:
            batch.append(text)
            size += len(text.encode()) + 1


def send(way, host, port, fingerprint, events, server=None):
    path, sign_in = WAYS[way][3:]
    headers = {"Content-Type": "application/json", "User-Agent": "bpftpserver", "Authorization": sign_in(os.environ["HTTPS_SECRET"])}
    for body in requests(way, events, server or SERVER[way]):
        for _ in range(2):
            with trusted(host, port, fingerprint) as link:
                connection = http.client.HTTPConnection(host, int(port))
                connection.sock = link
                connection.request("POST", path, body, headers)
                answer = connection.getresponse()
                if answer.status != 200:
                    raise SystemExit("%d %s" % (answer.status, answer.read()[:400]))


if __name__ == "__main__":
    if len(sys.argv) < 6 or sys.argv[1] not in WAYS:
        sys.exit(__doc__)
    for file in map(pathlib.Path, sys.argv[5:]):
        found = numbered(lines_of(file.parent, file.name), file.name)
        send(*sys.argv[1:5], found)
        print("%d events from %s, each of them twice" % (len(found), file))
