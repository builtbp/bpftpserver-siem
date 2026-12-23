"""The Elasticsearch side of the recipe test for events that the server sends itself.

    python elastic_https.py command TEXT [FOLDER]   print the commands of the README that contain TEXT. Each value that
                                                    "keystore add" asks for comes from a file in FOLDER
    python elastic_https.py check FOLDER            compare Elasticsearch with the logs in FOLDER, after send_https.py
                                                    has sent them

send_https.py sends every event twice. "check" passes only when Elasticsearch has each of them once, with every value,
and when every search returns the rows that the logs say.
"""
import json
import sys

import elastic
import elastic_json
import elastic_syslog
import send_https

README = "elastic/https/README.md"
SERVER = send_https.SERVER["filebeat"]
# Filebeat and the pipeline add these. They are not values of an event.
ADDED = ("agent.", "ecs.", "input.", "event.ingested")


def as_filebeat_writes(text):
    """Filebeat reads each object, and writes it for the pipeline with its values in the order of their names."""
    return json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check(folder):
    report, kinds = elastic.Report(), elastic_json.event_kinds()
    texts = send_https.events_of(folder)
    sent = [text for text in texts if '"action":"FTPClient_Protocol_' not in text]
    wanted = [{**elastic_json.document(as_filebeat_writes(send_https.for_filebeat(text, SERVER)), kinds), "host.name": SERVER} for text in sent]
    found, read = elastic_json.documents(2 * len(wanted), len(wanted)), elastic_json.lines_sent()
    report("Filebeat sent every event twice", read == 2 * len(wanted),
           "%d events, %d without the commands, %d sent" % (len(texts), len(sent), read))
    elastic_json.compare(report, wanted, found, SERVER, ADDED)
    return report.end()


if __name__ == "__main__":
    if sys.argv[1:2] == ["command"]:
        print(elastic_syslog.command(*sys.argv[2:], readme=README))
    elif sys.argv[1:2] == ["check"]:
        sys.exit(check(sys.argv[2]))
    else:
        sys.exit(__doc__)
