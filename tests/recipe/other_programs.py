"""Does the add-on leave the events of other programs in the Windows Application log alone?

    python other_programs.py

Splunk's own Add-on for Microsoft Windows gives the standard fields, such as user and dest, to every Windows event. Its files
need a Splunkbase account, so an app with a few settings of the same kind takes its place here. An event of another program has
to keep the fields of that app. An event of the server has to get those of our add-on. SPLUNK_PASSWORD comes from install_splunk.ps1.
"""
import datetime
import sys
import urllib.parse

import elastic
import splunk
from elastic import REPO

sys.path.insert(0, str(REPO / "tools"))
import make_samples  # noqa: E402

APP, HOST, SOURCE_TYPE = "another_addon", "other-programs", "XmlWinEventLog"
OURS = {"app": "bpftpserver", "vendor_product": "BulletProof FTP Server", "signature_id": "2002", "dest": HOST, "user": "ada",
        "src": "203.0.113.10", "action": "success", "severity": "informational", "bpftp_user": "ada"}
THEIRS = {name: "their " + name for name in OURS if not name.startswith("bpftp_")}


def install():
    """The other add-on: a stanza for the source type of all Windows events, and its settings are for every app."""
    app = "/servicesNS/nobody/%s/configs/conf-props" % APP
    splunk.call("/services/apps/local", {"name": APP, "output_mode": "json"})
    splunk.call(app, {"name": SOURCE_TYPE, "output_mode": "json", **{"EVAL-" + name: '"%s"' % text for name, text in THEIRS.items()}})
    splunk.call("%s/%s/acl" % (app, SOURCE_TYPE), {"owner": "nobody", "sharing": "global", "output_mode": "json"})


def send():
    """Two events that differ only in the name of the program."""
    when = datetime.datetime.now(datetime.timezone.utc)
    login = make_samples.event_xml(1, when, 2002, ["ada", OURS["src"], "[000001]", "", "INFO: logged in.", "", "success"], computer=HOST)
    other = login.replace("<Provider Name='BulletProof FTP Server'", "<Provider Name='Another Program'")
    assert other != login
    place = {"index": "bpftpserver", "host": HOST, "source": "XmlWinEventLog:Application", "sourcetype": SOURCE_TYPE}
    lines = "".join("%s %s\n" % (when.isoformat(timespec="milliseconds"), event) for event in (login, other))
    splunk.call("/services/receivers/stream?" + urllib.parse.urlencode(place), lines.encode("utf-8"))


def check():
    report = elastic.Report()
    found = "index=bpftpserver host=%s " % HOST
    report("both events arrived", splunk.arrived(2, found) == 2)
    for title, provider, kind, wanted in (("another program", "Another Program", SOURCE_TYPE, THEIRS),
                                          ("the server", "BulletProof FTP Server", "bpftpserver:eventlog", OURS)):
        rows = splunk.run("%s \"<Provider Name='%s'\" | table sourcetype %s" % (found, provider, " ".join(OURS)))[1]
        report("the fields of an event of " + title, rows == [{"sourcetype": kind, **wanted}], str(rows))
    return report.end()


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    install()
    send()
    sys.exit(check())
