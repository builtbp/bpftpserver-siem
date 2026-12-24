BulletProof FTP Server Add-on
Version 0.8.2

This add-on gives a field name to every value in the Windows events of
BulletProof FTP Server: who logged in, from which address, which file was
uploaded, downloaded or deleted, why a login failed, and what an administrator
changed. It has a dashboard, and it maps the events to the Splunk Common
Information Model (CIM). It does the same for the JSON Lines log and the syslog
messages of later builds of the server, and for the events that they send to
Splunk themselves.

BulletProof FTP Server is an FTP, FTPS and SFTP server for Windows:
https://bpftpserver.com/


What you need

  - BulletProof FTP Server 2027.0.0.1 BETA or later.
  - A Splunk Universal Forwarder on the same Windows machine.
  - Splunk Enterprise. Tested with versions 10.6 and 10.9. Other versions and
    Splunk Cloud Platform are not tested.

What was tested, and what was not:
https://github.com/builtbp/bpftpserver-siem/tree/main/splunk


Installation

  1. In BulletProof FTP Server open Settings, Logging, Events. Keep "Write to
     the Windows Event Log" checked, and turn on the rows you want to search.
     Connections and file activity are off by default.

  2. In Splunk create an index named bpftpserver.

  3. Install this add-on before the first event arrives: Apps, Manage, Install
     App From File. It goes on your search heads, and on your indexers or the
     heavy forwarder that gets the events.

  4. On the FTP server put this in the inputs.conf of a forwarder app, for
     example etc\apps\bpftpserver_inputs\local\inputs.conf, and restart the
     forwarder:

       [WinEventLog://Application]
       disabled = 0
       renderXml = true
       whitelist1 = $XmlRegex="<Provider Name=[\x27\x22]BulletProof FTP Server[\x27\x22]"
       index = bpftpserver

The same steps with more detail: https://bpftpserver.com/docs/siem/splunk

Later builds of the server can send the events to Splunk themselves, over HTTPS
or as syslog messages, and write a JSON Lines log. To use one of these in place
of the Windows events, follow one of these:
https://github.com/builtbp/bpftpserver-siem/tree/main/splunk/https
https://github.com/builtbp/bpftpserver-siem/tree/main/splunk/json-log
https://github.com/builtbp/bpftpserver-siem/tree/main/splunk/syslog


Configuration

The add-on needs no configuration, unless your index has another name. Then
create local/eventtypes.conf in the add-on's folder with your index name in
this event type:

       [bpftp_events]
       search = index=bpftpserver bpftp_event_id=* ((source="*WinEventLog:Application" "BulletProof FTP Server") OR sourcetype="bpftpserver:json" OR sourcetype="bpftpserver:syslog")


How to use it

The dashboard shows logins, failed logins by address, password sprays, bans,
downloads by account, deleted and renamed files, admin changes and errors. Open
Search & Reporting, Dashboards, change the filter "This app's" to "All", and
select "BulletProof FTP Server". Its address is /app/search/bpftpserver.

To change the dashboard, make a copy (Actions, Clone dashboard) and change that.
A changed original stays as it is when you install a newer version of the
add-on.

This search lists the Event IDs that have arrived:

       index=bpftpserver eventtype=bpftp_events | stats count by bpftp_event_id

Failed logins by address:

       index=bpftpserver eventtype=bpftp_events bpftp_event_id=2003
       | dedup bpftp_record_id keepempty=true
       | stats count, dc(eval(lower(bpftp_user))) as accounts by bpftp_client_ip
       | sort - count

Every field and more searches:
https://github.com/builtbp/bpftpserver-siem/tree/main/splunk


Troubleshooting

  - No events arrive: make one login with a wrong password, then look for Event
    ID 2003 from "BulletProof FTP Server" in the Windows Application log. If it
    is there, check the forwarder's inputs.conf and outputs.conf.
  - Events arrive, but they have no bpftp_ fields: inputs.conf needs
    renderXml = true. The add-on reads the XML form of the events.
  - The events have fields, but eventtype=bpftp_events finds nothing: they are
    in another index. See Configuration.
  - Windows events have bpftp_ fields, but not the standard ones, such as user
    and src: they need the source type bpftpserver:eventlog. The add-on sets it
    when an event arrives, so it has to be on the Splunk that gets the events
    from the forwarder. Events that arrived earlier keep their old source type.


Data and privacy

The add-on has no scripts and no inputs of its own. It collects nothing and
sends nothing. From the JSON Lines log, and from what the server sends itself, it
leaves out the commands of the clients and the answers of the server, so Splunk
does not index them.


Support

  - https://bpftpserver.com/support
  - Problems with the add-on: https://github.com/builtbp/bpftpserver-siem/issues


License

Apache License 2.0. See the file LICENSE.


Release notes

0.8.2
  - Splunkbase accepts the package. Version 0.8.1 had a field in app.manifest
    that Splunk does not know. Nothing else changed.

0.8.1
  - The dashboard counts failed logins for "admin" and "Admin" as one account. A
    failed login has the name as the client typed it.

0.8.0
  - The alerts that the server raises itself (events 8011 to 8018), with an
    event type of their own, bpftp_security_alert.
  - Who is banned, and by whom, for event 4015 of the JSON Lines log and
    syslog: bpftp_banned_address and bpftp_banned_by.

0.7.0
  - The events that the server sends to Splunk itself, over HTTPS. A new field
    bpftp_record_id is the same for each copy of an event, and the dashboard
    counts such an event once.
  - Event 8005: the system that the server sends its events to has refused
    some of them. It is on the dashboard, with a severity of medium.

0.6.0
  - Events of other programs in the Windows Application log keep the fields that
    another add-on gives them, such as Splunk's Add-on for Microsoft Windows.
    Next to the versions before, they lost the standard fields (user, src, dest,
    action and so on).
  - For that, the server's Windows events now have a source type of their own,
    bpftpserver:eventlog. The add-on sets it when an event arrives. So it also
    goes on your indexers, or on the heavy forwarder that gets the events.
  - Windows events that arrived before keep their source type. They still have
    the bpftp_ fields and dest, but not the other standard fields.

0.5.0
  - The server's JSON Lines log, source type bpftpserver:json, and its syslog
    messages, source type bpftpserver:syslog. The values have the same field
    names as those of the Windows events.

0.4.0
  - Fields for the state of the server's logs (events 8002, 8003 and 8004).
  - file_name has the name of a deleted folder. It was empty.

0.3.0
  - A dashboard.

0.2.0
  - Admin changes (event 8001) have their own fields: account, machine, origin,
    setting, action, old and new value.
  - Sizes of transfers (bpftp_bytes) and results (bpftp_result).
  - file_name is right for Windows paths.

0.1.0
  - First version: logins, failed logins, file activity, refused connections,
    license problems and errors.
