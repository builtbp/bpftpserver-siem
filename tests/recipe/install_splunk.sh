#!/bin/bash
# Steps 1 to 5 of splunk/syslog/README.md or steps 1 to 4 of splunk/https/README.md, with the commands that the README has.
#   install_splunk.sh syslog|https
# Both start with Splunk Enterprise, its trial license and the add-on. For syslog there are rsyslog and a Universal
# Forwarder too. All of it is on this one machine, so the forwarder gets its own management port.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "This is for a throwaway GitHub Actions machine only."; exit 1; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
way=$1
version=10.9.0.3 build=ea9017c935fa
password=$(openssl rand -hex 12)
echo "::add-mask::$password"
echo "SPLUNK_PASSWORD=$password" >> "$GITHUB_ENV"
cd "$(mktemp -d)"
chmod 755 .

download() {
  local file=$2-$version-$build-linux-amd64.deb
  curl -fsS --retry 5 --retry-all-errors --remote-name-all "https://download.splunk.com/products/$1/releases/$version/linux/$file"{,.sha512}
  sha512sum -c "$file.sha512"
}
readme() { python "$repo/tests/recipe/splunk_$way.py" command "$1" | bash -euo pipefail; }
splunk() { sudo -u splunk /opt/splunk/bin/splunk "$@"; }

download splunk splunk
sudo dpkg -i splunk-*.deb | tail -n 1
splunk start --accept-license --answer-yes --no-prompt --seed-passwd "$password" | tail -n 3
splunk add index bpftpserver -auth "admin:$password"
python "$repo/tools/package_splunk_ta.py" --out-dir .
chmod 644 TA-bpftpserver-*.tgz
splunk install app "$PWD"/TA-bpftpserver-*.tgz -auth "admin:$password"
splunk restart | tail -n 1

if [ "$way" = https ]; then
  secret=$(SPLUNK_PASSWORD=$password python "$repo/tests/recipe/splunk_https.py" token)
  echo "::add-mask::$secret"
  echo "HTTPS_SECRET=$secret" >> "$GITHUB_ENV"
  readme "openssl x509" > "$RUNNER_TEMP/fingerprint"
  exit
fi

splunk enable listen 9997 -auth "admin:$password"
sudo apt-get update -qq
readme "apt-get install"
readme "openssl req" | tail -n 1 > "$RUNNER_TEMP/fingerprint"
sudo cp "$repo/splunk/syslog/rsyslog.conf" /etc/rsyslog.d/bpftpserver.conf
readme "rsyslogd -N1"
readme "cron.daily"

download universalforwarder splunkforwarder
readme "dpkg -i"
app=/opt/splunkforwarder/etc/apps/bpftpserver_inputs/local
sudo cp "$repo/splunk/syslog/inputs.conf" $app
sed -n '/^\[tcpout\]$/,/^```$/p' "$repo/splunk/README.md" | sed '/^```$/d; s/SPLUNK-HOST/localhost/' | sudo tee $app/outputs.conf
printf '[settings]\nmgmtHostPort = 127.0.0.1:8090\n' | sudo tee /opt/splunkforwarder/etc/system/local/web.conf
readme "enable boot-start"
