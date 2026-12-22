#!/bin/bash
# Steps 1 to 5 of elastic/syslog/README.md, with the commands that the README has.
# "keystore add" normally asks for each value. Here each one comes from a file with no line break.
set -euo pipefail
cd "$(dirname "$0")/../.."
package=filebeat-${1:-9.6.0}-amd64.deb
values=$(mktemp -d)
readme() { python tests/recipe/elastic_syslog.py command "$@" | bash -euo pipefail; }

python tests/recipe/elastic_json.py keys "$values"
printf localhost > "$values/ES_HOST"
openssl x509 -in "$ES_CA_FILE" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':\n' > "$values/ES_CA_FINGERPRINT"

(
  cd "$(mktemp -d)"
  curl -fsS --retry 5 --retry-all-errors --remote-name-all "https://artifacts.elastic.co/downloads/beats/filebeat/$package"{,.sha512}
  sha512sum -c "$package.sha512"
  sudo dpkg -i "$package"
)
sudo cp elastic/syslog/filebeat.yml /etc/filebeat/filebeat.yml
readme "openssl req" | tail -n 1 > "$RUNNER_TEMP/fingerprint"
readme "keystore create" "$values"
rm -r "$values"
readme "systemctl enable"
