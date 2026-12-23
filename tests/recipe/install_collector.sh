#!/bin/bash
# Steps 1 to 5 of elastic/syslog/README.md or of elastic/https/README.md, with the commands that the README has.
#   install_collector.sh syslog|https
# "keystore add" normally asks for each value. Here each one comes from a file with no line break.
set -euo pipefail
cd "$(dirname "$0")/../.."
way=$1
package=filebeat-9.6.0-amd64.deb
values=$(mktemp -d)
readme() { python "tests/recipe/elastic_$way.py" command "$@" | bash -euo pipefail; }

python tests/recipe/elastic_json.py keys "$values"
printf localhost > "$values/ES_HOST"
openssl x509 -in "$ES_CA_FILE" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':\n' > "$values/ES_CA_FINGERPRINT"
if [ "$way" = https ]; then
  secret=$(readme "openssl rand")
  echo "::add-mask::$secret"
  echo "HTTPS_SECRET=$secret" >> "$GITHUB_ENV"
  printf %s "$secret" > "$values/HTTPS_PASSWORD"
fi

(
  cd "$(mktemp -d)"
  curl -fsS --retry 5 --retry-all-errors --remote-name-all "https://artifacts.elastic.co/downloads/beats/filebeat/$package"{,.sha512}
  sha512sum -c "$package.sha512"
  sudo dpkg -i "$package"
)
sudo cp "elastic/$way/filebeat.yml" /etc/filebeat/filebeat.yml
readme "openssl req" | tail -n 1 > "$RUNNER_TEMP/fingerprint"
readme "keystore create" "$values"
rm -r "$values"
readme "systemctl enable"
