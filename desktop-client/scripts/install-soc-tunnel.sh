#!/usr/bin/env bash
set -euo pipefail
umask 077
image=${1:?Usage: install-soc-tunnel.sh /absolute/application-image}
[[ "$image" == /* && "$image" != *$'\n'* && "$image" != *'%'* && "$image" != *'"'* && "$image" != *'\'* ]] || exit 2
[[ -x "$image/bin/soc-ssm-tunnel" && -x "$image/bin/flare-soc-launcher" ]] || exit 2
install -d -m 700 "$HOME/.config/systemd/user"
unit="$HOME/.config/systemd/user/flare-soc-tunnel.service"
if [[ -e "$unit" ]]; then cp -p -- "$unit" "$unit.before-v2-$(date -u +%Y%m%dT%H%M%SZ)"; fi
candidate=$(mktemp "$HOME/.config/systemd/user/flare-soc-tunnel.XXXXXX")
trap 'rm -f -- "$candidate"' EXIT
cat > "$candidate" <<UNIT
[Unit]
Description=Flare SOC private SSM tunnel
StartLimitIntervalSec=300
StartLimitBurst=6
[Service]
Type=simple
ExecStart="$image/bin/soc-ssm-tunnel"
Restart=on-failure
RestartSec=10
RestartPreventExitStatus=75
TimeoutStopSec=10
UNIT
chmod 600 "$candidate"
mv -- "$candidate" "$unit"
systemctl --user daemon-reload
printf 'Installed tunnel definition. It was not started; EC2 state is unchanged.\n'
