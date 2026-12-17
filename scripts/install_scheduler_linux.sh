#!/bin/bash
# Install the recurring scheduler as a systemd user service.
# Does not modify the old scan timer.

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SERVICE_PROJECT_DIR="$HOME/.wifi_security_scheduler_project"
PYTHON="$PROJECT_DIR/.venv-kali/bin/python"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_FILE="$UNIT_DIR/wifi-security-scheduler.service"

if [ ! -x "$PYTHON" ]; then
    echo "Project virtual-environment Python not found: $PYTHON"
else
    mkdir -p "$UNIT_DIR"
    ln -sfn "$PROJECT_DIR" "$SERVICE_PROJECT_DIR"

    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Wi-Fi Security System recurring scan scheduler
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$SERVICE_PROJECT_DIR
ExecStart="$PYTHON" -m monitor.scheduler_service
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

    systemctl --user daemon-reload
    systemctl --user enable --now wifi-security-scheduler.service

    echo "Scheduler service installation command completed."
    echo "The existing wifi-security-main-scan.timer was not changed."
fi
