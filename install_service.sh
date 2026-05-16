#!/bin/bash
# install_service.sh - Установка Secure FS Guard как системной службы

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

INSTALL_DIR="/opt/secure-fs-guard"
SERVICE_NAME="secure-fs-guard"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
CONFIG_DIR="/etc/secure_fs_guard"
LOG_DIR="/var/log/secure_fs_guard"
STORAGE_DIR="/var/lib/secure_fs_guard/storage"

echo "============================================================"
echo "  Установка службы Secure FS Guard"
echo "============================================================"
echo

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Требуются root-права. Запустите: sudo $0"
    exit 1
fi

echo "[1/7] Проверка зависимостей..."
command -v python3 >/dev/null 2>&1 || {
    echo "[ERROR] python3 не установлен"
    exit 1
}
command -v systemctl >/dev/null 2>&1 || {
    echo "[ERROR] systemctl не установлен (нужен systemd)"
    exit 1
}

PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "      Python: $PYTHON_VERSION"
echo "      systemd: доступен"

echo
echo "[2/7] Создание директорий..."
mkdir -p "$INSTALL_DIR"
mkdir -p "$CONFIG_DIR"
mkdir -p "$LOG_DIR"
mkdir -p "$STORAGE_DIR"
chmod 755 "$INSTALL_DIR"
chmod 755 "$CONFIG_DIR"
chmod 700 "$LOG_DIR"
chmod 700 "$STORAGE_DIR"
echo "      $INSTALL_DIR"
echo "      $CONFIG_DIR"
echo "      $LOG_DIR"
echo "      $STORAGE_DIR"

echo
echo "[3/7] Копирование файлов службы..."
cp -r "$PROJECT_DIR/daemon" "$INSTALL_DIR/"
cp -r "$PROJECT_DIR/gui" "$INSTALL_DIR/"
cp "$PROJECT_DIR/requirements.txt" "$INSTALL_DIR/"
chmod 755 "$INSTALL_DIR/daemon/main.py"
echo "      Исходники скопированы в $INSTALL_DIR"

echo
echo "[4/7] Установка Python-зависимостей..."
if python3 -m venv --help >/dev/null 2>&1; then
    python3 -m venv "$INSTALL_DIR/venv" 2>/dev/null || true
    if [ -d "$INSTALL_DIR/venv" ]; then
        "$INSTALL_DIR/venv/bin/pip" install -q --upgrade pip
        "$INSTALL_DIR/venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"
        PYTHON_BIN="$INSTALL_DIR/venv/bin/python3"
        echo "      Использована виртуальная среда: $INSTALL_DIR/venv"
    else
        pip3 install -q -r "$INSTALL_DIR/requirements.txt"
        PYTHON_BIN="/usr/bin/python3"
        echo "      Установлено в системный Python"
    fi
else
    pip3 install -q -r "$INSTALL_DIR/requirements.txt"
    PYTHON_BIN="/usr/bin/python3"
    echo "      Установлено в системный Python (модуль venv недоступен)"
fi

echo
echo "[5/7] Создание конфигурации..."
if [ ! -f "$CONFIG_DIR/system.yaml" ]; then
    cp "$PROJECT_DIR/config/system.yaml" "$CONFIG_DIR/system.yaml"
    chmod 644 "$CONFIG_DIR/system.yaml"
    echo "      Конфигурация по умолчанию установлена"
else
    echo "      Сохранена существующая конфигурация"
fi

echo
echo "[6/7] Создание systemd unit-файла..."
cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Secure FS Guard - File System Integrity Control
After=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$PYTHON_BIN $INSTALL_DIR/daemon/main.py --config $CONFIG_DIR/system.yaml
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=secure-fs-guard

# Ограничения безопасности
NoNewPrivileges=no
PrivateTmp=true
ProtectSystem=false
ProtectHome=no
# Службе нужен доступ ко всем защищаемым файлам и к /var/run

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$SERVICE_FILE"
echo "      Unit-файл: $SERVICE_FILE"

echo
echo "[7/7] Регистрация и запуск службы..."
systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
echo "      Автозапуск включён"

if systemctl is-active --quiet "$SERVICE_NAME"; then
    systemctl restart "$SERVICE_NAME"
    echo "      Служба перезапущена"
else
    systemctl start "$SERVICE_NAME"
    echo "      Служба запущена"
fi

sleep 2

echo
echo "============================================================"
if systemctl is-active --quiet "$SERVICE_NAME"; then
    echo "  [OK] Установка завершена успешно"
    echo "============================================================"
    echo
    echo "  Статус:    systemctl status $SERVICE_NAME"
    echo "  Логи:      journalctl -u $SERVICE_NAME -f"
    echo "            или tail -f $LOG_DIR/system.log"
    echo "  GUI:       sudo python3 $INSTALL_DIR/gui/gui_main.py"
    echo "  Конфиг:    $CONFIG_DIR/system.yaml"
else
    echo "  [ERROR] Служба не запустилась"
    echo "============================================================"
    echo "  Проверьте:  journalctl -u $SERVICE_NAME -n 50"
    exit 1
fi
