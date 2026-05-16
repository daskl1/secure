#!/bin/bash
# uninstall.sh - Удаление Secure FS Guard

set -e

INSTALL_DIR="/opt/secure-fs-guard"
SERVICE_NAME="secure-fs-guard"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
CONFIG_DIR="/etc/secure_fs_guard"
LOG_DIR="/var/log/secure_fs_guard"
STORAGE_DIR="/var/lib/secure_fs_guard"

echo "============================================================"
echo "  Удаление Secure FS Guard"
echo "============================================================"
echo

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Требуются root-права. Запустите: sudo $0"
    exit 1
fi

read -rp "Удалить конфигурацию, логи и базу хэшей? [y/N] " REMOVE_DATA
REMOVE_DATA=${REMOVE_DATA:-n}

echo
echo "[1/4] Остановка службы..."
if systemctl is-active --quiet "$SERVICE_NAME"; then
    systemctl stop "$SERVICE_NAME"
    echo "      Служба остановлена"
else
    echo "      Служба не была запущена"
fi

if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1
    echo "      Автозапуск отключён"
fi

echo
echo "[2/4] Удаление unit-файла..."
if [ -f "$SERVICE_FILE" ]; then
    rm -f "$SERVICE_FILE"
    systemctl daemon-reload
    echo "      Unit-файл удалён"
fi

echo
echo "[3/4] Удаление файлов приложения..."
if [ -d "$INSTALL_DIR" ]; then
    rm -rf "$INSTALL_DIR"
    echo "      $INSTALL_DIR удалён"
fi

echo
echo "[4/4] Удаление пользовательских данных..."
if [[ "$REMOVE_DATA" =~ ^[Yy]$ ]]; then
    rm -rf "$CONFIG_DIR" "$LOG_DIR" "$STORAGE_DIR"
    echo "      Конфигурация, логи и база удалены"
else
    echo "      Данные сохранены:"
    echo "        $CONFIG_DIR"
    echo "        $LOG_DIR"
    echo "        $STORAGE_DIR"
fi

echo
echo "============================================================"
echo "  [OK] Удаление завершено"
echo "============================================================"
