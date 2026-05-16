# gui/styles.py
"""
Графическая тема приложения.
"""

from __future__ import annotations


class Palette:

    # Фон и поверхности
    BG_PRIMARY: str = "#1a1d23"
    BG_SECONDARY: str = "#22262e"
    BG_TERTIARY: str = "#2a2e38"
    BG_ELEVATED: str = "#323742"

    # Границы и разделители
    BORDER: str = "#3a3f4b"
    BORDER_STRONG: str = "#4a5060"

    # Текст
    TEXT_PRIMARY: str = "#e4e6eb"
    TEXT_SECONDARY: str = "#b0b3b8"
    TEXT_DISABLED: str = "#6c7079"
    TEXT_INVERSE: str = "#1a1d23"

    # Акцент
    ACCENT: str = "#4a90e2"
    ACCENT_HOVER: str = "#5da0f2"
    ACCENT_PRESSED: str = "#3a7fd2"
    ACCENT_DISABLED: str = "#2c4f7a"

    # Статусы
    SUCCESS: str = "#4caf50"
    SUCCESS_BG: str = "#1f3a22"
    WARNING: str = "#ff9800"
    WARNING_BG: str = "#3a2a1a"
    DANGER: str = "#f44336"
    DANGER_BG: str = "#3a1f1f"
    INFO: str = "#4a90e2"
    INFO_BG: str = "#1a2838"

    # Аварийный режим
    EMERGENCY: str = "#d32f2f"
    EMERGENCY_BG: str = "#4a1414"


APP_STYLE: str = f"""

QWidget {{
    background-color: {Palette.BG_PRIMARY};
    color: {Palette.TEXT_PRIMARY};
    font-family: "Segoe UI", "Ubuntu", "Cantarell", system-ui, sans-serif;
    font-size: 13px;
}}

QMainWindow, QDialog {{
    background-color: {Palette.BG_PRIMARY};
}}

QLabel {{
    background: transparent;
    color: {Palette.TEXT_PRIMARY};
}}

QLabel[role="title"] {{
    font-size: 22px;
    font-weight: 600;
    padding: 8px 0;
}}

QLabel[role="subtitle"] {{
    font-size: 14px;
    color: {Palette.TEXT_SECONDARY};
    padding-bottom: 4px;
}}

QLabel[role="caption"] {{
    font-size: 12px;
    color: {Palette.TEXT_SECONDARY};
}}

QLabel[role="status-ok"] {{
    color: {Palette.SUCCESS};
    font-weight: 600;
}}

QLabel[role="status-warn"] {{
    color: {Palette.WARNING};
    font-weight: 600;
}}

QLabel[role="status-danger"] {{
    color: {Palette.DANGER};
    font-weight: 600;
}}

/* Баннер аварийного режима */
QLabel[role="emergency-banner"] {{
    background-color: {Palette.EMERGENCY};
    color: #ffffff;
    padding: 12px 18px;
    font-size: 15px;
    font-weight: 700;
    border-radius: 4px;
}}


QPushButton {{
    background-color: {Palette.BG_ELEVATED};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    padding: 8px 16px;
    font-weight: 500;
    min-height: 20px;
}}

QPushButton:hover {{
    background-color: {Palette.BG_TERTIARY};
    border-color: {Palette.BORDER_STRONG};
}}

QPushButton:pressed {{
    background-color: {Palette.BG_SECONDARY};
}}

QPushButton:disabled {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_DISABLED};
    border-color: {Palette.BORDER};
}}

QPushButton[role="primary"] {{
    background-color: {Palette.ACCENT};
    color: #ffffff;
    border: none;
    font-weight: 600;
}}

QPushButton[role="primary"]:hover {{
    background-color: {Palette.ACCENT_HOVER};
}}

QPushButton[role="primary"]:pressed {{
    background-color: {Palette.ACCENT_PRESSED};
}}

QPushButton[role="primary"]:disabled {{
    background-color: {Palette.ACCENT_DISABLED};
    color: #a0b4cc;
}}

QPushButton[role="danger"] {{
    background-color: {Palette.DANGER};
    color: #ffffff;
    border: none;
}}

QPushButton[role="danger"]:hover {{
    background-color: #e53935;
}}

QPushButton[role="success"] {{
    background-color: {Palette.SUCCESS};
    color: #ffffff;
    border: none;
}}

QPushButton[role="success"]:hover {{
    background-color: #5cbf60;
}}


QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background-color: {Palette.BG_TERTIARY};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    padding: 6px 10px;
    selection-background-color: {Palette.ACCENT};
}}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus,
QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
    border-color: {Palette.ACCENT};
}}

QLineEdit:disabled, QTextEdit:disabled, QPlainTextEdit:disabled,
QSpinBox:disabled, QDoubleSpinBox:disabled, QComboBox:disabled {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_DISABLED};
}}

QComboBox::drop-down {{
    border: none;
    width: 20px;
}}

QComboBox::down-arrow {{
    image: none;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid {Palette.TEXT_SECONDARY};
    margin-right: 8px;
}}

QComboBox QAbstractItemView {{
    background-color: {Palette.BG_TERTIARY};
    color: {Palette.TEXT_PRIMARY};
    selection-background-color: {Palette.ACCENT};
    border: 1px solid {Palette.BORDER};
    outline: none;
}}


QCheckBox, QRadioButton {{
    color: {Palette.TEXT_PRIMARY};
    spacing: 8px;
}}

QCheckBox::indicator, QRadioButton::indicator {{
    width: 16px;
    height: 16px;
    border: 1px solid {Palette.BORDER_STRONG};
    background-color: {Palette.BG_TERTIARY};
}}

QCheckBox::indicator {{
    border-radius: 3px;
}}

QRadioButton::indicator {{
    border-radius: 8px;
}}

QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
    background-color: {Palette.ACCENT};
    border-color: {Palette.ACCENT};
}}

QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
    border-color: {Palette.ACCENT};
}}


QTabWidget::pane {{
    background-color: {Palette.BG_SECONDARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    top: -1px;
}}

QTabBar::tab {{
    background-color: {Palette.BG_PRIMARY};
    color: {Palette.TEXT_SECONDARY};
    border: 1px solid {Palette.BORDER};
    padding: 9px 20px;
    margin-right: 2px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}}

QTabBar::tab:selected {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_PRIMARY};
    border-bottom-color: {Palette.BG_SECONDARY};
    font-weight: 600;
}}

QTabBar::tab:hover:!selected {{
    background-color: {Palette.BG_TERTIARY};
    color: {Palette.TEXT_PRIMARY};
}}


QTableWidget, QTableView {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    gridline-color: {Palette.BORDER};
    selection-background-color: {Palette.ACCENT};
    alternate-background-color: {Palette.BG_TERTIARY};
}}

QTableWidget::item, QTableView::item {{
    padding: 6px 8px;
    border: none;
}}

QTableWidget::item:selected, QTableView::item:selected {{
    background-color: {Palette.ACCENT};
    color: #ffffff;
}}

QHeaderView::section {{
    background-color: {Palette.BG_TERTIARY};
    color: {Palette.TEXT_PRIMARY};
    padding: 8px 10px;
    border: none;
    border-right: 1px solid {Palette.BORDER};
    border-bottom: 1px solid {Palette.BORDER};
    font-weight: 600;
}}

QHeaderView::section:last {{
    border-right: none;
}}


QListWidget, QListView {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    outline: none;
}}

QListWidget::item, QListView::item {{
    padding: 6px 10px;
    border-bottom: 1px solid {Palette.BORDER};
}}

QListWidget::item:selected, QListView::item:selected {{
    background-color: {Palette.ACCENT};
    color: #ffffff;
}}

QListWidget::item:hover, QListView::item:hover {{
    background-color: {Palette.BG_TERTIARY};
}}


QScrollBar:vertical {{
    background-color: {Palette.BG_PRIMARY};
    width: 12px;
    border: none;
}}

QScrollBar::handle:vertical {{
    background-color: {Palette.BG_ELEVATED};
    border-radius: 6px;
    min-height: 30px;
    margin: 2px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {Palette.BORDER_STRONG};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    background: none;
    height: 0;
}}

QScrollBar:horizontal {{
    background-color: {Palette.BG_PRIMARY};
    height: 12px;
    border: none;
}}

QScrollBar::handle:horizontal {{
    background-color: {Palette.BG_ELEVATED};
    border-radius: 6px;
    min-width: 30px;
    margin: 2px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {Palette.BORDER_STRONG};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    background: none;
    width: 0;
}}

QGroupBox {{
    background-color: {Palette.BG_SECONDARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 6px;
    padding-top: 22px;
    margin-top: 8px;
    font-weight: 600;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 8px;
    color: {Palette.TEXT_PRIMARY};
}}

QFrame[role="card"] {{
    background-color: {Palette.BG_SECONDARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 6px;
    padding: 12px;
}}

QFrame[role="card-accent"] {{
    background-color: {Palette.BG_SECONDARY};
    border: 1px solid {Palette.ACCENT};
    border-radius: 6px;
    padding: 12px;
}}

QFrame[role="card-danger"] {{
    background-color: {Palette.DANGER_BG};
    border: 1px solid {Palette.DANGER};
    border-radius: 6px;
    padding: 12px;
}}


QProgressBar {{
    background-color: {Palette.BG_TERTIARY};
    border: 1px solid {Palette.BORDER};
    border-radius: 4px;
    text-align: center;
    color: {Palette.TEXT_PRIMARY};
    min-height: 18px;
}}

QProgressBar::chunk {{
    background-color: {Palette.ACCENT};
    border-radius: 3px;
}}


QMenuBar {{
    background-color: {Palette.BG_SECONDARY};
    border-bottom: 1px solid {Palette.BORDER};
}}

QMenuBar::item {{
    padding: 6px 12px;
    background: transparent;
}}

QMenuBar::item:selected {{
    background-color: {Palette.BG_TERTIARY};
}}

QMenu {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER};
}}

QMenu::item {{
    padding: 6px 24px 6px 12px;
}}

QMenu::item:selected {{
    background-color: {Palette.ACCENT};
    color: #ffffff;
}}

QToolTip {{
    background-color: {Palette.BG_ELEVATED};
    color: {Palette.TEXT_PRIMARY};
    border: 1px solid {Palette.BORDER_STRONG};
    padding: 4px 8px;
}}

QStatusBar {{
    background-color: {Palette.BG_SECONDARY};
    color: {Palette.TEXT_SECONDARY};
    border-top: 1px solid {Palette.BORDER};
}}

QStatusBar::item {{
    border: none;
}}

QSplitter::handle {{
    background-color: {Palette.BORDER};
}}

QSplitter::handle:horizontal {{
    width: 2px;
}}

QSplitter::handle:vertical {{
    height: 2px;
}}
"""
