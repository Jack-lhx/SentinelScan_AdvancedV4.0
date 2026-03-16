from __future__ import annotations

from PyQt6.QtCore import QPointF, Qt
from PyQt6.QtGui import (
    QColor,
    QIcon,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)


def create_eye_icon(color: str, crossed: bool = False) -> QIcon:
    pixmap = QPixmap(18, 18)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor(color), 1.6))

    eye_path = QPainterPath()
    eye_path.moveTo(2.5, 9)
    eye_path.quadTo(9, 2.8, 15.5, 9)
    eye_path.quadTo(9, 15.2, 2.5, 9)
    painter.drawPath(eye_path)
    painter.setBrush(QColor(color))
    painter.drawEllipse(QPointF(9, 9), 1.9, 1.9)

    if crossed:
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawLine(3.5, 14, 14.5, 4)

    painter.end()
    return QIcon(pixmap)


class CollapsibleSection(QWidget):
    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(parent)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self.toggle_button = QToolButton()
        self.toggle_button.setObjectName("CollapsibleToggle")
        self.toggle_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.toggle_button.setArrowType(Qt.ArrowType.RightArrow)
        self.toggle_button.setCheckable(True)
        self.toggle_button.setChecked(False)
        self.toggle_button.setText(title)
        self.toggle_button.toggled.connect(self.set_expanded)

        self.content_widget = QWidget()
        self.content_widget.setVisible(False)

        layout.addWidget(self.toggle_button)
        layout.addWidget(self.content_widget)

    def set_content_layout(self, content_layout) -> None:
        self.content_widget.setLayout(content_layout)

    def set_title(self, title: str) -> None:
        self.toggle_button.setText(title)

    def set_expanded(self, expanded: bool) -> None:
        self.toggle_button.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
        self.content_widget.setVisible(expanded)


class LogViewerDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.resize(860, 520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        title = QLabel()
        title.setObjectName("DialogTitle")
        self.title_label = title

        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)

        close_button = QPushButton()
        close_button.clicked.connect(self.accept)
        self.close_button = close_button

        button_row = QHBoxLayout()
        button_row.addStretch()
        button_row.addWidget(close_button)

        layout.addWidget(title)
        layout.addWidget(self.log_text, 1)
        layout.addLayout(button_row)

    def set_text(self, text: str) -> None:
        self.log_text.setPlainText(text)
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.log_text.setTextCursor(cursor)

    def set_labels(self, title: str, button_text: str) -> None:
        self.setWindowTitle(title)
        self.title_label.setText(title)
        self.close_button.setText(button_text)
