"""One physical line per log record, every control character escaped.

Agent ids, resource ids, URLs and mail headers are caller-influenced; a CR,
LF, NEL, U+2028 or ANSI escape in any of them would forge log lines in a
pipeline that splits on line breaks. A logger-level filter runs before any
handler, whatever formatter the host installs. Same approach as the A2A
gateway's ``log_safety`` module.
"""

from __future__ import annotations

import logging

_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
_FORMATTER = logging.Formatter()


def escape_controls(text: str, limit: int = 4000) -> str:
    out = []
    for ch in text:
        if ch in _NAMED:
            out.append(_NAMED[ch])
        elif ch.isprintable():
            out.append(ch)
        else:
            code = ord(ch)
            if code <= 0xFF:
                out.append("\\x%02x" % code)
            elif code <= 0xFFFF:
                out.append("\\u%04x" % code)
            else:
                out.append("\\U%08x" % code)
    text = "".join(out)
    return text if len(text) <= limit else text[:limit] + "…"


def lg(value: object, limit: int = 200) -> str:
    """Render an untrusted value for interpolation into a log message."""
    try:
        text = str(value)
    except Exception:  # noqa: BLE001
        text = f"<{type(value).__name__}>"
    return escape_controls(text, limit)


class SingleLineFilter(logging.Filter):
    marker = "aab-single-line"

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            parts = [str(record.getMessage())]
            if record.exc_info:
                parts.append(record.exc_text or _FORMATTER.formatException(record.exc_info))
            elif record.exc_text:
                parts.append(record.exc_text)
            text = "\n".join(parts)
        except Exception as err:  # noqa: BLE001 - a log call must never raise
            text = f"log record could not be rendered ({type(err).__name__})"
        record.msg = escape_controls(text, 20000)
        record.args = None
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not any(getattr(f, "marker", None) == SingleLineFilter.marker for f in logger.filters):
        logger.addFilter(SingleLineFilter())
    return logger
