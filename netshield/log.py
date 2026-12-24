"""Diagnostic logging: --verbose (to stderr) and --log-file.

Results always go to stdout; diagnostics never do, so JSON output stays clean.
Command-line values are not logged, because they can contain passwords or
tokens: only the command name is.
"""

import logging

logger = logging.getLogger("netshield")
logger.addHandler(logging.NullHandler())
_active = []


def configure(verbose=False, log_file=None):
    """(Re)configure the handlers. Raises ValueError if the log file cannot be opened."""
    for handler in _active:
        logger.removeHandler(handler)
        handler.close()
    _active.clear()
    logger.propagate = False
    if verbose:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        _active.append(handler)
    if log_file:
        try:
            handler = logging.FileHandler(log_file, encoding="utf-8")
        except OSError as error:
            raise ValueError(f"cannot open log file {log_file}: {error.strerror or error}") from None
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        _active.append(handler)
    for handler in _active:
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if _active else logging.WARNING)
