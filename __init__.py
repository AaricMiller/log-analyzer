"""Find attacks in SSH auth logs and web server access logs."""

from .analyzer import Report, analyze_files
from .detectors import Thresholds
from .models import Alert, LogEvent
from .parsers import LogParser

__all__ = ["Alert", "LogEvent", "LogParser", "Report", "Thresholds", "analyze_files"]
__version__ = "1.0.0"
