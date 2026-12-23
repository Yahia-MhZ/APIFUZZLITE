from .base import Detector
from .headers import HeadersDetector
from .idor import IDORDetector
from .sqli import SQLiDetector
from .stacktrace import StackTraceDetector
from .xss import XSSDetector

__all__ = [
    "Detector",
    "HeadersDetector",
    "IDORDetector",
    "SQLiDetector",
    "StackTraceDetector",
    "XSSDetector",
]
