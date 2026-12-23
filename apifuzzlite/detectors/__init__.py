from .base import Detector
from .headers import HeadersDetector
from .idor import IDORDetector
from .sqli import SQLiDetector
from .stacktrace import StackTraceDetector
from .xss import XSSDetector

ALL_DETECTORS = {
    "sqli": SQLiDetector,
    "xss": XSSDetector,
    "stacktrace": StackTraceDetector,
    "headers": HeadersDetector,
    "idor": IDORDetector,
}

__all__ = [
    "Detector",
    "HeadersDetector",
    "IDORDetector",
    "SQLiDetector",
    "StackTraceDetector",
    "XSSDetector",
    "ALL_DETECTORS",
]
