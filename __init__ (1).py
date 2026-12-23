"""Detector registry.

The scanner builds its active set from ``ALL_DETECTORS`` filtered by the
``--enable`` / ``--disable`` CLI options.
"""
from .base import Detector
from .xss import XSSDetector
from .sqli import SQLiDetector
from .stacktrace import StackTraceDetector
from .headers import HeadersDetector
from .idor import IDORDetector

ALL_DETECTORS = {
    d.name: d for d in [
        SQLiDetector,
        XSSDetector,
        StackTraceDetector,
        HeadersDetector,
        IDORDetector,
    ]
}

__all__ = ["Detector", "ALL_DETECTORS", "XSSDetector", "SQLiDetector",
           "StackTraceDetector", "HeadersDetector", "IDORDetector"]
