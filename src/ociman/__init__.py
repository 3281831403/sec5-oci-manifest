"""Public interface for the sec5-oci-manifest exercise."""

from .manifest import (
    check_annotations,
    check_layers,
    check_platform,
    parse_manifest,
    batch_check,
)

__all__ = [
    "parse_manifest",
    "check_layers",
    "check_platform",
    "check_annotations",
    "batch_check",
]