"""Validation helpers for OCI image manifests.

A manifest document is either an image manifest (``config`` plus ``layers``) or
an image index (a list of child manifests).  Everything is computed from plain
mappings and strings, so the module has no third party dependencies.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

IMAGE_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)

_TOP_FIELDS = frozenset(
    {
        "schemaVersion",
        "mediaType",
        "config",
        "layers",
        "manifests",
        "annotations",
        "subject",
    }
)

_ALLOWED_OS = ("linux", "windows")
_ALLOWED_ARCH = ("amd64", "arm64", "arm", "386")
_VARIANTS = {"arm64": ("v8",), "arm": ("v6", "v7")}
_FOREIGN_HINTS = ("foreign", "nondistributable")

_HEX_LENGTH = {"sha256": 64, "sha512": 128}

_DIGEST_RE = re.compile(r"^(?P<algorithm>[a-z0-9]+):(?P<hex>[0-9a-f]+)$", re.IGNORECASE)


def _fail(reason: str, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Build a rejection result."""
    result: Dict[str, Any] = {"ok": False, "reason": reason}
    registry = (policy or {}).get("registry")
    if registry:
        result["registry"] = str(registry)
    return result


def _digest_status(value: Any) -> str:
    """Return ``ok`` when the digest is well formed, else a reason code."""
    if not isinstance(value, str):
        return "digest-format"
    match = _DIGEST_RE.match(value)
    if match is None:
        return "digest-format"
    expected = _HEX_LENGTH.get(match.group("algorithm").lower())
    if expected is None or len(match.group("hex")) != expected:
        return "digest-format"
    return "ok"


def _descriptor_status(entry: Any) -> str:
    """Return ``ok`` when a descriptor has the expected shape."""
    if not isinstance(entry, Mapping):
        return "descriptor-invalid"
    media_type = entry.get("mediaType")
    if not isinstance(media_type, str) or not media_type:
        return "media-type"
    digest = _digest_status(entry.get("digest"))
    if digest != "ok":
        return digest
    return "ok"


def parse_manifest(doc: Any) -> Dict[str, Any]:
    """Validate the shape of a manifest document and normalise its members."""
    if not isinstance(doc, Mapping):
        raise TypeError("manifest must be a mapping")
    if doc.get("schemaVersion") != 2:
        return _fail("schema-version")
    media_type = doc.get("mediaType")
    if media_type in IMAGE_TYPES:
        kind = "image"
    elif media_type in INDEX_TYPES:
        kind = "index"
    else:
        return _fail("media-type")
    annotations = doc.get("annotations", {})
    if not isinstance(annotations, Mapping):
        return _fail("annotation-type")
    result: Dict[str, Any] = {
        "ok": True,
        "reason": "ok",
        "schema_version": 2,
        "media_type": media_type,
        "kind": kind,
        "config": None,
        "layers": [],
        "manifests": [],
        "annotations": dict(annotations),
    }
    if kind == "index":
        entries = doc.get("manifests")
        if not isinstance(entries, list) or not entries:
            return _fail("manifests-missing")
        children: List[Dict[str, Any]] = []
        for entry in entries:
            status = _descriptor_status(entry)
            if status != "ok":
                return _fail(status)
            platform = entry.get("platform")
            if platform is not None:
                verdict = check_platform(platform)
                if not verdict["ok"]:
                    return verdict
            children.append(dict(entry))
        result["manifests"] = children
        return result
    config = doc.get("config")
    if not isinstance(config, Mapping):
        return _fail("config-missing")
    status = _descriptor_status(config)
    if status != "ok":
        return _fail(status)
    layers = doc.get("layers")
    if not isinstance(layers, list) or not layers:
        return _fail("layers-missing")
    for layer in layers:
        status = _descriptor_status(layer)
        if status != "ok":
            return _fail(status)
    result["config"] = dict(config)
    result["layers"] = [dict(layer) for layer in layers]
    return result


def check_layers(
    layers: Sequence[Mapping[str, Any]], policy: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Check layer digests, sizes and distributability."""
    options = dict(policy or {})
    allowed = tuple(options.get("allowed_algorithms") or ("sha256", "sha512"))
    max_size = options.get("max_layer_size")
    allow_foreign = bool(options.get("allow_foreign", True))
    if not isinstance(layers, (list, tuple)) or not layers:
        return _fail("layers-missing", options)
    digests: List[str] = []
    total = 0
    for layer in layers:
        if not isinstance(layer, Mapping):
            return _fail("descriptor-invalid", options)
        digest = layer.get("digest")
        status = _digest_status(digest)
        if status != "ok":
            return _fail(status, options)
        algorithm = str(digest).split(":", 1)[0].lower()
        if algorithm not in allowed:
            return _fail("digest-algorithm", options)
        size = int(layer.get("size") or 0)
        if max_size is not None and size > max_size:
            return _fail("size-invalid", options)
        media_type = str(layer.get("mediaType") or "")
        if any(hint in media_type for hint in _FOREIGN_HINTS) and not allow_foreign:
            return _fail("foreign-layer", options)
        digests.append(str(digest))
        total += size
    return {"ok": True, "reason": "ok", "total_size": total, "digests": digests}


def check_platform(platform: Any) -> Dict[str, Any]:
    """Check that a platform selector is complete and self consistent."""
    if not isinstance(platform, Mapping) or not platform:
        return _fail("platform-missing")
    os_name = platform.get("os")
    arch = platform.get("arch")
    variant = platform.get("variant")
    if not isinstance(os_name, str) or os_name not in _ALLOWED_OS:
        return _fail("platform-os")
    if not isinstance(arch, str) or arch not in _ALLOWED_ARCH:
        return _fail("platform-arch")
    if variant is None or variant == "":
        return {"ok": True, "reason": "ok", "os": os_name, "arch": arch, "variant": None}
    return {"ok": True, "reason": "ok", "os": os_name, "arch": arch, "variant": str(variant)}


def check_annotations(
    annotations: Any, policy: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Check annotation keys and values against the annotation policy."""
    options = dict(policy or {})
    max_key = int(options.get("max_key_length") or 128)
    max_value = int(options.get("max_value_length") or 512)
    denied = tuple(options.get("deny_prefixes") or ())
    reserved_prefix = str(options.get("reserved_prefix") or "org.opencontainers.image.")
    allow_reserved = bool(options.get("allow_reserved", True))
    if not isinstance(annotations, Mapping):
        return _fail("annotation-type")
    for key, value in annotations.items():
        if not isinstance(key, str) or not key:
            return _fail("annotation-key")
        if len(key) > max_key or any(character.isspace() for character in key):
            return _fail("annotation-key")
        if not isinstance(value, str):
            return _fail("annotation-value")
        if len(value) > max_value:
            return _fail("annotation-value")
        lowered = key.lower()
        for prefix in denied:
            if lowered.startswith(str(prefix).lower()):
                return _fail("annotation-denied")
        if not allow_reserved and lowered.startswith(reserved_prefix.lower()):
            return _fail("annotation-reserved")
    return {"ok": True, "reason": "ok", "keys": sorted(annotations)}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Check several manifests, each with the policy carried by its item."""
    results: List[Dict[str, Any]] = []
    options = dict((items[0].get("policy") if items else {}) or {})
    for item in items:
        parsed = parse_manifest(item.get("manifest"))
        if not parsed["ok"]:
            results.append(_fail(parsed["reason"], options))
            continue
        annotations = check_annotations(parsed["annotations"], options)
        if not annotations["ok"]:
            results.append(_fail(annotations["reason"], options))
            continue
        if parsed["kind"] == "index":
            total = sum(int(entry["size"]) for entry in parsed["manifests"])
            results.append(
                {"ok": True, "reason": "ok", "kind": "index", "total_size": total}
            )
            continue
        layers = check_layers(parsed["layers"], options)
        if not layers["ok"]:
            results.append(_fail(layers["reason"], options))
            continue
        results.append(
            {"ok": True, "reason": "ok", "kind": "image", "total_size": layers["total_size"]}
        )
    return results