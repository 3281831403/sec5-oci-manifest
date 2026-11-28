"""Public smoke tests for OCI manifest validation."""

from __future__ import annotations

from ociman import batch_check, check_annotations, check_layers, check_platform, parse_manifest

IMAGE = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _layer(digest=DIGEST_A, size=100):
    return {"mediaType": LAYER_TYPE, "digest": digest, "size": size}


def _child(digest, size):
    return {"mediaType": IMAGE, "digest": digest, "size": size}


def _image(layers=None, annotations=None):
    doc = {
        "schemaVersion": 2,
        "mediaType": IMAGE,
        "config": {"mediaType": CONFIG_TYPE, "digest": DIGEST_B, "size": 512},
        "layers": layers if layers is not None else [_layer()],
    }
    if annotations is not None:
        doc["annotations"] = annotations
    return doc


def _index(children):
    return {"schemaVersion": 2, "mediaType": INDEX, "manifests": list(children)}


def test_layer_size_must_be_a_byte_count():
    assert check_layers([_layer(size=-1)]) == {"ok": False, "reason": "size-invalid"}
    accepted = check_layers([_layer(size=4096)])
    assert accepted["ok"] is True
    assert accepted["total_size"] == 4096


def test_variant_must_match_the_architecture():
    assert check_platform({"os": "linux", "arch": "arm64", "variant": "v7"}) == {
        "ok": False,
        "reason": "platform-variant",
    }
    assert check_platform({"os": "linux", "arch": "arm64", "variant": "v8"})["ok"] is True


def test_annotation_prefix_matching_is_case_sensitive():
    policy = {"deny_prefixes": ["internal."]}
    assert check_annotations({"Internal.Debug": "on"}, policy) == {
        "ok": True,
        "reason": "ok",
        "keys": ["Internal.Debug"],
    }
    assert check_annotations({"internal.debug": "on"}, policy)["reason"] == "annotation-denied"


def test_unknown_manifest_field_is_rejected():
    doc = _image()
    doc["history"] = []
    assert parse_manifest(doc) == {"ok": False, "reason": "unknown-field"}


def test_batch_items_keep_their_own_policy():
    items = [
        {"manifest": _index([_child(DIGEST_A, 10)]), "policy": {}},
        {
            "manifest": _image(annotations={"internal.debug": "1"}),
            "policy": {"deny_prefixes": ["internal."]},
        },
    ]
    results = batch_check(items)
    assert results[0]["ok"] is True
    assert results[1] == {"ok": False, "reason": "annotation-denied"}

