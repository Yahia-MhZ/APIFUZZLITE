"""OpenAPI / Swagger parser and endpoint discovery.

Two entry points:

* :func:`parse_spec` — given an OpenAPI 2.0 (Swagger) or 3.x document (already
  loaded as a dict, or a path / URL), produce a list of :class:`Endpoint`
  objects with their parameters and a best-effort JSON body template built from
  the declared schema and examples.
* :func:`discover_endpoints` — when no spec is supplied, probe a small
  dictionary of common REST paths against the live target and keep the ones
  that respond, so the fuzzer still has a surface to work with.

The parser is deliberately tolerant: real-world specs are messy, so anything it
cannot understand is skipped rather than fatal.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

import yaml

from .models import Endpoint, Parameter, Location

# $ref resolution is limited to local component refs, which covers the vast
# majority of specs seen in the wild (and both of our evaluation targets).


def _load_document(src: Any) -> Dict[str, Any]:
    """Accept a dict, a filesystem path, or raw YAML/JSON text."""
    if isinstance(src, dict):
        return src
    if isinstance(src, str) and os.path.exists(src):
        with open(src, "r", encoding="utf-8") as fh:
            text = fh.read()
    else:
        text = src
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return json.loads(text)


class _RefResolver:
    def __init__(self, doc: Dict[str, Any]) -> None:
        self.doc = doc

    def resolve(self, node: Any, _depth: int = 0) -> Any:
        if _depth > 25 or not isinstance(node, dict):
            return node
        if "$ref" in node and isinstance(node["$ref"], str):
            target = self._lookup(node["$ref"])
            return self.resolve(target, _depth + 1)
        return node

    def _lookup(self, ref: str) -> Dict[str, Any]:
        if not ref.startswith("#/"):
            return {}
        cur: Any = self.doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return {}
        return cur if isinstance(cur, dict) else {}


def _example_for(schema: Dict[str, Any], resolver: _RefResolver, _depth: int = 0) -> Any:
    """Produce a plausible value for a schema so requests are well-formed."""
    schema = resolver.resolve(schema, _depth)
    if not isinstance(schema, dict) or _depth > 15:
        return "test"
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    t = schema.get("type")
    if t == "integer":
        return schema.get("minimum", 1)
    if t == "number":
        return 1.0
    if t == "boolean":
        return True
    if t == "array":
        return [_example_for(schema.get("items", {}), resolver, _depth + 1)]
    if t == "object" or "properties" in schema:
        out: Dict[str, Any] = {}
        for pname, pschema in (schema.get("properties") or {}).items():
            out[pname] = _example_for(pschema, resolver, _depth + 1)
        return out
    return "test"


def _schema_type(schema: Dict[str, Any], resolver: _RefResolver) -> str:
    schema = resolver.resolve(schema)
    if isinstance(schema, dict):
        return schema.get("type", "string")
    return "string"


def parse_spec(src: Any, default_requires_auth: bool = False) -> List[Endpoint]:
    doc = _load_document(src)
    if not isinstance(doc, dict):
        return []
    resolver = _RefResolver(doc)
    is_v2 = "swagger" in doc

    # Base path differs between Swagger 2.0 (basePath) and OpenAPI 3 (servers).
    base_path = ""
    if is_v2:
        base_path = doc.get("basePath", "") or ""
    else:
        servers = doc.get("servers") or []
        if servers and isinstance(servers[0], dict):
            url = servers[0].get("url", "")
            # keep only the path portion of a server url
            from urllib.parse import urlsplit

            base_path = urlsplit(url).path if "://" in url else url
    base_path = base_path.rstrip("/")

    endpoints: List[Endpoint] = []
    paths = doc.get("paths") or {}
    global_security = bool(doc.get("security"))

    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters", [])
        for method, op in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            if not isinstance(op, dict):
                continue
            full_path = base_path + raw_path
            params: List[Parameter] = []
            body_template: Optional[Dict[str, Any]] = None

            op_params = list(shared_params) + list(op.get("parameters", []))
            for p in op_params:
                p = resolver.resolve(p)
                if not isinstance(p, dict) or "name" not in p:
                    continue
                loc_raw = p.get("in", "query")
                loc_map = {
                    "query": Location.QUERY,
                    "header": Location.HEADER,
                    "path": Location.PATH,
                    "cookie": Location.COOKIE,
                    "formData": Location.BODY_FORM,
                }
                if loc_raw == "body":
                    # Swagger 2.0 body parameter
                    schema = p.get("schema", {})
                    body_template = _example_for(schema, resolver)
                    if not isinstance(body_template, dict):
                        body_template = {"value": body_template}
                    for bname in body_template:
                        params.append(Parameter(bname, Location.BODY_JSON,
                                                required=False, example=body_template[bname]))
                    continue
                location = loc_map.get(loc_raw, Location.QUERY)
                schema = p.get("schema", p)
                params.append(Parameter(
                    name=p["name"],
                    location=location,
                    schema_type=_schema_type(schema, resolver),
                    required=bool(p.get("required", False)),
                    example=_example_for(schema, resolver),
                ))

            # OpenAPI 3 requestBody
            rb = op.get("requestBody")
            if rb:
                rb = resolver.resolve(rb)
                content = (rb or {}).get("content", {})
                json_ct = content.get("application/json") or next(iter(content.values()), {})
                schema = (json_ct or {}).get("schema", {})
                tmpl = _example_for(schema, resolver)
                if isinstance(tmpl, dict):
                    body_template = tmpl
                    for bname, bval in tmpl.items():
                        params.append(Parameter(bname, Location.BODY_JSON,
                                                required=False, example=bval))

            requires_auth = default_requires_auth or global_security or bool(op.get("security"))
            endpoints.append(Endpoint(
                method=method.upper(),
                path=full_path,
                parameters=params,
                body_template=body_template,
                summary=op.get("summary") or op.get("operationId") or "",
                requires_auth=requires_auth,
            ))
    return endpoints


# -- spec-less discovery -----------------------------------------------------
COMMON_PATHS = [
    "/", "/api", "/api/", "/health", "/status", "/version",
    "/users", "/user", "/products", "/product", "/search", "/items",
    "/login", "/orders", "/account", "/profile", "/admin",
]

# Extra query names we will try to fuzz on discovered endpoints that expose no
# declared parameters (the single most common REST search surface).
GENERIC_QUERY_PARAMS = ["q", "query", "search", "id", "name", "filter"]


def discover_endpoints(engine, extra_paths: Optional[List[str]] = None) -> List[Endpoint]:
    """Probe common paths and keep ones that are not hard 404s."""
    seen: Dict[str, Endpoint] = {}
    candidates = list(COMMON_PATHS) + list(extra_paths or [])
    for path in candidates:
        ex = engine.request("GET", path)
        if ex.status_code in (0, 404):
            continue
        params = [Parameter(n, Location.QUERY) for n in GENERIC_QUERY_PARAMS]
        ep = Endpoint("GET", path, parameters=params,
                      summary="discovered", requires_auth=ex.status_code == 401)
        seen[ep.key] = ep
    return list(seen.values())
