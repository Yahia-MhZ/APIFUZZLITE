"""Tests for the OpenAPI/Swagger parser and discovery."""
from __future__ import annotations

from apifuzzlite.spec_parser import parse_spec, discover_endpoints
from apifuzzlite.models import Location

OPENAPI3 = {
    "openapi": "3.0.0",
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/pets/{petId}": {
            "get": {
                "operationId": "getPet",
                "parameters": [
                    {"name": "petId", "in": "path", "required": True,
                     "schema": {"type": "integer", "example": 7}},
                    {"name": "verbose", "in": "query",
                     "schema": {"type": "boolean"}},
                ],
            }
        },
        "/pets": {
            "post": {
                "operationId": "createPet",
                "requestBody": {
                    "content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string", "example": "Rex"},
                            "age": {"type": "integer", "example": 3},
                        },
                    }}}
                },
            }
        },
    },
}

SWAGGER2 = {
    "swagger": "2.0",
    "basePath": "/b2b/v2",
    "paths": {
        "/orders": {
            "post": {
                "operationId": "createOrder",
                "parameters": [
                    {"name": "body", "in": "body", "schema": {
                        "type": "object",
                        "properties": {"cid": {"type": "string", "example": "JS0815"}},
                    }},
                ],
            }
        }
    },
}


def test_parse_openapi3_paths_and_params():
    eps = parse_spec(OPENAPI3)
    keys = {e.key for e in eps}
    assert "GET /api/v1/pets/{petId}" in keys
    assert "POST /api/v1/pets" in keys
    get = next(e for e in eps if e.method == "GET")
    locs = {p.location for p in get.parameters}
    assert Location.PATH in locs and Location.QUERY in locs
    post = next(e for e in eps if e.method == "POST")
    assert post.body_template == {"name": "Rex", "age": 3}
    assert any(p.location == Location.BODY_JSON for p in post.parameters)


def test_parse_swagger2_basepath_and_body():
    eps = parse_spec(SWAGGER2)
    assert eps and eps[0].key == "POST /b2b/v2/orders"
    assert eps[0].body_template == {"cid": "JS0815"}


def test_discovery(engine):
    eps = discover_endpoints(engine, extra_paths=["/vuln/xss", "/safe/home"])
    paths = {e.path for e in eps}
    assert "/vuln/xss" in paths
    assert all(any(p.location == Location.QUERY for p in e.parameters) for e in eps)
