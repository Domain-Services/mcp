"""The response envelope, declared as a schema clients can validate against.

Under MCP 2025-11-25 a tool that declares an `outputSchema` must return
`structuredContent`, and clients SHOULD validate it. Every tool here already
returns the same shape; it was advertised as
`{"type":"object","additionalProperties":true}`, which permits anything and so
tells a client nothing.

MEASURED TRADE-OFF. A fully-typed envelope — enumerating the 13 error codes and
every truncation field — costs 156 tokens per tool: 2 496 on the default profile
against the 192 the untyped schema cost, and ~7 400 with every write gate open.
That is close to doubling `tools/list`, paid on every conversation, to describe
fields a client can read reflectively from one response.

So: name every field, type the ones a client branches on, and leave the
enumerations to the documentation. 54 tokens per read tool, 46 per write.
"""

from __future__ import annotations

_ENVELOPE_PROPS = {
    "success": {"type": "boolean"},
    "data": {},
    "error": {"type": "string"},
    "error_code": {"type": "string"},
    "retryable": {"type": "boolean"},
}

READ_RESULT = {
    "type": "object",
    "properties": {**_ENVELOPE_PROPS, "truncation": {"type": "object"}},
    "required": ["success"],
}

# Writes share the shape; `data` carries the planned request on a dry run.
WRITE_RESULT = {
    "type": "object",
    "properties": dict(_ENVELOPE_PROPS),
    "required": ["success"],
}

PLAIN_RESULT = WRITE_RESULT
