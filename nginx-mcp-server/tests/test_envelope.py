"""Envelope shape, pagination totals, and the response ceiling."""

from __future__ import annotations

import json

from app import config
from app.core.envelope import envelope, err, error_envelope, paginate
from app.core.errors import ErrorCode, NginxMcpError

REQUIRED_FIELDS = {
    "server_id", "operation", "collected_at", "params", "data", "observations",
    "evidence", "truncated", "redacted", "errors", "limitations",
}


def test_envelope_has_every_required_field():
    out = envelope({"x": 1}, server_id="s1", operation="t")
    assert set(out) >= REQUIRED_FIELDS


def test_observations_and_limitations_are_separate_fields():
    """Separating what was seen from what it does not establish is the point."""
    out = envelope(
        None, server_id="s1", operation="t",
        observations=["port 443 is listening"],
        limitations=["listening does not mean serving correctly"],
    )
    assert out["observations"] != out["limitations"]
    assert out["observations"] == ["port 443 is listening"]


def test_exit_status_only_present_when_relevant():
    assert "exit_status" not in envelope(None, server_id="s", operation="t")
    assert envelope(None, server_id="s", operation="t", exit_status=1)["exit_status"] == 1


def test_error_envelope_carries_the_typed_code():
    out = error_envelope(
        NginxMcpError(ErrorCode.ACCESS_DENIED, "nope"), operation="t", server_id="s1"
    )
    assert out["data"] is None
    assert out["errors"][0]["code"] == "AccessDenied"
    assert out["errors"][0]["server_id"] == "s1"


def test_err_helper_shape():
    assert err(ErrorCode.TIMEOUT, "slow", "s1") == {
        "server_id": "s1", "code": "Timeout", "message": "slow"
    }


def test_all_error_codes_are_distinct_strings():
    values = [code.value for code in ErrorCode]
    assert len(values) == len(set(values))
    assert {"NotFound", "AccessDenied", "Unsupported", "Timeout", "PolicyRejected",
            "ParsingIncomplete", "CouldNotDetermine"} <= set(values)


def test_paginate_reports_pre_pagination_total():
    items = list(range(100))
    page, truncated, total = paginate(items, limit=10, offset=0)
    assert page == list(range(10))
    assert truncated is True
    assert total == 100, "total must be the population, not the page"


def test_paginate_last_page_is_not_truncated():
    _, truncated, total = paginate(list(range(10)), limit=10, offset=0)
    assert truncated is False and total == 10


def test_paginate_offset():
    page, _, _ = paginate(list(range(10)), limit=3, offset=7)
    assert page == [7, 8, 9]


def test_paginate_clamps_limit_to_the_ceiling():
    page, _, _ = paginate(list(range(10_000)), limit=10 ** 9)
    assert len(page) == config.settings.max_log_lines


def test_paginate_empty_list_is_an_answer():
    page, truncated, total = paginate([])
    assert page == [] and truncated is False and total == 0


def test_oversized_response_is_capped_and_says_so():
    huge = ["x" * 1000] * 2000  # ~2 MB, past the 400 KB default
    out = envelope(huge, server_id="s1", operation="t")
    assert out["data"] is None
    assert out["truncated"] is True
    assert any("exceeded" in note for note in out["limitations"])
    assert len(json.dumps(out).encode()) < config.settings.max_response_bytes


def test_normal_response_is_not_capped():
    out = envelope({"small": True}, server_id="s1", operation="t")
    assert out["data"] == {"small": True}
    assert out["truncated"] is False
