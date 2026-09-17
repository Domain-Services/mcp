"""Log-format handling, error classification, and sample honesty."""

from __future__ import annotations

from app.services import logparse

COMBINED = (
    '10.1.2.3 - - [10/Oct/2024:13:55:36 +0000] "GET /shop HTTP/1.1" 502 166 '
    '"-" "curl/8.4.0"'
)
COMBINED_OK = (
    '10.1.2.4 - alice [10/Oct/2024:13:55:40 +0000] "POST /api/v1/order HTTP/1.1" 201 42 '
    '"https://shop.example.com/" "Mozilla/5.0"'
)
ERROR_502 = (
    "2024/10/10 13:55:36 [error] 1234#0: *77 connect() failed (111: Connection refused) "
    "while connecting to upstream, client: 10.1.2.3, server: shop.example.com, "
    'request: "GET /shop HTTP/1.1", upstream: "http://10.0.2.10:8080/shop", '
    'host: "shop.example.com"'
)
ERROR_TIMEOUT = (
    "2024/10/10 13:56:01 [error] 1234#0: *78 upstream timed out (110: Connection timed out) "
    'while reading response header from upstream, client: 10.1.2.9, '
    'upstream: "http://10.0.2.11:8080/"'
)


def test_combined_format_parsing():
    records, sample = logparse.parse_access_lines([COMBINED, COMBINED_OK], "combined")
    assert sample.parse_failures == 0
    assert records[0]["status"] == 502
    assert records[0]["method"] == "GET" and records[0]["path"] == "/shop"
    assert records[0]["timestamp"].startswith("2024-10-10T13:55:36")
    assert records[1]["status"] == 201


def test_common_format_parsing():
    line = '10.1.2.3 - - [10/Oct/2024:13:55:36 +0000] "GET / HTTP/1.1" 200 12'
    records, sample = logparse.parse_access_lines([line], "common")
    assert sample.parse_failures == 0 and records[0]["status"] == 200


def test_custom_log_format_is_compiled_not_assumed():
    """`combined` is a default, not an assumption."""
    spec = '$remote_addr|$status|$request_time|"$request"'
    line = '10.9.9.9|503|1.234|"GET /cart HTTP/1.1"'
    records, sample = logparse.parse_access_lines([line], spec)
    assert sample.parse_failures == 0
    assert records[0]["status"] == 503
    assert records[0]["request_time"] == "1.234"
    assert records[0]["path"] == "/cart"


def test_json_log_format():
    line = '{"status": "504", "request": "GET /x HTTP/1.1", "time_iso8601": "2024-10-10T13:00:00+00:00"}'
    records, sample = logparse.parse_access_lines([line], "json")
    assert sample.parse_failures == 0
    assert records[0]["status"] == 504
    assert records[0]["timestamp"].startswith("2024-10-10T13:00:00")


def test_mismatched_format_counts_failures_and_keeps_raw():
    records, sample = logparse.parse_access_lines([COMBINED], "$remote_addr $status")
    assert sample.parse_failures == 1
    assert records[0]["parsed"] is False
    assert records[0]["raw"] == COMBINED


def test_uncompilable_format_degrades_to_raw_with_a_note():
    # A repeated variable is a duplicate regex group name — the realistic way an
    # operator's log_format fails to compile.
    records, sample = logparse.parse_access_lines([COMBINED], "$status $status")
    assert any("could not be compiled" in note for note in sample.notes)
    assert records[0]["raw"] == COMBINED


def test_error_log_parsing_and_fields():
    records, sample = logparse.parse_error_lines([ERROR_502])
    record = records[0]
    assert sample.parse_failures == 0
    assert record["level"] == "error"
    assert record["fields"]["server"] == "shop.example.com"
    assert record["fields"]["upstream"].startswith("http://10.0.2.10:8080")
    assert record["timestamp"].startswith("2024-10-10T13:55:36")


def test_error_classification():
    assert logparse.classify_error("connect() failed (111: Connection refused)") == \
        "upstream_connection_refused"
    assert logparse.classify_error("upstream timed out (110: Connection timed out)") == \
        "upstream_timeout"
    assert logparse.classify_error("no live upstreams while connecting") == "upstream_no_live"
    assert logparse.classify_error("SSL_do_handshake() failed") == "tls_handshake"
    assert logparse.classify_error("certificate verify failed") == "tls_certificate"
    assert logparse.classify_error('open() "/var/www/x" failed (13: Permission denied)') == \
        "permission"
    assert logparse.classify_error("could not be resolved (3: Host not found)") == "dns_resolution"
    assert logparse.classify_error("something entirely new") == "other"


def test_errno_number_beats_unportable_errno_text():
    """Observed live on Ubuntu 22.04: nginx renders errno 111 as "Unknown error".

    Classifying on the strerror() text alone mislabels the commonest upstream
    failure there is, so the number is what decides.
    """
    assert logparse.classify_error(
        "connect() failed (111: Unknown error) while connecting to upstream, "
        'upstream: "http://127.0.0.1:9999/checkout"'
    ) == "upstream_connection_refused"
    assert logparse.classify_error(
        "upstream timed out (110: Unknown error) while reading response header "
        'from upstream, upstream: "http://10.0.0.1/"'
    ) == "upstream_timeout"


def test_errno_not_about_an_upstream_is_not_called_an_upstream_failure():
    assert logparse.classify_error(
        'open() "/var/www/missing" failed (2: No such file or directory)'
    ) == "open_file"


def test_unparseable_error_line_is_counted_not_dropped():
    records, sample = logparse.parse_error_lines(["this is not an nginx error line"])
    assert sample.parse_failures == 1
    assert records[0]["parsed"] is False


def test_summarize_counts_and_routes():
    access, access_sample = logparse.parse_access_lines(
        [COMBINED, COMBINED, COMBINED_OK], "combined"
    )
    errors, _ = logparse.parse_error_lines([ERROR_502, ERROR_TIMEOUT])
    summary = logparse.summarize(access, errors, access_sample)

    assert summary["access"]["status_classes"]["5xx"] == 2
    assert summary["access"]["status_classes"]["2xx"] == 1
    top = summary["access"]["top_failing_routes"][0]
    assert (top["path"], top["status"], top["count"]) == ("/shop", 502, 2)
    assert summary["errors"]["connection_failures"] == 1
    assert summary["errors"]["upstream_timeouts"] == 1
    assert summary["errors"]["top_upstreams"][0]["count"] == 1


def test_summary_always_carries_its_sample_metadata():
    """A count without its sample is how a tail gets reported as a period total."""
    _, sample = logparse.parse_access_lines([COMBINED], "combined")
    sample.window_hit = True
    summary = logparse.summarize([], [], sample)
    assert summary["sample"]["window_hit"] is True
    assert summary["sample"]["time_coverage"]["earliest"] is not None


def test_time_coverage_reported_from_observed_timestamps():
    _, sample = logparse.parse_access_lines([COMBINED, COMBINED_OK], "combined")
    assert sample.earliest.startswith("2024-10-10T13:55:36")
    assert sample.latest.startswith("2024-10-10T13:55:40")


def test_time_coverage_unknown_when_nothing_parses():
    _, sample = logparse.parse_access_lines(["garbage"], "combined")
    assert sample.earliest is None and sample.latest is None


def test_filters_are_literal_not_regex():
    records, _ = logparse.parse_access_lines([COMBINED, COMBINED_OK], "combined")
    matched, notes = logparse.filter_records(records, contains=".*")
    assert matched == []
    assert any("collected sample only" in note for note in notes)


def test_status_and_class_filters():
    records, _ = logparse.parse_access_lines([COMBINED, COMBINED_OK], "combined")
    assert len(logparse.filter_records(records, status=502)[0]) == 1
    assert len(logparse.filter_records(records, status_class="5xx")[0]) == 1
    assert len(logparse.filter_records(records, status_class="2xx")[0]) == 1


def test_level_filter_on_error_records():
    records, _ = logparse.parse_error_lines([ERROR_502])
    assert len(logparse.filter_records(records, level="error")[0]) == 1
    assert len(logparse.filter_records(records, level="warn")[0]) == 0


def test_time_filter_notes_its_own_limitation():
    records, _ = logparse.parse_access_lines([COMBINED, COMBINED_OK], "combined")
    matched, notes = logparse.filter_records(records, since="2024-10-10T13:55:38")
    assert len(matched) == 1
    assert any("within the collected window" in note for note in notes)
