"""Values of URL parameters (tokens, passwords) do not leave the sensor."""
from sentinel_aegis.aggregate import compact_alert


def _http(**http):
    return compact_alert({"event_type": "alert", "alert": {}, "http": http})["http"]


def test_parameter_values_are_masked():
    h = _http(url="/api/x?token=abc~def&user=bob&flag", http_refer="https://example.org/a?key=s~1#access_token=zz",
              redirect="https://bob:pw~1@example.org/cb?code=123", hostname="example.org", status=200)
    assert h["url"] == "/api/x?token=***&user=***&***"
    assert h["http_refer"] == "https://example.org/a?key=***#access_token=***"
    assert h["redirect"] == "https://***@example.org/cb?code=***"
    assert h["hostname"] == "example.org" and h["status"] == "200"


def test_masking_happens_before_the_length_limit():
    h = _http(url="/p?a=" + "s" * 500 + "&b=secret~value")
    assert h["url"] == "/p?a=***&b=***"


def test_a_url_without_parameters_stays():
    assert _http(url="/path/a@b")["url"] == "/path/a@b"
