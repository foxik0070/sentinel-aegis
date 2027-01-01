"""The alert says how its connection looked: the server blocks by itself only a source seen talking both ways."""
from sentinel_aegis.aggregate import Aggregator, compact_alert

ONE_WAY = {"pkts_toserver": 1, "pkts_toclient": 0, "bytes_toserver": 60, "bytes_toclient": 0,
           "start": "2026-12-28T10:00:00.000000+0100"}


def _alert(flow, src="203.0.113.5"):
    return {"event_type": "alert", "src_ip": src, "dest_ip": "192.0.2.10", "flow_id": 1,
            "alert": {"signature_id": 1, "severity": 1}, "flow": flow}


def test_the_counters_of_the_flow_are_forwarded():
    assert compact_alert(_alert(ONE_WAY))["flow"] == {"pkts_toserver": 1, "pkts_toclient": 0,
                                                      "bytes_toserver": 60, "bytes_toclient": 0}


def test_what_is_not_a_count_is_left_out():
    for flow in (None, "text", {}, {"pkts_toserver": "9", "pkts_toclient": True}):
        assert "flow" not in compact_alert(_alert(flow)), flow


def test_one_way_packets_never_add_up_to_two_ways():
    agg = Aggregator([])
    agg.add(_alert(ONE_WAY))
    agg.add(_alert(ONE_WAY))
    assert [(a["flow"]["pkts_toserver"], a["flow"]["pkts_toclient"]) for a in agg.summary()["alerts"]] == [(1, 0), (1, 0)]
