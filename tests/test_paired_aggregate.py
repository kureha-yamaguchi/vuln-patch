from java.measurements.paired_aggregate import aggregate


def test_metric_specific_pairs_and_pooled_ratio():
    rows = [
        {"record":"a","repetition":1,"arm":"HN","baseline":{"bug_kind":"semantic"},"extended":{"metrics":{"edge_coverage":{"num":1,"den":2,"value":.5}}}},
        {"record":"a","repetition":1,"arm":"HR","baseline":{"bug_kind":"semantic"},"extended":{"metrics":{"edge_coverage":{"num":2,"den":2,"value":1.0}}}},
        {"record":"b","repetition":1,"arm":"HN","baseline":{"bug_kind":"semantic"},"extended":{"metrics":{"edge_coverage":{"num":0,"den":0,"value":None}}}},
        {"record":"b","repetition":1,"arm":"HR","baseline":{"bug_kind":"semantic"},"extended":{"metrics":{"edge_coverage":{"num":1,"den":2,"value":.5}}}},
    ]
    result = aggregate(rows)
    hn = result["semantic_HN"]["extended.edge_coverage"]
    assert hn["total_records"] == 2
    assert hn["evaluable_records"] == 1
    assert hn["matched_evaluable_pairs"] == 1
    assert hn["undefined"] == 1
    assert hn["macro_mean"] == .5
    assert hn["pooled_ratio"] == .5

