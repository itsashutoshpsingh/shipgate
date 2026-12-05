import score


def test_score_counts(monkeypatch):
    monkeypatch.setattr(score, "cases", lambda: [{"id": "alpine-good"}, {"id": "alpine-unsigned"}, {"id": "base-x"}])
    truth = {"cases": {
        "alpine-good": {"group": "supply chain", "expect": "allow", "rules": [], "kev": []},
        "alpine-unsigned": {"group": "supply chain", "expect": "deny", "rules": ["signature"], "kev": []},
        "base-x": {"group": "base image", "expect": "deny", "rules": ["eosl"], "unknown_rules": ["kev"], "kev": []},
    }}
    base = {"digest": "sha256:0", "trivy-gate": "deny", "cosign+trivy-critical": "deny"}
    runs = [
        {**base, "case": "alpine-good", "shipgate": "allow", "shipgate_rules": [], "shipgate_kev": [], "cosign-only": "allow"},
        {**base, "case": "alpine-unsigned", "shipgate": "deny", "shipgate_rules": ["signature"], "shipgate_kev": [], "cosign-only": "deny"},
        {**base, "case": "base-x", "shipgate": "deny", "shipgate_rules": ["eosl", "kev"], "shipgate_kev": ["CVE-1"], "cosign-only": "allow"},
    ]
    s = score.score(truth, runs)
    assert s["gates"]["shipgate"] == {"correct": 3, "false_allow": 0, "false_block": 0}
    assert s["gates"]["trivy-gate"] == {"correct": 2, "false_allow": 0, "false_block": 1}
    assert s["gates"]["cosign-only"]["false_allow"] == 1
    # an extra kev rule on an end-of-support base is not counted against the gate
    assert s["shipgate_reasons_correct"] == 3 and s["shipgate_kev_sets_correct"] == 3
