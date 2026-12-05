package shipgate_test

import data.shipgate
import rego.v1

cfg := {
	"provenance": {"required": true, "builders": ["https://ci.example/builder"], "source_repos": []},
	"sbom": {"required": true},
	"vulnerabilities": {"deny_kev": true, "deny_epss_above": null, "warn_severity": ["CRITICAL"], "accepted": []},
	"base": {"deny_eosl": true, "warn_age_days": 90},
}

good := {
	"digest": "sha256:aa",
	"age_days": 3,
	"signature": {"verified": true, "error": ""},
	"provenance": {"verified": true, "builder_id": "https://ci.example/builder", "source_repo": "github.com/acme/app"},
	"sbom": {"verified": true, "components": 12},
	"vulns": {"scanned": true, "error": "", "os": {"family": "alpine", "name": "3.22.2", "eosl": false}, "findings": []},
}

rules(inp) := {r.rule | some r in shipgate.deny with input as inp with data.shipgate_config as cfg}

test_good_allowed if {
	shipgate.allow with input as good with data.shipgate_config as cfg
}

test_unsigned_denied if {
	rules(object.union(good, {"signature": {"verified": false, "error": "no signatures found"}})) == {"signature"}
}

test_missing_provenance_denied if {
	rules(object.union(good, {"provenance": {"verified": false, "builder_id": "", "source_repo": ""}})) == {"provenance"}
}

test_wrong_builder_denied if {
	p := {"verified": true, "builder_id": "https://evil.example/b", "source_repo": "x"}
	rules(object.union(good, {"provenance": p})) == {"provenance"}
}

test_missing_sbom_denied if {
	rules(object.union(good, {"sbom": {"verified": false, "components": 0}})) == {"sbom"}
}

kev_finding := {"id": "CVE-2021-44228", "pkg": "log4j-core", "version": "2.14.1", "fixed": "2.15.0", "severity": "CRITICAL", "kev": true, "epss": null}

crit_finding := {"id": "CVE-2020-9548", "pkg": "jackson-databind", "version": "2.9.10.3", "fixed": "2.9.10.4", "severity": "CRITICAL", "kev": false, "epss": null}

with_findings(fs) := object.union(good, {"vulns": object.union(good.vulns, {"findings": fs})})

test_kev_denied if {
	rules(with_findings([kev_finding])) == {"kev"}
}

test_kev_accepted_exception if {
	c := object.union(cfg, {"vulnerabilities": object.union(cfg.vulnerabilities, {"accepted": ["CVE-2021-44228"]})})
	shipgate.allow with input as with_findings([kev_finding]) with data.shipgate_config as c
}

test_critical_not_kev_warns_only if {
	inp := with_findings([crit_finding])
	shipgate.allow with input as inp with data.shipgate_config as cfg
	count(shipgate.warn) == 1 with input as inp with data.shipgate_config as cfg
}

test_scan_failure_denied if {
	rules(object.union(good, {"vulns": {"scanned": false, "error": "timeout", "findings": [], "os": {}}})) == {"scan"}
}

test_eosl_denied if {
	v := object.union(good.vulns, {"os": {"family": "alpine", "name": "3.14.10", "eosl": true}})
	rules(object.union(good, {"vulns": v})) == {"eosl"}
}

test_epss_threshold if {
	c := object.union(cfg, {"vulnerabilities": object.union(cfg.vulnerabilities, {"deny_epss_above": 0.5})})
	f := object.union(crit_finding, {"epss": 0.9})
	d := {r.rule | some r in shipgate.deny with input as with_findings([f]) with data.shipgate_config as c}
	d == {"epss"}
}

test_old_image_warns if {
	inp := object.union(good, {"age_days": 400})
	shipgate.allow with input as inp with data.shipgate_config as cfg
	{w.rule | some w in shipgate.warn with input as inp with data.shipgate_config as cfg} == {"age"}
}

test_decision_shape if {
	d := shipgate.decision with input as with_findings([kev_finding]) with data.shipgate_config as cfg
	d.allow == false
	d.deny[0].rule == "kev"
}
