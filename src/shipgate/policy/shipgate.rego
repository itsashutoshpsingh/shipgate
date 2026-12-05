# shipgate release policy.
#
# input  = evidence collected for one image, pinned by digest (see src/shipgate/evidence.py)
# data.shipgate_config = the gate settings from shipgate.yaml
#
# The image is allowed only when no deny rule fires. Warn rules are reported but never block.
package shipgate

import rego.v1

default allow := false

allow if count(deny) == 0

cfg := data.shipgate_config

# ---- signature ---------------------------------------------------------------

deny contains {"rule": "signature", "msg": msg} if {
	not input.signature.verified
	msg := sprintf("no valid signature from the trusted signer for %s (%s)", [input.digest, input.signature.error])
}

# ---- provenance --------------------------------------------------------------

deny contains {"rule": "provenance", "msg": "no verified build provenance attestation"} if {
	cfg.provenance.required
	not input.provenance.verified
}

deny contains {"rule": "provenance", "msg": msg} if {
	cfg.provenance.required
	input.provenance.verified
	count(cfg.provenance.builders) > 0
	not input.provenance.builder_id in cfg.provenance.builders
	msg := sprintf("provenance builder %q is not an allowed builder", [input.provenance.builder_id])
}

deny contains {"rule": "provenance", "msg": msg} if {
	cfg.provenance.required
	input.provenance.verified
	count(object.get(cfg.provenance, "source_repos", [])) > 0
	not input.provenance.source_repo in cfg.provenance.source_repos
	msg := sprintf("provenance source repository %q is not allowed", [input.provenance.source_repo])
}

# ---- SBOM ----------------------------------------------------------------------

deny contains {"rule": "sbom", "msg": "no verified SBOM attestation"} if {
	cfg.sbom.required
	not input.sbom.verified
}

deny contains {"rule": "sbom", "msg": "SBOM attestation lists no components"} if {
	cfg.sbom.required
	input.sbom.verified
	input.sbom.components == 0
}

# ---- vulnerabilities ------------------------------------------------------------

# The scan itself must have run: a gate that cannot scan must not pass the image.
deny contains {"rule": "scan", "msg": sprintf("vulnerability scan failed: %s", [input.vulns.error])} if {
	not input.vulns.scanned
}

kev_findings contains v if {
	some v in input.vulns.findings
	v.kev
}

deny contains {"rule": "kev", "msg": msg} if {
	cfg.vulnerabilities.deny_kev
	some v in kev_findings
	not v.id in object.get(cfg.vulnerabilities, "accepted", [])
	msg := sprintf("%s in %s %s is on the CISA Known Exploited Vulnerabilities list (fixed in %s)", [v.id, v.pkg, v.version, fixed_or_none(v)])
}

deny contains {"rule": "epss", "msg": msg} if {
	t := object.get(cfg.vulnerabilities, "deny_epss_above", null)
	t != null
	some v in input.vulns.findings
	v.epss != null
	v.epss > t
	not v.id in object.get(cfg.vulnerabilities, "accepted", [])
	msg := sprintf("%s in %s has EPSS %.3f, above %.3f", [v.id, v.pkg, v.epss, t])
}

warn contains {"rule": "severity", "msg": msg} if {
	sev := {s | some s in object.get(cfg.vulnerabilities, "warn_severity", [])}
	some v in input.vulns.findings
	v.severity in sev
	not v.kev
	msg := sprintf("%s %s in %s %s (not known exploited)", [v.severity, v.id, v.pkg, v.version])
}

fixed_or_none(v) := v.fixed if v.fixed != ""

fixed_or_none(v) := "no fixed version yet" if v.fixed == ""

# ---- base image -----------------------------------------------------------------

deny contains {"rule": "eosl", "msg": msg} if {
	cfg.base.deny_eosl
	input.vulns.os.eosl
	msg := sprintf("base OS %s %s is past end of support and gets no security fixes", [input.vulns.os.family, input.vulns.os.name])
}

warn contains {"rule": "age", "msg": msg} if {
	max := object.get(cfg.base, "warn_age_days", 0)
	max > 0
	input.age_days > max
	msg := sprintf("image was built %d days ago (limit %d)", [input.age_days, max])
}

decision := {
	"allow": allow,
	"deny": sort_rules(deny),
	"warn": sort_rules(warn),
}

sort_rules(s) := [x | some k in sort([sprintf("%s|%s", [r.rule, r.msg]) | some r in s]); some x in s; sprintf("%s|%s", [x.rule, x.msg]) == k]
