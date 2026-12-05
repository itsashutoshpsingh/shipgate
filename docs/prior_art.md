# Prior art

shipgate is glue, deliberately: every check uses an existing tool. What it adds is one policy that decides in CI on known-exploited status rather than severity, a signed verdict that admission control re-checks, and a known-answer test of the whole thing.

| Tool | What it does | Difference |
|---|---|---|
| [Kyverno verifyImages](https://kyverno.io/docs/policy-types/cluster-policy/verify-images/) | Admission: signatures and attestation conditions | shipgate uses it for admission; it does not scan or decide on vulnerabilities by itself |
| [Sigstore policy-controller](https://docs.sigstore.dev/policy-controller/overview/) | Admission: signatures and attestations with CUE or Rego | Same role as Kyverno; no CI gate or scanning |
| [Ratify](https://ratify.dev/) / [Connaisseur](https://github.com/sse-secure-systems/connaisseur) | Admission verification for Notation and cosign signatures | Signature-focused |
| [Trivy action](https://github.com/aquasecurity/trivy-action), Grype | CI vulnerability gates by severity | No signature, provenance or SBOM checks; severity rather than known-exploited status (one of the baselines here) |
| [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) (`gh attestation verify`) | Signed provenance and SBOMs for GitHub builds | Verification only, GitHub-specific; shipgate reads the same SLSA predicates |
| [slsa-verifier](https://github.com/slsa-framework/slsa-verifier) | Verifies SLSA provenance from known builders | Provenance only |
| [Docker Scout policies](https://docs.docker.com/scout/policy/) | Supply-chain attestation and vulnerability policies for Docker Hub images | Hosted, Docker-specific |

I could not find a published known-answer test that scores a release gate on supply-chain tampering and known-exploited contents together.
