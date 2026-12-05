# Method

## What the gate checks

For every image reference, shipgate first resolves the tag to a digest and checks everything against that digest, so a tag moved halfway through a run cannot mix evidence from two images.

| Rule | Evidence | Tool | Blocks when |
|---|---|---|---|
| `signature` | Signature over the digest | `cosign verify` with a key, or keyless with a required certificate identity and issuer | No valid signature from the trusted signer |
| `provenance` | SLSA provenance attestation (v1, or v0.2) | `cosign verify-attestation --type slsaprovenance1` | Missing, signed by someone else, builder not on the allow list, or source repository not on the allow list (optional) |
| `sbom` | CycloneDX (or SPDX) SBOM attestation | `cosign verify-attestation --type cyclonedx` | Missing, signed by someone else, or empty |
| `scan` | Vulnerability scan | Trivy, offline, pinned database | The scan failed (a gate that cannot scan does not pass the image) |
| `kev` | Trivy findings joined to the CISA KEV catalogue | local KEV JSON | Any finding is on the KEV list, unless its CVE is in `accepted` |
| `epss` | Trivy findings joined to FIRST EPSS | optional local EPSS CSV | A finding's EPSS score is above `deny_epss_above` (off by default) |
| `eosl` | Base OS end of support | Trivy's `EOSL` flag | The distribution no longer ships security fixes for that release |
| `severity` (warn) | CRITICAL findings not on KEV | | Never blocks; listed in the output |
| `age` (warn) | Image `created` time | `crane config` | Never blocks |

The decision is made by the Rego policy in `src/shipgate/policy/shipgate.rego`, evaluated by OPA; the Python code only gathers evidence. Severity alone never blocks, on purpose: on scan day every current Alpine and Debian base in the lab had HIGH CVEs with a fix, and Debian 12 has an unfixed CRITICAL in zlib that its package does not build, so a severity gate either blocks everything or is quietly loosened.

With `--attest`, an allowed image gets a signed verdict attestation (`https://github.com/itsashutoshpsingh/shipgate/verdict/v1`) holding the decision, the time, the KEV catalogue version and the policy hash. The Kyverno policy (`kyverno/`) re-verifies the signature, provenance and SBOM at admission and requires a verdict that says allow and is less than 7 days old. Admission does not rescan; it trusts signed evidence, which is fast and works offline from the scanner.

## Known-answer lab

45 images, each built in the lab from a pinned base so the right answer is known before any gate runs (`eval/corpus.yml`):

- **Supply chain, 8 variants x 3 bases** (Alpine 3.22, Debian 12 slim, Eclipse Temurin 21 JRE on Alpine 3.24): signed and attested; unsigned; signed by an untrusted key; tag moved to a different image after signing; no provenance; provenance from a builder that is not allowed; provenance signed by an untrusted key; no SBOM.
- **Contents, 9 payloads x 2 bases**, fully signed and attested so only the contents decide: four libraries with known-exploited CVEs (log4j-core 2.14.1, spring-beans 5.3.17, struts2-core 2.5.10, tomcat-embed-core 9.0.30), four with CRITICAL CVEs that are not known exploited (jackson-databind 2.9.10.3, commons-text 1.9, h2 1.4.199, PyYAML 5.3), and a fixed log4j-core 2.25.2. Jars are the real Maven Central files (SHA-1 checked); PyYAML is planted as its `dist-info/METADATA`, which is what scanners read.
- **Base images, 3**: Debian 12.1 (glibc before the Looney Tunables fix), Alpine 3.14 (end of support 2023-05-01), Debian 10 (LTS ended 2024-06-30).

Signing uses a lab key pair, and attestations are pushed to a local plain-HTTP registry with no transparency log, because the lab must run offline. The keyless path (Fulcio certificate, Rekor entry, GitHub OIDC identity) is exercised by `.github/workflows/demo.yml`.

### Truth, computed without Trivy

`eval/truth.py` decides every case without using the tool under test:

- Signature, provenance and SBOM facts come from how the image was built.
- Known-exploited vulnerabilities come from OSV exports (Debian, Alpine, Maven, PyPI) joined to the KEV catalogue. Base image packages are read from each image's own package database (`/lib/apk/db/installed`, `dpkg-query`), and distro versions are compared by `apk version -t` and `dpkg --compare-versions` inside the base image. Library versions are matched against OSV's affected version lists and ranges.
- End of support comes from the distributions' published dates.

The hand-written expectations in `corpus.yml` are checked against this, and the run stops on any disagreement. When building it, OSV showed that struts2-core 2.5.10 also carries CVE-2018-11776 and CVE-2020-17530, and tomcat-embed-core 9.0.30 also carries CVE-2023-44487 and CVE-2025-24813, all on KEV; the truth includes them, and shipgate has to report the exact set.

After a release's end of support, the distro trackers stop recording new CVEs for it, so OSV cannot say whether more known-exploited bugs are present. For those two images an extra `kev` rule is not scored; the decision still is.

### Baselines

- **Trivy HIGH+ gate**: `trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed`, the example in the trivy-action README.
- **Signature + Trivy CRITICAL**: `cosign verify --key` must pass and `trivy image --exit-code 1 --severity CRITICAL` must pass.
- **Signature only**: `cosign verify --key`.

All gates read the same registry with the same Trivy database (`results/feeds.json`).

### Scoring

`eval/score.py` counts correct decisions, unsafe images allowed and safe images blocked per gate, and for shipgate whether it named exactly the right rules and the exact set of known-exploited CVEs. Inputs are `results/truth.json` and `results/runs.jsonl`; CI recomputes the tables on every push.

## Official images survey

`eval/survey.py` takes the 50 most-pulled Docker Official Images (all-time pull count from the Docker Hub API on the run date) that publish a `latest` tag, pins each by digest and checks the linux/amd64 image: a cosign signature tag or a Sigstore bundle in the referrers API; the BuildKit attestation manifest (provenance, SBOM, and whether either is a signed DSSE envelope); Trivy findings joined to KEV; Trivy's end-of-support flag; image age. Manifests and layers are read through `mirror.gcr.io` by digest because Docker Hub rate-limits anonymous pulls; the digest guarantees the same bytes.
