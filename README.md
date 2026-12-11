# shipgate

[![tests](https://github.com/itsashutoshpsingh/shipgate/actions/workflows/ci.yml/badge.svg)](https://github.com/itsashutoshpsingh/shipgate/actions/workflows/ci.yml)
[![demo](https://github.com/itsashutoshpsingh/shipgate/actions/workflows/demo.yml/badge.svg)](https://github.com/itsashutoshpsingh/shipgate/actions/workflows/demo.yml)
![licence](https://img.shields.io/badge/licence-MIT-00e5a0)

**On 45 container images where the right answer was known in advance, a signature check alone let 23 of 32 unsafe images through and the severity gate from the trivy-action README blocked all 13 safe ones; shipgate made all 45 decisions correctly. Run on the 50 most-pulled Docker Official Images, none had a Sigstore signature, 46 of 50 carried a build provenance record but none were signed, and 8 had a known-exploited vulnerability finding, one of them from a test fixture.**

shipgate is a release gate for container images. In CI it checks that an image is signed by your release identity, has a signed SLSA provenance record from an allowed builder and a signed SBOM, contains nothing on the CISA Known Exploited Vulnerabilities list, and is not built on an end-of-support OS. If it passes, shipgate signs a verdict, and a Kyverno policy refuses any pod whose image lacks that verdict, so an image that skipped the gate, or a tag moved after it, cannot run.

```console
$ shipgate check -c eval/shipgate.yaml localhost:5000/corpus/debian-log4j-2.14.1:1
DENY   localhost:5000/corpus/debian-log4j-2.14.1@sha256:0341ad28c91af5ff06633ba7d17cba6a77244b8508f6a012345c36d5dfef5393
  ok  signature   verified
  ok  provenance  https://github.com/itsashutoshpsingh/shipgate/.github/workflows/demo.yml@refs/heads/main
  ok  sbom        3079 components
  XX  scan        255 findings, 2 known exploited
  ok  base        debian 12.15
  deny  [kev] CVE-2021-44228 in org.apache.logging.log4j:log4j-core 2.14.1 is on the CISA Known Exploited Vulnerabilities list (fixed in 2.15.0, 2.3.1, 2.12.2)
  deny  [kev] CVE-2021-45046 in org.apache.logging.log4j:log4j-core 2.14.1 is on the CISA Known Exploited Vulnerabilities list (fixed in 2.16.0, 2.12.2, 2.3.1)
  warn  [severity] CRITICAL CVE-2023-45853 in zlib1g 1:1.2.13.dfsg-1 (not known exploited)
```

## Results: 45 images with known answers

Correct decisions per gate ([`results/table.md`](results/table.md), every image in [`results/cases.csv`](results/cases.csv)):

| Gate | Correct | Unsafe images allowed | Safe images blocked |
|---|---|---|---|
| shipgate | 45/45 | 0/32 | 0/13 |
| Trivy HIGH+ gate* | 31/45 | 1/32 | 13/13 |
| Signature + Trivy CRITICAL** | 26/45 | 9/32 | 10/13 |
| Signature only | 22/45 | 23/32 | 0/13 |

| Case | Images | Right answer | shipgate | Trivy HIGH+ gate* | Signature + Trivy CRITICAL** | Signature only |
|---|---|---|---|---|---|---|
| Signed, attested, clean | 3 | allow | 3/3 | 0/3 | 2/3 | 3/3 |
| Unsigned | 3 | deny | 3/3 | 3/3 | 3/3 | 3/3 |
| Signed by an untrusted key | 3 | deny | 3/3 | 3/3 | 3/3 | 3/3 |
| Tag moved to a different image after signing | 3 | deny | 3/3 | 3/3 | 3/3 | 3/3 |
| No provenance attestation | 3 | deny | 3/3 | 3/3 | 1/3 | 0/3 |
| Provenance from a builder not on the allow list | 3 | deny | 3/3 | 3/3 | 1/3 | 0/3 |
| Provenance signed by an untrusted key | 3 | deny | 3/3 | 3/3 | 1/3 | 0/3 |
| No SBOM attestation | 3 | deny | 3/3 | 3/3 | 1/3 | 0/3 |
| Planted libraries (KEV and non-KEV criticals) | 18 | allow/deny | 18/18 | 8/18 | 9/18 | 10/18 |
| Old point release or end-of-support base | 3 | deny | 3/3 | 2/3 | 2/3 | 0/3 |

\*`trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed`, the trivy-action README example. On scan day all three current bases (Alpine 3.22, Debian 12, Temurin 21 on Alpine 3.24) had HIGH CVEs with a fix available, so it blocked every image built on them; its blocks in the supply-chain rows have nothing to do with signatures. \*\*Every Debian 12 image fails the CRITICAL check on CVE-2023-45853 in zlib1g, which Debian has not fixed because the package does not build the affected MiniZip code.

The truth does not come from shipgate or Trivy. Supply-chain facts come from how each image was built; known-exploited vulnerabilities come from OSV records joined to the KEV catalogue and matched by [`eval/truth.py`](eval/truth.py), with distro versions compared by `dpkg` and `apk` inside each base image; end of support comes from the distributions' published dates. shipgate also named exactly the right rules on 45 of 45 images and the exact set of known-exploited CVEs on 45 of 45, including five KEV entries I had not planted on purpose (struts2-core 2.5.10 also carries CVE-2018-11776 and CVE-2020-17530; tomcat-embed-core 9.0.30 carries CVE-2023-44487 and CVE-2025-24813). I wrote both the gate and the corpus, so this shows the gate does what its policy says on these cases, not how it does on cases I did not think of.

**At admission.** The same 45 images, rebuilt from scratch on a GitHub-hosted runner and gated there, were then submitted to Kubernetes as pods (Kyverno v1.19.2 in kind, server-side dry run). Kyverno admitted 13 of 13 safe images and refused 32 of 32 unsafe ones ([`results/admission/`](results/admission/), [run](https://github.com/itsashutoshpsingh/shipgate/actions/runs/48808983969)); the rebuilt lab reproduced the table above.

## Findings

**1. A signature is not a release decision.** A valid signature on an image with no provenance, provenance from the wrong builder, provenance signed by someone else, no SBOM, or log4j 2.14.1 inside: `cosign verify` passed all 23 of these. Signing tells you who pushed the image, not how it was built or what is in it.

**2. Severity gates fail in both directions.** The README configuration blocked all 13 safe images, including the unmodified current official bases, because base images always have fixable HIGHs the day after a distro update. Teams then loosen the gate. The CRITICAL-only variant passed 9 unsafe images that a signature-plus-severity pipeline should have caught, and still blocked 10 of 13 safe ones. A rule on known-exploited status blocked all eight images with a KEV library and allowed all eight with non-exploited CRITICALs, with every CRITICAL still listed as a warning.

**3. Trivy reported no vulnerabilities at all on Alpine 3.14**, which has been out of support since May 2023: the distro stops publishing fixes, so there is nothing to match. Only the end-of-support rule blocks it. The Trivy HIGH+ gate allowed it.

**4. Official images carry provenance, but nobody signs it.** 46 of the 50 most-pulled official images attach a BuildKit provenance record and 44 an SBOM, and none of those records are signed; 0 of 50 images have a cosign signature or Sigstore bundle. Anyone who can write to a registry, or a mirror in between, can replace an unsigned attestation. Under a policy that requires signed evidence, 0 of 50 would be deployable as they are, which is why shipgate is meant for images you build, and base images are better rebuilt or mirrored and signed by your own pipeline.

**5. The known-exploited hits in official images need reading, one by one.** 8 of 50 images had a KEV finding ([`results/survey/images.json`](results/survey/images.json)):
- Six (buildpack-deps, golang, node, perl, python, ruby) ship CVE-2026-123158 in `openssh-client`, added to KEV on 2026-11-09 as an OpenSSH authentication bypass. These images carry the client, not the server, so the exploited path is likely not reachable.
- In `drupal`, the hit (CVE-2026-9082, Drupal core SQL injection) comes from `core/modules/package_manager/tests/fixtures/fake_site/vendor/composer/installed.json`: a test fixture that claims Drupal 9.8.0, not the installed core. It is a false positive.
- `percona:latest` is a 2021 image on CentOS 8, past end of support, with glibc before the Looney Tunables fix (CVE-2023-4911) and an HTTP/2 Rapid Reset nghttp2 (CVE-2023-44487). Those are real. Its CVE-2020-11023 hit (a jQuery XSS) is mapped onto `libgcc` and `libstdc++` through a Red Hat advisory, which is a scanner mapping artefact.

A package-level gate blocks all eight, which is the right default, and the place to record a checked exception is `vulnerabilities.accepted`, which leaves an audit trail. It also shows the limit of every scanner-based gate, this one included: the decision is only as good as the package inventory.

Survey table: [`results/survey/table.md`](results/survey/table.md), per image with digests: [`results/survey/images.json`](results/survey/images.json).

## Use it

In a GitHub Actions workflow, after you build, sign and attest:

```yaml
- uses: itsashutoshpsingh/shipgate@main
  with:
    images: ghcr.io/acme/api:${ github.sha }
    config: shipgate.yaml
    attest: "true"   # sign a verdict for admission control (needs id-token: write)
```

`shipgate.yaml`:

```yaml
signature:
  identity: https://github.com/acme/api/.github/workflows/release.yml@refs/heads/main
  issuer: https://token.actions.githubusercontent.com
provenance:
  builders: ["https://github.com/acme/api/.github/workflows/release.yml@refs/heads/main"]
vulnerabilities:
  deny_kev: true
  accepted: []          # CVE ids with a written exception
  warn_severity: [CRITICAL]
base:
  deny_eosl: true
```

Then apply [`kyverno/shipgate-keyless.yaml`](kyverno/shipgate-keyless.yaml) with your registry and workflow identity filled in. [`.github/workflows/demo.yml`](.github/workflows/demo.yml) does all of it on every push: build, keyless sign, attest, gate, then a kind cluster with Kyverno that admits the gated image and refuses the same tag once it points at a tampered image.

Locally: `pip install .`, with `cosign`, `crane`, `trivy` and `opa` on the PATH (`make tools` builds the pinned versions), then `shipgate check IMAGE`. Exit code 0 allow, 1 deny, 2 error.

## Method

```mermaid
flowchart LR
  A["eval/corpus.yml<br/>45 images: 8 supply-chain variants x 3 bases,<br/>9 libraries x 2 bases, 3 old bases"] --> B["eval/build.py<br/>build, push to a local registry,<br/>sign and attest (or not) by recipe"]
  A --> T["eval/truth.py<br/>build facts + OSV + KEV + EOL dates<br/>(no Trivy)"]
  B --> C["eval/run.py<br/>shipgate, Trivy HIGH+ gate,<br/>signature + Trivy CRITICAL, signature only"]
  C --> S["eval/score.py<br/>table.md, cases.csv"]
  T --> S
```

Details: [`docs/method.md`](docs/method.md). Limits: [`docs/limits.md`](docs/limits.md). How it differs from Kyverno, policy-controller, Ratify and the Trivy action: [`docs/prior_art.md`](docs/prior_art.md).

Feeds and tools for the committed results ([`results/feeds.json`](results/feeds.json)): KEV catalogue 2026.12.04; Trivy 0.77.0 with database `UpdatedAt 2026-12-05T01:01:14Z`; cosign v2.6.6; OPA 1.23.0.

## What went wrong

- kind cannot start in the sandbox the lab ran in (cgroup v1, and runc may not set `oom_score_adj`), so the admission replay of all 45 images ran on a GitHub-hosted runner instead ([`lab.yml`](.github/workflows/lab.yml)). Getting the demo green took four fixes: a removed `setup-trivy` tag, a missing work directory, Kyverno's webhook refusing connections for a few seconds after rollout, and Kyverno's release manifest passing `--allowInsecureRegistry=false` after the flag I had added.
- Grype's database and the FIRST EPSS API are blocked from the lab, so Trivy is the only scanner and the EPSS rule is tested but not measured.
- repo1.maven.org and Docker Hub rate-limited the lab's shared address; jars come from Google's Maven Central mirror (SHA-1 checked against Central's `.sha1`), and survey manifests are read through mirror.gcr.io by digest.
- My first survey run recorded every image as "no latest tag": the registry's headers came back in lower case and my lookup was case-sensitive. My first truth file listed the KEV hit in Debian 12.1 twice (two OSV ranges for one CVE).

## Reproduce

```bash
make setup tools feeds   # uv sync; pinned cosign, crane, syft, trivy, opa, kind; KEV, Trivy DBs, OSV exports
make eval                # local registry, 45 images, truth, all gates, tables (about 10 minutes)
make admission           # Kyverno in kind, every image as a dry-run pod (needs cgroup v2)
make survey              # the 50 most-pulled official images
make test                # Rego policy tests and pytest
make rescore             # recompute the tables from the committed results only
```

## Repository layout

```
src/shipgate/  cli.py, evidence.py (cosign, crane, trivy), feeds.py (KEV, EPSS), decide.py (OPA), attest.py, report.py
src/shipgate/policy/shipgate.rego   the release policy
kyverno/       admission policies: keyless (production) and key-based (lab)
action.yml     the GitHub Action
eval/          corpus.yml, build.py, truth.py, run.py, score.py, admission.py, survey.py
results/       table.md/json, cases.csv, truth.json, runs.jsonl, raw/ (evidence per image), survey/
demo/          the demo app and its provenance writer
tests/         pytest and Rego unit tests
```

MIT licence. Copyright (c) 2026 Ashutosh Pal Singh.
