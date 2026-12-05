# shipgate known-answer results

45 images (32 must be blocked, 13 must be allowed), built 2026-12-05T03:05:28Z; KEV catalogue 2026.12.04.

## Correct decisions

| Gate | Correct | Unsafe images allowed | Safe images blocked |
|---|---|---|---|
| shipgate | 45/45 | 0/32 | 0/13 |
| Trivy HIGH+ gate* | 31/45 | 1/32 | 13/13 |
| Signature + Trivy CRITICAL** | 26/45 | 9/32 | 10/13 |
| Signature only*** | 22/45 | 23/32 | 0/13 |

shipgate named the right rule set on 45/45 images and the exact set of known-exploited CVEs on 45/45.

## By case

| Case | Images | Right answer | shipgate | Trivy HIGH+ gate* | Signature + Trivy CRITICAL** | Signature only*** |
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

\* `trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed`, the example in the trivy-action README. It blocked every image built on the three current bases, because on scan day each base had HIGH CVEs with a fix in the distro repository; its blocks in the supply-chain rows have nothing to do with signatures.
\*\* `cosign verify --key` must pass and `trivy image --exit-code 1 --severity CRITICAL` must pass. Every Debian 12 image fails the CRITICAL check because of CVE-2023-45853 in zlib1g, which Debian has not fixed (it is in MiniZip, which the package does not build); that is why it catches 1 of 3 in the provenance and SBOM rows.
\*\*\* `cosign verify --key` with the trusted key and nothing else.

Per image: [`cases.csv`](cases.csv). Truth and how it was computed: [`truth.json`](truth.json), [`../docs/method.md`](../docs/method.md).
