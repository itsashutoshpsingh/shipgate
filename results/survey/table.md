# The 50 most-pulled Docker Official Images through shipgate's checks

Tag `latest`, linux/amd64, pinned by digest on 2026-12-05 (digests in [`images.json`](images.json)); KEV catalogue 2026.12.04.

| Check | Images | Share |
|---|---|---|
| Sigstore/cosign signature found | 0/41 | 0% |
| Build provenance record attached | 38/41 | 93% |
| ... and that record is signed | 0/41 | 0% |
| SBOM attached | 37/41 | 90% |
| At least one known-exploited (KEV) vulnerability | 4/41 | 10% |
| Base OS past end of support | 0/41 | 0% |
| Built more than 90 days before the run | 3/41 | 7% |
| Would pass shipgate's default policy | 0/41 | |

Known-exploited CVEs found, and where:

- CVE-2026-123158 (openssh-client): golang, node, python, ruby

Skipped (no `latest` tag), so the list continues past rank 50: openjdk, centos (rank 26), consul (rank 29), elasticsearch (rank 31), vault (rank 39).

Signature lookup: a `sha256-<digest>.sig` tag for the index or the amd64 image, or a Sigstore bundle in the OCI referrers API on Docker Hub. Provenance and SBOM: the attestation manifest BuildKit attaches to the index; "signed" means a DSSE envelope, which BuildKit attestations do not carry. Median image age: 2 days.
