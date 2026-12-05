# The 50 most-pulled Docker Official Images through shipgate's checks

Tag `latest`, linux/amd64, pinned by digest on 2026-12-05 (digests in [`images.json`](images.json)); KEV catalogue 2026.12.04.

| Check | Images | Share |
|---|---|---|
| Sigstore/cosign signature found | 0/50 | 0% |
| Build provenance record attached | 46/50 | 92% |
| ... and that record is signed | 0/50 | 0% |
| SBOM attached | 44/50 | 88% |
| At least one known-exploited (KEV) vulnerability | 8/50 | 16% |
| Base OS past end of support | 2/50 | 4% |
| Built more than 90 days before the run | 5/50 | 10% |
| Would pass shipgate's default policy | 0/50 | |

Known-exploited CVEs found, and where:

- CVE-2020-11023 (libgcc, libstdc++): percona
- CVE-2023-44487 (libnghttp2): percona
- CVE-2023-4911 (glibc, glibc-common, glibc-minimal-langpack): percona
- CVE-2026-123158 (openssh-client): buildpack-deps, golang, node, perl, python, ruby
- CVE-2026-9082 (drupal/core): drupal

End-of-support base OS: mongo-express, percona.

Skipped (no `latest` tag), so the list continues past rank 50: openjdk (rank 19), centos (rank 26), consul (rank 29), vault (rank 39), elasticsearch (rank 31), kibana (rank 55).

Signature lookup: a `sha256-<digest>.sig` tag for the index or the amd64 image, or a Sigstore bundle in the OCI referrers API on Docker Hub. Provenance and SBOM: the attestation manifest BuildKit attaches to the index; "signed" means a DSSE envelope, which BuildKit attestations do not carry. Median image age: 2.0 days.
