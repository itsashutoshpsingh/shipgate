#!/usr/bin/env bash
# Pinned tool versions used for the committed results.
set -euo pipefail
export GOFLAGS=-trimpath
go install github.com/sigstore/cosign/v2/cmd/cosign@v2.6.6
go install github.com/google/go-containerregistry/cmd/crane@v0.22.1
go install github.com/anchore/syft/cmd/syft@v1.57.2
go install -ldflags "-X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0" github.com/aquasecurity/trivy/cmd/trivy@v0.77.0
go install github.com/open-policy-agent/opa@v1.23.0
go install sigs.k8s.io/kind@v0.33.0
