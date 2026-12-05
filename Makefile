# shipgate: a release gate for container images, and the known-answer lab that measures it.
# Lab needs Docker, uv, Go (for `make tools`) and network access to Docker Hub (or mirror.gcr.io),
# Maven Central (or its Google mirror), the OSV bucket and raw.githubusercontent.com. See docs/method.md.
UV ?= uv
export PATH := $(CURDIR)/.tools/bin:$(PATH)
export TRIVY_CACHE_DIR := $(CURDIR)/work/trivy-cache
TRIVY_DB ?= mirror.gcr.io/aquasec/trivy-db:2
TRIVY_JAVA_DB ?= mirror.gcr.io/aquasec/trivy-java-db:1

.PHONY: setup tools feeds registry corpus truth run admission score eval survey test lint policy-test rescore clean

setup:
	$(UV) sync

tools:            ## pinned cosign, crane, syft, trivy, opa, kind built from the Go module proxy into .tools/bin
	GOBIN=$(CURDIR)/.tools/bin GOTOOLCHAIN=auto scripts/tools.sh

feeds:            ## CISA KEV catalogue, Trivy databases, OSV exports used for the truth
	mkdir -p feeds work/osv
	curl -fsSL https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o feeds/kev.json
	trivy image --download-db-only --db-repository $(TRIVY_DB) --quiet
	trivy image --download-java-db-only --java-db-repository $(TRIVY_JAVA_DB) --quiet
	for e in Debian Alpine Maven PyPI; do curl -fsSL https://osv-vulnerabilities.storage.googleapis.com/$$e/all.zip -o work/osv/$$e.zip; done
	$(UV) run python scripts/feed_versions.py > results/feeds.json

registry:         ## local plain-HTTP registry for the lab
	docker inspect sg-registry >/dev/null 2>&1 || docker run -d --restart=always -p 5000:5000 --name sg-registry registry:2

corpus: registry  ## build, sign and attest the 45 known-answer images
	$(UV) run python eval/build.py

truth:            ## ground truth from corpus.yml + OSV + distro support dates (no Trivy)
	$(UV) run python eval/truth.py

run:              ## shipgate and the baselines on every image
	$(UV) run python eval/run.py

admission:        ## replay every image through Kyverno in kind (needs cgroup v2 or a VM; runs in .github/workflows/lab.yml)
	$(UV) run python eval/admission.py

score:
	$(UV) run python eval/score.py

eval: corpus truth run score

survey:           ## the gate's checks on the 50 most-pulled Docker Official Images
	$(UV) run python eval/survey.py
	$(UV) run python eval/survey_report.py

test: policy-test
	$(UV) run pytest -q

policy-test:
	opa test src/shipgate/policy tests/policy -v

lint:
	$(UV) run ruff check src tests eval scripts demo

rescore:          ## recompute every table from the committed raw results
	$(UV) run python eval/score.py
	$(UV) run python eval/survey_report.py

clean:
	docker rm -f sg-registry >/dev/null 2>&1 || true
	kind delete cluster --name shipgate >/dev/null 2>&1 || true
	rm -rf work
