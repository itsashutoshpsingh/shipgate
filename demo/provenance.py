"""Write a SLSA v1 provenance predicate for the image built in this GitHub Actions run.

The predicate is signed keylessly by the same workflow (cosign attest), so the Fulcio certificate,
not this file, is what proves which workflow produced it.
"""

import json
import os
import sys

server, repo, run_id = os.environ["GITHUB_SERVER_URL"], os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_RUN_ID"]
builder = f"{server}/{os.environ['GITHUB_WORKFLOW_REF']}"
pred = {
    "buildDefinition": {
        "buildType": "https://actions.github.io/buildtypes/workflow/v1",
        "externalParameters": {"workflow": {"ref": os.environ["GITHUB_REF"], "repository": f"{server}/{repo}",
                                            "path": os.environ["GITHUB_WORKFLOW_REF"].split("@")[0].split("/", 2)[2]}},
        "internalParameters": {"github": {"event_name": os.environ["GITHUB_EVENT_NAME"], "runner_environment": "github-hosted"}},
        "resolvedDependencies": [{"uri": f"git+{server}/{repo}@{os.environ['GITHUB_REF']}", "digest": {"gitCommit": os.environ["GITHUB_SHA"]}}],
    },
    "runDetails": {
        "builder": {"id": builder},
        "metadata": {"invocationId": f"{server}/{repo}/actions/runs/{run_id}/attempts/{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"},
    },
}
json.dump(pred, sys.stdout, indent=2)
