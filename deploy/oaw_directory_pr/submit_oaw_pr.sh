#!/usr/bin/env bash
set -euo pipefail

# One-command submission script to open the official Open Agentic Web directory PR
# on cognizant-ai-labs/agentic-web (docs/agentic_websites.md).
# Run only after reviewing add_eutrust_desk.patch and PR_BODY.md.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="/tmp/pr_cognizant_agentic_web_$$"
trap 'rm -rf "$WORK_DIR"' EXIT

gh repo fork cognizant-ai-labs/agentic-web --clone -- "$WORK_DIR"
cd "$WORK_DIR"
git checkout -b add-eutrust-desk
git apply --check "$SCRIPT_DIR/add_eutrust_desk.patch"
git apply "$SCRIPT_DIR/add_eutrust_desk.patch"
git add docs/agentic_websites.md
git commit -m "Add EUTrust Desk to docs/agentic_websites.md"
git push -u origin add-eutrust-desk

gh pr create \
  --repo cognizant-ai-labs/agentic-web \
  --title "Add EUTrust Desk to docs/agentic_websites.md" \
  --body-file "$SCRIPT_DIR/PR_BODY.md"
