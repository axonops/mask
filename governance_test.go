// Copyright 2026 AxonOps Limited.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mask_test

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The governance bundle — CLA, Code of Conduct, NOTICE, CLA workflow,
// contributors generator, issue templates, and the updates to
// CONTRIBUTING.md and README.md — is pinned here so an accidental
// delete breaks the build rather than surfacing silently on the first
// external contribution.

func TestGovernance_CLADocumentExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("CLA.md")
	require.NoError(t, err, "CLA.md must exist at the repo root")

	s := string(body)
	// Spot-check the legally load-bearing sections so a future edit that
	// accidentally cuts them fails CI.
	for _, section := range []string{
		"Grant of copyright licence",
		"Grant of patent licence",
		"Representations",
		"AxonOps",
	} {
		assert.Contains(t, s, section, "CLA.md must contain %q", section)
	}
}

func TestGovernance_CodeOfConductExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("CODE_OF_CONDUCT.md")
	require.NoError(t, err, "CODE_OF_CONDUCT.md must exist at the repo root")

	s := string(body)
	assert.Contains(t, s, "Contributor Covenant",
		"CODE_OF_CONDUCT.md must be derived from the Contributor Covenant")
	assert.Contains(t, s, "oss@axonops.com",
		"CODE_OF_CONDUCT.md must carry the AxonOps enforcement contact")
	assert.NotContains(t, s, "[INSERT CONTACT METHOD]",
		"CODE_OF_CONDUCT.md must have the contact placeholder filled in")
}

func TestGovernance_NoticeFileExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("NOTICE")
	require.NoError(t, err, "NOTICE must exist at the repo root (Apache 2.0 § 4(d))")

	s := string(body)
	assert.Contains(t, s, "AxonOps Limited")
	assert.Contains(t, s, "Apache License")
}

func TestGovernance_CLAWorkflowExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/cla.yml")
	require.NoError(t, err, ".github/workflows/cla.yml must exist")

	var v any
	require.NoError(t, yaml.Unmarshal(body, &v), "cla.yml must be valid YAML")

	s := string(body)
	// The action must be pinned to a full 40-hex commit SHA with a
	// trailing `# vX.Y.Z` comment. Pinning by tag alone would let an
	// upstream tag retag silently expose the CLA_ASSISTANT_PAT in
	// env to whoever opens a PR (pull_request_target trigger). The
	// repo-wide policy in TestGovernance_AllActionsSHAPinned enforces
	// the same shape on every workflow; this assertion stays as a
	// targeted regression guard on the highest-blast-radius ref.
	assert.Regexp(t, `contributor-assistant/github-action@[0-9a-f]{40}\s+#\s+v\d+\.\d+\.\d+`, s,
		"CLA action must be pinned to a 40-hex commit SHA with a trailing `# vX.Y.Z` comment")
	// The PAT secret must be wired — using GITHUB_TOKEN alone cannot push
	// through the `main` branch protection.
	assert.Contains(t, s, "CLA_ASSISTANT_PAT",
		"CLA workflow must reference the CLA_ASSISTANT_PAT secret for the bot push")
	// Allowlist must cover the automation bots that cannot sign via PR
	// comment. Humans (including the project owner) are deliberately NOT
	// allowlisted — they go through the signing flow once and are then
	// recorded in signatures/version1/cla.json.
	assert.Contains(t, s, "dependabot[bot]")
	assert.Contains(t, s, "renovate[bot]")
	assert.Contains(t, s, "github-actions[bot]")
}

func TestGovernance_ContributorsWorkflowExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/contributors.yml")
	require.NoError(t, err, ".github/workflows/contributors.yml must exist")

	var v any
	require.NoError(t, yaml.Unmarshal(body, &v))

	s := string(body)
	// The generator runs only when the signatures file is touched, so the
	// workflow must declare that path on its push trigger.
	assert.Contains(t, s, "signatures/version1/cla.json",
		"contributors.yml must trigger on the signatures file")
	// It pushes back to main with the PAT so it can bypass branch
	// protection; using GITHUB_TOKEN would fail.
	assert.Contains(t, s, "CLA_ASSISTANT_PAT",
		"contributors.yml must use the CLA_ASSISTANT_PAT secret for its push")
}

func TestGovernance_CIIgnoresSignaturesAndContributors(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/ci.yml")
	require.NoError(t, err)

	s := string(body)
	// The CLA Assistant bot pushes signatures/... directly to main and
	// the contributors regenerator pushes CONTRIBUTORS.md. Neither can
	// affect library behaviour; main-branch CI MUST skip them.
	assert.Regexp(t, `paths-ignore:\s*\n\s*-\s*"signatures/\*\*"`, s,
		"ci.yml main-branch trigger must paths-ignore signatures/**")
	assert.Regexp(t, `paths-ignore:\s*(?s:.*)-\s*"CONTRIBUTORS\.md"`, s,
		"ci.yml main-branch trigger must paths-ignore CONTRIBUTORS.md")
}

func TestGovernance_ContributorsGeneratorRoundtrips(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not on PATH: %v", err)
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skipf("jq not on PATH: %v", err)
	}
	t.Parallel()

	// A synthetic signatures file with two signatures — ordered out of
	// date sequence so we verify the generator sorts them.
	dir := t.TempDir()
	sigs := filepath.Join(dir, "cla.json")
	out := filepath.Join(dir, "CONTRIBUTORS.md")

	sample := `{
      "signedContributors": [
        {"name": "Bobby Newmark", "login": "bobby", "id": 2, "pull_request_no": 12, "created_at": "2026-05-10T10:00:00Z"},
        {"name": "Anna Nakano", "login": "anna", "id": 1, "pull_request_no": 7,  "created_at": "2026-04-20T08:00:00Z"}
      ]
    }`
	require.NoError(t, os.WriteFile(sigs, []byte(sample), 0o644))

	cmd := exec.Command("./scripts/generate-contributors.sh", sigs, out)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Run(), "generator must exit 0 on a valid signatures file")

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	rendered := string(data)

	// Both signatories are in the output.
	assert.Contains(t, rendered, "@anna")
	assert.Contains(t, rendered, "@bobby")
	// Anna signed earlier — she must appear first in the sorted table.
	assert.Less(t, strings.Index(rendered, "anna"), strings.Index(rendered, "bobby"),
		"contributors table must sort by signed_at ascending")
	// The auto-generation banner is present so nobody edits by hand.
	assert.Contains(t, rendered, "auto-generated")
}

func TestGovernance_ContributingMentionsCLAAndSigning(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("CONTRIBUTING.md")
	require.NoError(t, err)

	s := string(body)
	assert.Contains(t, s, "Contributor License Agreement",
		"CONTRIBUTING.md must introduce the CLA")
	assert.Contains(t, s, "Signing your commits",
		"CONTRIBUTING.md must carry the signed-commits setup guide")
	assert.Contains(t, s, "CODE_OF_CONDUCT.md",
		"CONTRIBUTING.md must link the Code of Conduct")
}

func TestGovernance_ReadmeMentionsCLAAndCodeOfConduct(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("README.md")
	require.NoError(t, err)

	s := string(body)
	assert.Contains(t, s, "CLA.md",
		"README must link the CLA document")
	assert.Contains(t, s, "CODE_OF_CONDUCT.md",
		"README must link the Code of Conduct")
	assert.Contains(t, s, "CONTRIBUTORS.md",
		"README must link the generated contributors list")
}

func TestGovernance_PRTemplateMentionsCLA(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/PULL_REQUEST_TEMPLATE.md")
	require.NoError(t, err)

	s := string(body)
	assert.Contains(t, s, "Contributor License Agreement",
		"PR template must reference the CLA")
	assert.Contains(t, s, "signed",
		"PR template must remind contributors about signed commits")
}

func TestGovernance_IssueTemplatesExist(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		".github/ISSUE_TEMPLATE/bug_report.yml",
		".github/ISSUE_TEMPLATE/feature_request.yml",
		".github/ISSUE_TEMPLATE/rule_request.yml",
		".github/ISSUE_TEMPLATE/config.yml",
	} {
		_, err := os.ReadFile(path)
		assert.NoError(t, err, "%s must exist", path)
	}
}

func TestGovernance_ScorecardWorkflowExists(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/scorecard.yml")
	require.NoError(t, err, ".github/workflows/scorecard.yml must exist")

	var v any
	require.NoError(t, yaml.Unmarshal(body, &v), "scorecard.yml must be valid YAML")

	s := string(body)

	// Least-privilege permission scopes required by Scorecard. SARIF
	// upload needs security-events:write; publish_results requires
	// the OIDC token (id-token:write); the Token-Permissions and
	// Pinned-Dependencies checks need actions:read; the analysis
	// itself needs contents:read.
	for _, scope := range []string{
		"security-events: write",
		"id-token: write",
		"actions: read",
	} {
		assert.Contains(t, s, scope,
			"scorecard.yml must declare permission scope %q", scope)
	}

	// `contents: read` must appear at BOTH the workflow level (default
	// least-privilege baseline) AND the job level (GitHub replaces,
	// not merges, when a job overrides permissions). A bare Contains
	// check would pass if only one of the two were present.
	assert.GreaterOrEqualf(t,
		strings.Count(s, "contents: read"), 2,
		"scorecard.yml must declare `contents: read` at workflow AND job level")

	// The Scorecard action MUST be pinned by 40-hex commit SHA, not a
	// mutable tag — Scorecard's own Pinned-Dependencies check
	// downgrades the score otherwise. The equivalent semver tag
	// travels in a trailing comment for human readability.
	assert.Regexp(t, `ossf/scorecard-action@[0-9a-f]{40}`, s,
		"ossf/scorecard-action must be pinned by full 40-hex commit SHA")

	// publish_results: true is what posts the score to scorecard.dev
	// so the README badge stays live. Disabling it silently breaks
	// the public viewer.
	assert.Contains(t, s, "publish_results: true",
		"scorecard.yml must publish results to scorecard.dev")

	// Mirror ci.yml: bot pushes that only touch signatures or the
	// generated contributors list must not retrigger the scan.
	// Regex form tolerates quoted, single-quoted, or bare-scalar YAML.
	assert.Regexp(t, `(?s)paths-ignore:.*signatures/\*\*`, s,
		"scorecard.yml must paths-ignore signatures/**")
	assert.Regexp(t, `(?s)paths-ignore:.*CONTRIBUTORS\.md`, s,
		"scorecard.yml must paths-ignore CONTRIBUTORS.md")
}

// TestGovernance_WorkflowsLeastPrivilegeBaseline asserts that every
// workflow under .github/workflows/ declares a workflow-level
// `permissions:` block containing exactly `contents: read`. Per-job
// blocks may elevate further (GitHub replaces, not merges, when a job
// overrides); this assertion only pins the workflow-level baseline so
// any future job added without its own block inherits the least-
// privilege default.
//
// The list of workflows is pinned here rather than discovered from
// disk so adding a new workflow without a baseline is a forced test
// failure rather than a silent omission. A glob cross-check below
// catches the inverse mistake — adding a workflow file but forgetting
// to register it in this list.
func TestGovernance_WorkflowsLeastPrivilegeBaseline(t *testing.T) {
	t.Parallel()
	pinned := []string{
		".github/workflows/ci.yml",
		".github/workflows/cla.yml",
		".github/workflows/contributors.yml",
		".github/workflows/dependabot-automerge.yml",
		".github/workflows/release-announcement.yml",
		".github/workflows/release.yml",
		".github/workflows/scorecard.yml",
	}

	// Cross-check: every workflow on disk must be in the pinned list.
	// Adding a new workflow file without registering it here would
	// otherwise let the new workflow ship without a least-privilege
	// audit.
	onDisk, err := filepath.Glob(".github/workflows/*.yml")
	require.NoError(t, err, "filepath.Glob must succeed")
	require.ElementsMatch(t, pinned, onDisk,
		"every .github/workflows/*.yml file must be registered in this test's pinned list")

	for _, path := range pinned {
		body, err := os.ReadFile(path)
		require.NoErrorf(t, err, "%s must exist", path)

		// String-form assertion: `contents: read` appears at the top
		// level. The regex anchors `permissions:` at column zero so it
		// cannot accidentally match a job-scoped block (which is always
		// indented), and tolerates intervening YAML comment lines.
		s := string(body)
		assert.Regexpf(t,
			`(?m)^permissions:\s*(?:\n[ \t]+#[^\n]*)*\n[ \t]+contents:\s*read\b`,
			s,
			"%s must declare workflow-level `permissions: contents: read`", path)

		// Structural assertion: the workflow-level `permissions:`
		// mapping contains exactly one key (`contents: read`). Any
		// other top-level scope must move to a per-job block. This
		// closes the loophole where adding `pull-requests: write` at
		// workflow level alongside `contents: read` would still
		// satisfy the string regex.
		var doc map[string]any
		require.NoErrorf(t, yaml.Unmarshal(body, &doc), "%s must be valid YAML", path)
		perms, ok := doc["permissions"].(map[string]any)
		require.Truef(t, ok, "%s must declare a workflow-level `permissions:` mapping", path)
		assert.Lenf(t, perms, 1,
			"%s workflow-level `permissions:` must contain exactly one key (`contents: read`); add elevated scopes per-job instead", path)
		cv, ok := perms["contents"].(string)
		require.Truef(t, ok,
			"%s workflow-level `permissions:` must contain a string `contents` key", path)
		assert.Equalf(t, "read", cv,
			"%s workflow-level `permissions.contents` must be `read`", path)
	}
}

// TestGovernance_AllActionsSHAPinned asserts that every `uses:` line
// in every workflow under .github/workflows/ pins its action by a
// full 40-hex commit SHA with a trailing `# vX.Y.Z` comment. Pinning
// by mutable tag would let a compromised upstream retag silently
// land malicious action code in CI/release runs — the
// Pinned-Dependencies check in OpenSSF Scorecard scores this
// directly, and `.github/dependabot.yml` documents the same policy.
//
// The trailing comment is mandatory: it preserves human-readable
// version information so reviewers can tell at a glance what an
// action's tag was at pin time, and Dependabot keeps the SHA and
// the comment in sync on update.
func TestGovernance_AllActionsSHAPinned(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(".github/workflows/*.yml")
	require.NoError(t, err, "filepath.Glob must succeed")
	require.NotEmpty(t, files, "no workflow files found under .github/workflows/")

	// usesLine catches `uses:` at any indentation, optionally
	// preceded by a YAML list-item dash. The captured ref must match
	// `<owner>/<repo>(/<subpath>)?@<40-hex> # vX.Y.Z[...optional...]`
	// with no leeway on the SHA shape or the trailing comment.
	usesLine := regexp.MustCompile(`^\s*-?\s*uses:\s*(\S+)`)
	pinned := regexp.MustCompile(`^[\w./-]+@[0-9a-f]{40}$`)
	commentTrailer := regexp.MustCompile(`\s+#\s+v\d+\.\d+\.\d+`)

	for _, path := range files {
		body, err := os.ReadFile(path)
		require.NoErrorf(t, err, "read %s", path)

		scanner := bufio.NewScanner(bytes.NewReader(body))
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ref := m[1]
			assert.Truef(t, pinned.MatchString(ref),
				"%s:%d: `uses: %s` must be SHA-pinned (`<owner>/<repo>[/<subpath>]@<40-hex>`); tag form is forbidden",
				path, lineNo, ref)
			assert.Regexpf(t, commentTrailer, line,
				"%s:%d: `uses: %s` must carry a trailing `# vX.Y.Z` comment so reviewers and Dependabot can track the pinned version",
				path, lineNo, ref)
		}
		require.NoErrorf(t, scanner.Err(), "scan %s", path)
	}
}

// TestGovernance_ReleaseAttestations pins the SLSA/Sigstore build-
// provenance attestation flow on .github/workflows/release.yml.
// Required elements:
//
//   - actions/attest-build-provenance is referenced (any pin SHA).
//   - The goreleaser job declares `id-token: write` and
//     `attestations: write` (Sigstore needs both — OIDC for cert
//     issuance, attestations for upload).
//   - The attestation step gates on `inputs.dry_run != true` so a
//     dispatch with `dry_run: true` never invokes Sigstore.
//   - The step sets `continue-on-error: true` so a transient
//     Sigstore/Fulcio outage cannot block a tag from going out.
//
// Drift on any of these is a release-supply-chain regression and
// must surface here, not in production triage.
func TestGovernance_ReleaseAttestations(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/release.yml")
	require.NoError(t, err, ".github/workflows/release.yml must exist")

	var v any
	require.NoError(t, yaml.Unmarshal(body, &v), "release.yml must be valid YAML")

	s := string(body)

	assert.Regexp(t,
		regexp.MustCompile(`actions/attest-build-provenance@[0-9a-f]{40}`), s,
		"release.yml must reference SHA-pinned actions/attest-build-provenance")

	for _, scope := range []string{"id-token: write", "attestations: write"} {
		assert.Containsf(t, s, scope,
			"release.yml must declare %q on the GoReleaser job for Sigstore signing", scope)
	}

	// The attestation step MUST be gated on the dry_run input so a
	// validate-only dispatch never invokes Sigstore. Regex
	// tolerates either `!= true` or `== false` shapes but pins the
	// dry_run guard explicitly.
	assert.Regexp(t,
		regexp.MustCompile(`(?s)attest-build-provenance@[0-9a-f]+.*?if:\s*inputs\.dry_run\s*!=\s*true|(?s)if:\s*inputs\.dry_run\s*!=\s*true.*?attest-build-provenance@`), s,
		"attest-build-provenance step must gate on inputs.dry_run != true")

	// continue-on-error keeps a Sigstore outage from blocking a tag.
	assert.Regexp(t,
		regexp.MustCompile(`(?s)attest-build-provenance@[0-9a-f]+.*?continue-on-error:\s*true`), s,
		"attest-build-provenance step must set continue-on-error: true so Sigstore outages don't block a release")

	// SECURITY.md must document the consumer verification path so a
	// downstream developer can validate a downloaded artefact without
	// reading the workflow. The section name is pinned because
	// SECURITY.md is the first place security-minded consumers look.
	security, err := os.ReadFile("SECURITY.md")
	require.NoError(t, err, "SECURITY.md must exist")
	assert.Contains(t, string(security), "## Verifying a release",
		"SECURITY.md must document the gh attestation verify path under '## Verifying a release'")
	assert.Contains(t, string(security), "gh attestation verify",
		"SECURITY.md must include the gh attestation verify command")
}

// TestGovernance_ReleaseAnnouncementWorkflow pins the contract on
// .github/workflows/release-announcement.yml (#51, dispatch path
// added in #106). The workflow must trigger on `release: published`
// AND `workflow_dispatch` (the latter is the path the release
// workflow uses because GITHUB_TOKEN does not propagate release
// events to downstream workflows), skip prereleases and drafts on
// the release event path, declare `discussions: write` and
// `contents: read`, reference the Announcements category id, and
// read the footer template from
// .github/DISCUSSION_ANNOUNCEMENT_FOOTER.md.
func TestGovernance_ReleaseAnnouncementWorkflow(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/release-announcement.yml")
	require.NoError(t, err, ".github/workflows/release-announcement.yml must exist")
	var v any
	require.NoError(t, yaml.Unmarshal(body, &v), "release-announcement.yml must be valid YAML")
	s := string(body)

	assert.Regexp(t, regexp.MustCompile(`(?s)on:\s*\n\s*release:\s*\n\s*types:\s*\[\s*published\s*\]`), s,
		"workflow must trigger on release: { types: [published] }")
	assert.Regexp(t, regexp.MustCompile(`(?s)workflow_dispatch:\s*\n\s*inputs:\s*\n\s*tag:`), s,
		"workflow must also accept workflow_dispatch with a required `tag` input (#106)")
	assert.Contains(t, s, "github.event.release.prerelease == false",
		"workflow must skip prereleases on the release event path")
	assert.Contains(t, s, "github.event.release.draft == false",
		"workflow must skip drafts on the release event path")
	assert.Contains(t, s, "github.event_name == 'workflow_dispatch'",
		"workflow must branch body construction on event name to support dispatch (#106)")
	assert.Contains(t, s, "discussions: write",
		"workflow must declare discussions: write permission")
	assert.Contains(t, s, "contents: read",
		"workflow must declare contents: read permission")
	assert.Contains(t, s, "DIC_kwDOSFydIc4C7L1u",
		"workflow must reference the Announcements category id")
	assert.Contains(t, s, ".github/DISCUSSION_ANNOUNCEMENT_FOOTER.md",
		"workflow must read the footer template")
	assert.Contains(t, s, "createDiscussion",
		"workflow must call the createDiscussion GraphQL mutation")

	footer, err := os.ReadFile(".github/DISCUSSION_ANNOUNCEMENT_FOOTER.md")
	require.NoError(t, err, ".github/DISCUSSION_ANNOUNCEMENT_FOOTER.md must exist")
	fs := string(footer)
	assert.Contains(t, fs, "go get github.com/axonops/mask@<tag>",
		"footer must contain the version-pinned install command with <tag> placeholder")
	assert.Contains(t, fs, "pkg.go.dev/github.com/axonops/mask@<tag>",
		"footer must contain the version-pinned pkg.go.dev link with <tag> placeholder")
	assert.NotContains(t, fs, "@latest",
		"footer must not embed floating @latest links — announcements are version-specific")

	for _, fx := range []string{
		".github/test-fixtures/release-payload-stable.json",
		".github/test-fixtures/release-payload-prerelease.json",
		".github/test-fixtures/release-payload-draft.json",
	} {
		_, err := os.Stat(fx)
		assert.NoErrorf(t, err, "test fixture %s must exist", fx)
	}
}

// TestGovernance_ReleaseWorkflowDispatchesAnnouncement pins that the
// release workflow has a final job that explicitly dispatches the
// release-announcement workflow. GitHub does not propagate
// release-published events to downstream workflows when the release
// is created under GITHUB_TOKEN; the dispatch is the workaround.
// See #106.
func TestGovernance_ReleaseWorkflowDispatchesAnnouncement(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(".github/workflows/release.yml")
	require.NoError(t, err, ".github/workflows/release.yml must exist")
	s := string(body)

	assert.Contains(t, s, "gh workflow run release-announcement.yml",
		"release.yml must dispatch release-announcement.yml as a final step (#106)")
	assert.Contains(t, s, "-f tag=",
		"dispatch must pass the release tag to the announcement workflow")
	assert.Regexp(t, regexp.MustCompile(`(?s)announce:\s*\n\s*name:\s*Dispatch release announcement`), s,
		"release.yml must contain an `announce` job named `Dispatch release announcement`")
	assert.Regexp(t, regexp.MustCompile(`(?s)announce:.*?needs:\s*goreleaser`), s,
		"announce job must depend on the goreleaser job so it only runs after the release is published")
	assert.Regexp(t, regexp.MustCompile(`(?s)announce:.*?if:\s*inputs\.dry_run != true`), s,
		"announce job must skip on dry_run dispatches")
	assert.Regexp(t, regexp.MustCompile(`(?s)announce:.*?actions:\s*write`), s,
		"announce job must declare actions: write to invoke workflow_dispatch")
}
