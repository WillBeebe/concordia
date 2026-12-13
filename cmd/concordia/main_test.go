package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/concordia"
)

func TestDemoCommandLegatusContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited with %d, stderr=%q, stdout=%q", code, stderr.String(), stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on demo success, got %q", stderr.String())
	}

	// Verify stdout contains strictly ONE JSON object (no extra lines/tokens).
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var report struct {
		Schema  string `json:"schema"`
		Project string `json:"project"`
		Status  string `json:"status"`
		Summary string `json:"summary"`
		Result  struct {
			StudyID                 string     `json:"study_id"`
			DefinitionDigest        string     `json:"definition_digest"`
			LabCount                int        `json:"lab_count"`
			TotalCount              int64      `json:"total_count"`
			WeightedMean            float64    `json:"weighted_mean"`
			WeightedMeanDecimal     string     `json:"weighted_mean_decimal"`
			UnweightedMeanOfMeans   float64    `json:"unweighted_mean_of_means"`
			RawRowsShared           bool       `json:"raw_rows_shared"`
			DifferentialPrivacyUsed bool       `json:"differential_privacy_used"`
			VerifiedGuards          demoGuards `json:"verified_guards"`
		} `json:"result"`
	}
	if err := dec.Decode(&report); err != nil {
		t.Fatalf("decode demo stdout JSON: %v\nraw: %s", err, stdout.String())
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("demo stdout contained more than one JSON object: %v", err)
	}

	if report.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", report.Schema)
	}
	if report.Project != "concordia" {
		t.Fatalf("project = %q, want concordia", report.Project)
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q, want ok", report.Status)
	}
	if strings.TrimSpace(report.Summary) == "" {
		t.Fatalf("summary must be a non-empty human sentence")
	}
	if report.Result.LabCount != 3 || report.Result.TotalCount != 50 {
		t.Fatalf("unexpected cohort counts: labs=%d total=%d", report.Result.LabCount, report.Result.TotalCount)
	}
	if report.Result.WeightedMeanDecimal != "74" || report.Result.UnweightedMeanOfMeans != 110 {
		t.Fatalf("unexpected means: weighted=%q unweighted=%v", report.Result.WeightedMeanDecimal, report.Result.UnweightedMeanOfMeans)
	}
	if report.Result.RawRowsShared || report.Result.DifferentialPrivacyUsed {
		t.Fatalf("expected raw_rows_shared=false and differential_privacy_used=false")
	}
	g := report.Result.VerifiedGuards
	if !(g.DuplicateLabRejected && g.TamperedSummaryRejected && g.IncompatibleDefinitionRejected && g.OverflowRejected && g.TooSmallSampleRejected && g.TooFewLabsRejected) {
		t.Fatalf("expected all 6 verified guards true, got %+v", g)
	}
}

func TestEndToEndCLIFileWorkflowAndFailureExits(t *testing.T) {
	dir := t.TempDir()

	// 1. Write study definition JSON.
	studyPath := filepath.Join(dir, "study.json")
	study := concordia.StudyDefinition{
		Schema:           concordia.StudySchema,
		StudyID:          "cli-study-01",
		Title:            "CLI End-to-End Test",
		MetricName:       "latency",
		ValueColumn:      "ms",
		DecimalPlaces:    1,
		Unit:             "ms",
		MinSamplesPerLab: 3,
		MinLabs:          2,
	}
	if err := concordia.WriteJSONFile(studyPath, study, 0o644); err != nil {
		t.Fatalf("write study: %v", err)
	}

	// 2. Check study-digest CLI.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"study-digest", "--study", studyPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("study-digest failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "sha256:") {
		t.Fatalf("study-digest output missing sha256 digest: %s", stdout.String())
	}

	// 3. Keygen for two labs and build a separately pinned keyring file.
	labDefs := []struct {
		id  string
		csv string
	}{
		{
			id:  "lab-north",
			csv: "id,ms\np1,100.0\np2,110.0\np3,120.0\n", // n=3, sum=330.0, mean=110.0
		},
		{
			id:  "lab-south",
			csv: "id,ms\np1,10.0\np2,10.0\np3,10.0\np4,10.0\np5,10.0\np6,10.0\np7,10.0\n", // n=7, sum=70.0, mean=10.0
		},
	}

	keyring := concordia.Keyring{Schema: concordia.KeyringSchema}
	summaryPaths := make([]string, 0, len(labDefs))

	for _, ld := range labDefs {
		privPath := filepath.Join(dir, ld.id+".key.json")
		pubPath := filepath.Join(dir, ld.id+".pub.json")
		csvPath := filepath.Join(dir, ld.id+".csv")
		sumPath := filepath.Join(dir, ld.id+".summary.json")

		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"keygen", "--lab", ld.id, "--private-out", privPath, "--public-out", pubPath}, &stdout, &stderr); code != exitOK {
			t.Fatalf("keygen %s failed (%d): %s", ld.id, code, stderr.String())
		}

		var pinned concordia.PinnedLabKey
		if err := json.Unmarshal(stdout.Bytes(), &pinned); err != nil {
			t.Fatalf("parse keygen stdout: %v", err)
		}
		keyring.Labs = append(keyring.Labs, pinned)

		if err := os.WriteFile(csvPath, []byte(ld.csv), 0o600); err != nil {
			t.Fatalf("write csv: %v", err)
		}

		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"summarize", "--study", studyPath, "--csv", csvPath, "--key", privPath, "--out", sumPath}, &stdout, &stderr); code != exitOK {
			t.Fatalf("summarize %s failed (%d): %s", ld.id, code, stderr.String())
		}
		summaryPaths = append(summaryPaths, sumPath)
	}

	keyringPath := filepath.Join(dir, "keyring.json")
	if err := concordia.WriteJSONFile(keyringPath, keyring, 0o644); err != nil {
		t.Fatalf("write keyring: %v", err)
	}

	// 4. Verify individual summary via CLI.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-summary", "--study", studyPath, "--keyring", keyringPath, "--summary", summaryPaths[0]}, &stdout, &stderr); code != exitOK {
		t.Fatalf("verify-summary failed (%d): %s", code, stderr.String())
	}

	// 5. Aggregate real summary files:
	// n = 3 + 7 = 10, sum = 330.0 + 70.0 = 400.0 -> exact weighted mean = 40.0 (unweighted = 60.0).
	aggOutPath := filepath.Join(dir, "aggregate.json")
	stdout.Reset()
	stderr.Reset()
	aggArgs := append([]string{"aggregate", "--study", studyPath, "--keyring", keyringPath, "--out", aggOutPath}, summaryPaths...)
	if code := run(aggArgs, &stdout, &stderr); code != exitOK {
		t.Fatalf("aggregate failed (%d): %s", code, stderr.String())
	}

	rawAgg, err := os.ReadFile(aggOutPath)
	if err != nil {
		t.Fatalf("read aggregate output: %v", err)
	}
	var agg concordia.AggregateResult
	if err := json.Unmarshal(rawAgg, &agg); err != nil {
		t.Fatalf("unmarshal aggregate output: %v", err)
	}
	if agg.TotalCount != 10 || agg.WeightedMeanDecimal != "40" || agg.UnweightedMeanDecimal != "60" {
		t.Fatalf("unexpected CLI aggregate result: %+v", agg)
	}

	// 6. Failure exits: duplicate summary file rejected.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"aggregate", "--study", studyPath, "--keyring", keyringPath, summaryPaths[0], summaryPaths[0]}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for duplicate lab summary")
	}

	// 7. Failure exits: tampered summary file rejected.
	tamperedPath := filepath.Join(dir, "tampered.summary.json")
	tampered, err := concordia.LoadSummaryFile(summaryPaths[1])
	if err != nil {
		t.Fatalf("load summary: %v", err)
	}
	tampered.SumScaled += 10
	if err := concordia.WriteJSONFile(tamperedPath, tampered, 0o644); err != nil {
		t.Fatalf("write tampered summary: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"aggregate", "--study", studyPath, "--keyring", keyringPath, summaryPaths[0], tamperedPath}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for tampered summary")
	}

	// 8. Failure exits: too-small local CSV rejected by summarize.
	tinyCSV := filepath.Join(dir, "tiny.csv")
	if err := os.WriteFile(tinyCSV, []byte("id,ms\np1,10.0\n"), 0o600); err != nil {
		t.Fatalf("write tiny csv: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"summarize", "--study", studyPath, "--csv", tinyCSV, "--key", filepath.Join(dir, "lab-north.key.json")}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for too-small CSV")
	}

	// 9. Failure exits: --min-labs override higher than provided labs.
	stdout.Reset()
	stderr.Reset()
	if code := run(append([]string{"aggregate", "--study", studyPath, "--keyring", keyringPath, "--min-labs", "3"}, summaryPaths...), &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for --min-labs=3 with 2 labs")
	}

	// 10. Failure exits: unknown subcommand & missing flags.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"does-not-exist"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("expected exitUsage (%d) for unknown subcommand, got %d", exitUsage, code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"demo", "--bogus"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("expected exitUsage (%d) for unexpected demo flag, got %d", exitUsage, code)
	}
}

func TestKeygenExclusiveCreationSymlinkAndAliasProtection(t *testing.T) {
	dir := t.TempDir()

	// 1. Fresh keygen creates private key with exact 0600 permissions.
	freshPriv := filepath.Join(dir, "fresh.key.json")
	freshPub := filepath.Join(dir, "fresh.pub.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"keygen", "--lab", "lab-fresh", "--private-out", freshPriv, "--public-out", freshPub}, &stdout, &stderr); code != exitOK {
		t.Fatalf("fresh keygen failed (%d): %s", code, stderr.String())
	}
	st, err := os.Lstat(freshPriv)
	if err != nil {
		t.Fatalf("Lstat fresh private key: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("fresh private key mode = %04o, want 0600", st.Mode().Perm())
	}

	// 2. Pre-existing 0644 regular file at --private-out must be rejected without overwriting or changing mode.
	existing0644 := filepath.Join(dir, "preexisting.key.json")
	sentinel := "do-not-overwrite-0644\n"
	if err := os.WriteFile(existing0644, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("write preexisting file: %v", err)
	}
	if err := os.Chmod(existing0644, 0o644); err != nil {
		t.Fatalf("chmod preexisting file: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-dup", "--private-out", existing0644}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --private-out already exists")
	}
	got, err := os.ReadFile(existing0644)
	if err != nil || string(got) != sentinel {
		t.Fatalf("preexisting 0644 file was modified: got %q (%v)", string(got), err)
	}
	if st, err := os.Lstat(existing0644); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("preexisting 0644 file mode changed: got %04o (%v)", st.Mode().Perm(), err)
	}

	// 3. Symlink to existing 0644 file at --private-out must be rejected; target preserved.
	liveLink := filepath.Join(dir, "live-link.key.json")
	if err := os.Symlink(existing0644, liveLink); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-sym", "--private-out", liveLink}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --private-out is a symlink")
	}
	got, err = os.ReadFile(existing0644)
	if err != nil || string(got) != sentinel {
		t.Fatalf("symlink target was modified: got %q (%v)", string(got), err)
	}

	// 4. Dangling symlink at --private-out must be rejected; target must not be created.
	danglingTarget := filepath.Join(dir, "dangling-target.key.json")
	danglingLink := filepath.Join(dir, "dangling-link.key.json")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-dangling", "--private-out", danglingLink}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --private-out is a dangling symlink")
	}
	if _, err := os.Lstat(danglingTarget); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink target was unexpectedly created: err=%v", err)
	}

	// 5. Identical and directory-symlink-aliased --private-out / --public-out must be rejected with no files written.
	aliasPath := filepath.Join(dir, "same.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-alias", "--private-out", aliasPath, "--public-out", aliasPath}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --private-out and --public-out are identical")
	}
	if _, err := os.Lstat(aliasPath); !os.IsNotExist(err) {
		t.Fatalf("aliased path should not have been created: err=%v", err)
	}

	subReal := filepath.Join(dir, "real-sub")
	subLink := filepath.Join(dir, "link-sub")
	if err := os.Mkdir(subReal, 0o755); err != nil {
		t.Fatalf("mkdir real-sub: %v", err)
	}
	if err := os.Symlink(subReal, subLink); err != nil {
		t.Fatalf("symlink subLink: %v", err)
	}
	aliasPriv := filepath.Join(subReal, "aliased.json")
	aliasPub := filepath.Join(subLink, "aliased.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-dir-alias", "--private-out", aliasPriv, "--public-out", aliasPub}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --private-out and --public-out alias through symlinked dir")
	}
	if _, err := os.Lstat(aliasPriv); !os.IsNotExist(err) {
		t.Fatalf("dir-aliased private path should not have been created: err=%v", err)
	}

	// 6. Existing --public-out must fail before creating --private-out.
	newPriv := filepath.Join(dir, "uncreated.key.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--lab", "lab-pub-exists", "--private-out", newPriv, "--public-out", existing0644}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit when --public-out already exists")
	}
	if _, err := os.Lstat(newPriv); !os.IsNotExist(err) {
		t.Fatalf("--private-out should not be created when --public-out already exists: err=%v", err)
	}
}

func TestVerifySummaryCLIRefusesOmittedOrNullZeroFields(t *testing.T) {
	dir := t.TempDir()
	studyPath := filepath.Join(dir, "study.json")
	study := concordia.StudyDefinition{
		Schema:           concordia.StudySchema,
		StudyID:          "cli-zero-sum",
		MetricName:       "delta",
		ValueColumn:      "v",
		DecimalPlaces:    0,
		MinSamplesPerLab: 2,
		MinLabs:          1,
	}
	if err := concordia.WriteJSONFile(studyPath, study, 0o644); err != nil {
		t.Fatalf("write study: %v", err)
	}

	privPath := filepath.Join(dir, "lab.key.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"keygen", "--lab", "lab-zero", "--private-out", privPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr.String())
	}
	var pinned concordia.PinnedLabKey
	if err := json.Unmarshal(stdout.Bytes(), &pinned); err != nil {
		t.Fatalf("parse pinned key: %v", err)
	}
	keyringPath := filepath.Join(dir, "keyring.json")
	if err := concordia.WriteJSONFile(keyringPath, concordia.Keyring{
		Schema: concordia.KeyringSchema,
		Labs:   []concordia.PinnedLabKey{pinned},
	}, 0o644); err != nil {
		t.Fatalf("write keyring: %v", err)
	}

	csvPath := filepath.Join(dir, "local.csv")
	if err := os.WriteFile(csvPath, []byte("id,v\na,1\nb,-1\n"), 0o600); err != nil {
		t.Fatalf("write csv: %v", err)
	}
	sumPath := filepath.Join(dir, "summary.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"summarize", "--study", studyPath, "--csv", csvPath, "--key", privPath, "--out", sumPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("summarize failed (%d): %s", code, stderr.String())
	}

	// Valid control passes verify-summary.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-summary", "--study", studyPath, "--keyring", keyringPath, "--summary", sumPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("valid verify-summary failed (%d): %s", code, stderr.String())
	}

	origBytes, err := os.ReadFile(sumPath)
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"omit-sum", func(m map[string]any) { delete(m, "sum_scaled") }},
		{"null-sum", func(m map[string]any) { m["sum_scaled"] = nil }},
		{"omit-scale", func(m map[string]any) { delete(m, "decimal_places") }},
		{"null-scale", func(m map[string]any) { m["decimal_places"] = nil }},
	} {
		var m map[string]any
		if err := json.Unmarshal(origBytes, &m); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		tc.edit(m)
		badBytes, _ := json.MarshalIndent(m, "", "  ")
		badPath := filepath.Join(dir, tc.name+".json")
		if err := os.WriteFile(badPath, badBytes, 0o644); err != nil {
			t.Fatalf("write bad summary: %v", err)
		}
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"verify-summary", "--study", studyPath, "--keyring", keyringPath, "--summary", badPath}, &stdout, &stderr); code == exitOK {
			t.Fatalf("%s: expected verify-summary to fail, but exited 0", tc.name)
		}
	}
}
