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
