package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/WillBeebe/concordia"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// AgentReport matches the Legatus agent-report/v1 stdout contract.
type AgentReport struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "demo":
		return cmdDemo(args[1:], stdout, stderr)
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "study-digest":
		return cmdStudyDigest(args[1:], stdout, stderr)
	case "summarize":
		return cmdSummarize(args[1:], stdout, stderr)
	case "verify-summary":
		return cmdVerifySummary(args[1:], stdout, stderr)
	case "aggregate":
		return cmdAggregate(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `concordia - federated experiment toolkit (signed local CSV summaries + pinned-key aggregation)

Usage:
  concordia demo
  concordia keygen --lab <id> --private-out <file> [--public-out <file>]
  concordia study-digest --study <study.json>
  concordia summarize --study <study.json> --csv <local.csv> --key <lab.key.json> [--out <summary.json>]
  concordia verify-summary --study <study.json> --keyring <keyring.json> --summary <summary.json> [--min-samples N]
  concordia aggregate --study <study.json> --keyring <keyring.json> [--min-labs N] [--min-samples N] [--out <result.json>] <summary1.json> <summary2.json> ...`)
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func writeCompactJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	labID := fs.String("lab", "", "Lab identifier (required)")
	privOut := fs.String("private-out", "", "Output path for Ed25519 private key JSON (required)")
	pubOut := fs.String("public-out", "", "Optional output path for pinned public key JSON")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *labID == "" || *privOut == "" {
		fmt.Fprintln(stderr, "keygen requires --lab and --private-out")
		return exitUsage
	}

	if *pubOut != "" {
		alias, err := concordia.PathsAlias(*privOut, *pubOut)
		if err != nil {
			fmt.Fprintf(stderr, "validate output paths: %v\n", err)
			return exitError
		}
		if alias {
			fmt.Fprintln(stderr, "keygen failed: --private-out and --public-out must not refer to the same path")
			return exitError
		}
		if err := concordia.CheckExclusiveOutputPath(*pubOut); err != nil {
			fmt.Fprintf(stderr, "validate public key output: %v\n", err)
			return exitError
		}
	}
	if err := concordia.CheckExclusiveOutputPath(*privOut); err != nil {
		fmt.Fprintf(stderr, "validate private key output: %v\n", err)
		return exitError
	}

	privFile, pinned, err := concordia.GenerateLabKey(*labID)
	if err != nil {
		fmt.Fprintf(stderr, "keygen failed: %v\n", err)
		return exitError
	}
	if err := concordia.WriteJSONFileExclusive(*privOut, privFile, 0o600); err != nil {
		fmt.Fprintf(stderr, "write private key: %v\n", err)
		return exitError
	}
	if *pubOut != "" {
		if err := concordia.WriteJSONFileExclusive(*pubOut, pinned, 0o644); err != nil {
			_ = os.Remove(*privOut)
			fmt.Fprintf(stderr, "write public key: %v\n", err)
			return exitError
		}
	}
	if err := writeJSON(stdout, pinned); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func cmdStudyDigest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("study-digest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	studyPath := fs.String("study", "", "Path to study definition JSON (required)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *studyPath == "" {
		fmt.Fprintln(stderr, "study-digest requires --study")
		return exitUsage
	}

	study, err := concordia.LoadStudyFile(*studyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load study: %v\n", err)
		return exitError
	}
	digest, err := study.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "compute digest: %v\n", err)
		return exitError
	}
	out := struct {
		StudyID          string `json:"study_id"`
		MetricName       string `json:"metric_name"`
		DefinitionDigest string `json:"definition_digest"`
	}{
		StudyID:          study.StudyID,
		MetricName:       study.MetricName,
		DefinitionDigest: digest,
	}
	if err := writeJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func cmdSummarize(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("summarize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	studyPath := fs.String("study", "", "Path to study definition JSON (required)")
	csvPath := fs.String("csv", "", "Path to local input CSV file (required)")
	keyPath := fs.String("key", "", "Path to lab Ed25519 private key JSON (required)")
	labOverride := fs.String("lab", "", "Optional lab ID assertion (must match private key lab_id)")
	outPath := fs.String("out", "", "Optional output path for signed LabSummary JSON (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *studyPath == "" || *csvPath == "" || *keyPath == "" {
		fmt.Fprintln(stderr, "summarize requires --study, --csv, and --key")
		return exitUsage
	}
	if *outPath != "" {
		for _, inPath := range []string{*studyPath, *csvPath, *keyPath} {
			alias, err := concordia.PathsAlias(*outPath, inPath)
			if err != nil {
				fmt.Fprintf(stderr, "validate output path: %v\n", err)
				return exitError
			}
			if alias {
				fmt.Fprintf(stderr, "summarize failed: --out %q must not alias input path %q\n", *outPath, inPath)
				return exitError
			}
		}
	}

	study, err := concordia.LoadStudyFile(*studyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load study: %v\n", err)
		return exitError
	}
	keyFile, priv, err := concordia.LoadPrivateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load private key: %v\n", err)
		return exitError
	}
	if *labOverride != "" && *labOverride != keyFile.LabID {
		fmt.Fprintf(stderr, "lab ID mismatch: --lab %q does not match key file lab_id %q\n", *labOverride, keyFile.LabID)
		return exitError
	}

	summary, err := concordia.SummarizeCSVFile(*csvPath, study, keyFile.LabID, priv, concordia.SummarizeOptions{})
	if err != nil {
		fmt.Fprintf(stderr, "summarize failed: %v\n", err)
		return exitError
	}

	if *outPath != "" {
		if err := concordia.WriteJSONFile(*outPath, summary, 0o644); err != nil {
			fmt.Fprintf(stderr, "write summary: %v\n", err)
			return exitError
		}
		return exitOK
	}
	if err := writeJSON(stdout, summary); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func cmdVerifySummary(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-summary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	studyPath := fs.String("study", "", "Path to study definition JSON (required)")
	keyringPath := fs.String("keyring", "", "Path to pinned keyring JSON (required)")
	summaryPath := fs.String("summary", "", "Path to signed LabSummary JSON (required)")
	minSamples := fs.Int64("min-samples", 0, "Optional minimum sample count floor")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *studyPath == "" || *keyringPath == "" || *summaryPath == "" {
		fmt.Fprintln(stderr, "verify-summary requires --study, --keyring, and --summary")
		return exitUsage
	}
	if *minSamples < 0 {
		fmt.Fprintln(stderr, "--min-samples cannot be negative")
		return exitUsage
	}

	study, err := concordia.LoadStudyFile(*studyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load study: %v\n", err)
		return exitError
	}
	keyring, err := concordia.LoadKeyringFile(*keyringPath)
	if err != nil {
		fmt.Fprintf(stderr, "load keyring: %v\n", err)
		return exitError
	}
	summary, err := concordia.LoadSummaryFile(*summaryPath)
	if err != nil {
		fmt.Fprintf(stderr, "load summary: %v\n", err)
		return exitError
	}
	if err := concordia.VerifySummary(study, keyring, summary, *minSamples); err != nil {
		fmt.Fprintf(stderr, "verify-summary failed: %v\n", err)
		return exitError
	}
	out := struct {
		Verified         bool   `json:"verified"`
		LabID            string `json:"lab_id"`
		StudyID          string `json:"study_id"`
		DefinitionDigest string `json:"definition_digest"`
		Count            int64  `json:"count"`
		SumScaled        int64  `json:"sum_scaled"`
	}{
		Verified:         true,
		LabID:            summary.LabID,
		StudyID:          summary.StudyID,
		DefinitionDigest: summary.DefinitionDigest,
		Count:            summary.Count,
		SumScaled:        summary.SumScaled,
	}
	if err := writeJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func cmdAggregate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aggregate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	studyPath := fs.String("study", "", "Path to study definition JSON (required)")
	keyringPath := fs.String("keyring", "", "Path to separately pinned keyring JSON (required)")
	minLabs := fs.Int("min-labs", 0, "Optional minimum participating lab count floor")
	minSamples := fs.Int64("min-samples", 0, "Optional minimum sample count per lab floor")
	outPath := fs.String("out", "", "Optional output path for AggregateResult JSON (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	summaryPaths := fs.Args()
	if *studyPath == "" || *keyringPath == "" || len(summaryPaths) == 0 {
		fmt.Fprintln(stderr, "aggregate requires --study, --keyring, and at least one summary file")
		return exitUsage
	}
	if *minLabs < 0 || *minSamples < 0 {
		fmt.Fprintln(stderr, "--min-labs and --min-samples cannot be negative")
		return exitUsage
	}
	if *outPath != "" {
		inPaths := append([]string{*studyPath, *keyringPath}, summaryPaths...)
		for _, inPath := range inPaths {
			alias, err := concordia.PathsAlias(*outPath, inPath)
			if err != nil {
				fmt.Fprintf(stderr, "validate output path: %v\n", err)
				return exitError
			}
			if alias {
				fmt.Fprintf(stderr, "aggregate failed: --out %q must not alias input path %q\n", *outPath, inPath)
				return exitError
			}
		}
	}

	study, err := concordia.LoadStudyFile(*studyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load study: %v\n", err)
		return exitError
	}
	keyring, err := concordia.LoadKeyringFile(*keyringPath)
	if err != nil {
		fmt.Fprintf(stderr, "load keyring: %v\n", err)
		return exitError
	}

	summaries := make([]concordia.LabSummary, 0, len(summaryPaths))
	for _, path := range summaryPaths {
		s, err := concordia.LoadSummaryFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "load summary %s: %v\n", path, err)
			return exitError
		}
		summaries = append(summaries, s)
	}

	result, err := concordia.Aggregate(study, keyring, summaries, concordia.AggregateOptions{
		MinLabs:          *minLabs,
		MinSamplesPerLab: *minSamples,
	})
	if err != nil {
		fmt.Fprintf(stderr, "aggregate failed: %v\n", err)
		return exitError
	}

	if *outPath != "" {
		if err := concordia.WriteJSONFile(*outPath, result, 0o644); err != nil {
			fmt.Fprintf(stderr, "write aggregate result: %v\n", err)
			return exitError
		}
		return exitOK
	}
	if err := writeJSON(stdout, result); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return exitError
	}
	return exitOK
}

type demoGuards struct {
	DuplicateLabRejected           bool `json:"duplicate_lab_rejected"`
	TamperedSummaryRejected        bool `json:"tampered_summary_rejected"`
	IncompatibleDefinitionRejected bool `json:"incompatible_definition_rejected"`
	OverflowRejected               bool `json:"overflow_rejected"`
	TooSmallSampleRejected         bool `json:"too_small_sample_rejected"`
	TooFewLabsRejected             bool `json:"too_few_labs_rejected"`
}

type demoResult struct {
	StudyID                      string                      `json:"study_id"`
	MetricName                   string                      `json:"metric_name"`
	Unit                         string                      `json:"unit"`
	DefinitionDigest             string                      `json:"definition_digest"`
	MeanDecimalPlaces            int                         `json:"mean_decimal_places"`
	LabCount                     int                         `json:"lab_count"`
	TotalCount                   int64                       `json:"total_count"`
	TotalSumDecimal              string                      `json:"total_sum_decimal"`
	WeightedMean                 float64                     `json:"weighted_mean"`
	WeightedMeanDecimal          string                      `json:"weighted_mean_decimal"`
	WeightedMeanDecimalRounded   bool                        `json:"weighted_mean_decimal_rounded"`
	WeightedMeanExactRatio       string                      `json:"weighted_mean_exact_ratio"`
	UnweightedMeanOfMeans        float64                     `json:"unweighted_mean_of_means"`
	UnweightedMeanDecimal        string                      `json:"unweighted_mean_decimal"`
	UnweightedMeanDecimalRounded bool                        `json:"unweighted_mean_decimal_rounded"`
	UnweightedMeanExactRatio     string                      `json:"unweighted_mean_exact_ratio"`
	RawRowsShared                bool                        `json:"raw_rows_shared"`
	DifferentialPrivacyUsed      bool                        `json:"differential_privacy_used"`
	DisclosureNotice             string                      `json:"disclosure_notice"`
	Labs                         []concordia.LabContribution `json:"labs"`
	VerifiedGuards               demoGuards                  `json:"verified_guards"`
}

func cmdDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "demo does not accept positional arguments")
		return exitUsage
	}

	report, err := runDemoScenario()
	if err != nil {
		errReport := AgentReport{
			Schema:  "agent-report/v1",
			Project: "concordia",
			Status:  "error",
			Summary: fmt.Sprintf("Concordia offline demo failed: %v", err),
			Result:  map[string]any{"error": err.Error()},
		}
		_ = writeCompactJSONLine(stdout, errReport)
		return exitError
	}

	if err := writeCompactJSONLine(stdout, report); err != nil {
		fmt.Fprintf(stderr, "write demo report: %v\n", err)
		return exitError
	}
	return exitOK
}

func runDemoScenario() (AgentReport, error) {
	fixedClock := func() time.Time {
		return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	}

	study := concordia.StudyDefinition{
		Schema:           concordia.StudySchema,
		StudyID:          "study-federated-latency-2026",
		Title:            "Cross-Lab Inference Latency Benchmark",
		MetricName:       "inference_latency",
		ValueColumn:      "latency_ms",
		DecimalPlaces:    2,
		Unit:             "ms",
		MinSamplesPerLab: 5,
		MinLabs:          3,
	}

	// Unequal cohort sizes where naive unweighted averaging is severely biased:
	//   lab-alpha:  n=5,  mean=200.00 ms -> sum=1000.00 ms
	//   lab-beta:   n=15, mean=80.00 ms  -> sum=1200.00 ms
	//   lab-gamma:  n=30, mean=50.00 ms  -> sum=1500.00 ms
	// True count-weighted federated mean = 3700.00 / 50 = 74.00 ms.
	// Unweighted mean of lab means       = (200 + 80 + 50) / 3 = 110.00 ms.
	labCSVs := []struct {
		labID string
		csv   string
	}{
		{
			labID: "lab-alpha",
			csv:   buildDemoCSV("alpha", []string{"190.00", "195.00", "200.00", "205.00", "210.00"}),
		},
		{
			labID: "lab-beta",
			csv: buildDemoCSV("beta", []string{
				"72.50", "74.00", "75.50", "77.00", "78.50",
				"79.00", "80.00", "80.00", "80.00", "81.00",
				"81.50", "83.00", "84.50", "86.00", "87.50",
			}),
		},
		{
			labID: "lab-gamma",
			csv: buildDemoCSV("gamma", []string{
				"42.00", "43.00", "44.00", "45.00", "46.00",
				"47.00", "48.00", "49.00", "49.50", "49.50",
				"50.00", "50.00", "50.00", "50.00", "50.00",
				"50.00", "50.00", "50.00", "50.00", "50.00",
				"50.50", "50.50", "51.00", "52.00", "53.00",
				"54.00", "55.00", "56.00", "57.00", "58.00",
			}),
		},
	}

	keyring := concordia.Keyring{
		Schema: concordia.KeyringSchema,
		Labs:   make([]concordia.PinnedLabKey, 0, len(labCSVs)),
	}
	privKeys := make(map[string]ed25519.PrivateKey, len(labCSVs))
	summaries := make([]concordia.LabSummary, 0, len(labCSVs))

	for _, lab := range labCSVs {
		privFile, pinned, err := concordia.GenerateLabKey(lab.labID)
		if err != nil {
			return AgentReport{}, err
		}
		priv, err := privFile.ParsePrivateKey()
		if err != nil {
			return AgentReport{}, err
		}
		privKeys[lab.labID] = priv
		keyring.Labs = append(keyring.Labs, pinned)

		summary, err := concordia.SummarizeCSV(strings.NewReader(lab.csv), study, lab.labID, priv, concordia.SummarizeOptions{
			Now: fixedClock,
		})
		if err != nil {
			return AgentReport{}, fmt.Errorf("summarize %s: %w", lab.labID, err)
		}
		// Verify no raw patient/subject identifiers leak into serialized summary bytes.
		rawJSON, err := json.Marshal(summary)
		if err != nil {
			return AgentReport{}, err
		}
		if bytes.Contains(rawJSON, []byte("subject-")) {
			return AgentReport{}, errors.New("raw row identifier leaked into summary")
		}
		summaries = append(summaries, summary)
	}

	agg, err := concordia.Aggregate(study, keyring, summaries, concordia.AggregateOptions{})
	if err != nil {
		return AgentReport{}, fmt.Errorf("aggregate valid summaries: %w", err)
	}
	if agg.WeightedMeanDecimal != "74" || agg.TotalCount != 50 {
		return AgentReport{}, fmt.Errorf("unexpected weighted result: mean=%s count=%d", agg.WeightedMeanDecimal, agg.TotalCount)
	}

	// Verify all required negative guards offline using real library calls.
	var guards demoGuards

	// 1. Duplicate lab rejected.
	_, err = concordia.Aggregate(study, keyring, []concordia.LabSummary{summaries[0], summaries[0], summaries[1]}, concordia.AggregateOptions{})
	guards.DuplicateLabRejected = errors.Is(err, concordia.ErrDuplicateLab)

	// 2. Tampered summary rejected.
	tampered := summaries[1]
	tampered.SumScaled += 100
	_, err = concordia.Aggregate(study, keyring, []concordia.LabSummary{summaries[0], tampered, summaries[2]}, concordia.AggregateOptions{})
	guards.TamperedSummaryRejected = errors.Is(err, concordia.ErrInvalidSignature)

	// 3. Incompatible metric definition rejected.
	otherStudy := study
	otherStudy.MetricName = "memory_usage"
	otherSummary, err := concordia.SummarizeCSV(strings.NewReader(labCSVs[2].csv), otherStudy, "lab-gamma", privKeys["lab-gamma"], concordia.SummarizeOptions{
		Now: fixedClock,
	})
	if err != nil {
		return AgentReport{}, err
	}
	_, err = concordia.Aggregate(study, keyring, []concordia.LabSummary{summaries[0], summaries[1], otherSummary}, concordia.AggregateOptions{})
	guards.IncompatibleDefinitionRejected = errors.Is(err, concordia.ErrIncompatibleDefinition)

	// 4. Integer overflow rejected during aggregation.
	overflowSummary := summaries[0]
	overflowSummary.SumScaled = math.MaxInt64
	if err := overflowSummary.Sign(privKeys["lab-alpha"]); err != nil {
		return AgentReport{}, err
	}
	_, err = concordia.Aggregate(study, keyring, []concordia.LabSummary{overflowSummary, summaries[1], summaries[2]}, concordia.AggregateOptions{})
	guards.OverflowRejected = errors.Is(err, concordia.ErrOverflow)

	// 5. Too-small local sample rejected.
	smallCSV := buildDemoCSV("tiny", []string{"50.00", "51.00"})
	_, err = concordia.SummarizeCSV(strings.NewReader(smallCSV), study, "lab-alpha", privKeys["lab-alpha"], concordia.SummarizeOptions{
		Now: fixedClock,
	})
	guards.TooSmallSampleRejected = errors.Is(err, concordia.ErrSampleTooSmall)

	// 6. Too-few labs rejected.
	_, err = concordia.Aggregate(study, keyring, summaries[:2], concordia.AggregateOptions{})
	guards.TooFewLabsRejected = errors.Is(err, concordia.ErrTooFewLabs)

	if !(guards.DuplicateLabRejected &&
		guards.TamperedSummaryRejected &&
		guards.IncompatibleDefinitionRejected &&
		guards.OverflowRejected &&
		guards.TooSmallSampleRejected &&
		guards.TooFewLabsRejected) {
		return AgentReport{}, errors.New("one or more integrity guards failed in offline demo")
	}

	return AgentReport{
		Schema:  "agent-report/v1",
		Project: "concordia",
		Status:  "ok",
		Summary: fmt.Sprintf("Aggregated 3 signed lab summaries across unequal cohorts (n=%d): exact weighted mean %s %s vs naive unweighted mean %s %s; all 6 integrity guards passed.",
			agg.TotalCount, agg.WeightedMeanDecimal, agg.Unit, agg.UnweightedMeanDecimal, agg.Unit),
		Result: demoResult{
			StudyID:                      agg.StudyID,
			MetricName:                   agg.MetricName,
			Unit:                         agg.Unit,
			DefinitionDigest:             agg.DefinitionDigest,
			MeanDecimalPlaces:            agg.MeanDecimalPlaces,
			LabCount:                     agg.LabCount,
			TotalCount:                   agg.TotalCount,
			TotalSumDecimal:              agg.TotalSumDecimal,
			WeightedMean:                 agg.WeightedMean,
			WeightedMeanDecimal:          agg.WeightedMeanDecimal,
			WeightedMeanDecimalRounded:   agg.WeightedMeanDecimalRounded,
			WeightedMeanExactRatio:       agg.WeightedMeanExactRatio,
			UnweightedMeanOfMeans:        agg.UnweightedMeanOfMeans,
			UnweightedMeanDecimal:        agg.UnweightedMeanDecimal,
			UnweightedMeanDecimalRounded: agg.UnweightedMeanDecimalRounded,
			UnweightedMeanExactRatio:     agg.UnweightedMeanExactRatio,
			RawRowsShared:                false,
			DifferentialPrivacyUsed:      agg.DifferentialPrivacyUsed,
			DisclosureNotice:             agg.DisclosureNotice,
			Labs:                         agg.Labs,
			VerifiedGuards:               guards,
		},
	}, nil
}

func buildDemoCSV(prefix string, values []string) string {
	var b strings.Builder
	b.WriteString("subject_id,latency_ms\n")
	for i, v := range values {
		fmt.Fprintf(&b, "subject-%s-%03d,%s\n", prefix, i+1, v)
	}
	return b.String()
}
