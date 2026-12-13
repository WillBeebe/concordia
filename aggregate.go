package concordia

import (
	"fmt"
	"math/big"
	"sort"
)

// AggregateOptions configures aggregator-side policy overrides.
// Effective thresholds are max(study threshold, option threshold).
type AggregateOptions struct {
	MinLabs          int
	MinSamplesPerLab int64
}

// LabContribution records the verified aggregate contribution of one lab.
type LabContribution struct {
	LabID              string  `json:"lab_id"`
	KeyID              string  `json:"key_id"`
	Count              int64   `json:"count"`
	SumScaled          int64   `json:"sum_scaled"`
	SumDecimal         string  `json:"sum_decimal"`
	Mean               float64 `json:"mean"`
	MeanDecimal        string  `json:"mean_decimal"`
	MeanDecimalRounded bool    `json:"mean_decimal_rounded"`
	MeanExactRatio     string  `json:"mean_exact_ratio"`
	WeightShare        float64 `json:"weight_share"`
}

// AggregateResult is the verified federated result computed across participating labs.
// Display *_decimal mean strings are rounded to MeanDecimalPlaces (6); the
// corresponding *_exact_ratio fields carry exact reduced rational fractions.
type AggregateResult struct {
	Schema                       string            `json:"schema"`
	StudyID                      string            `json:"study_id"`
	MetricName                   string            `json:"metric_name"`
	Unit                         string            `json:"unit,omitempty"`
	DefinitionDigest             string            `json:"definition_digest"`
	DecimalPlaces                int               `json:"decimal_places"`
	MeanDecimalPlaces            int               `json:"mean_decimal_places"`
	LabCount                     int               `json:"lab_count"`
	MinLabsRequired              int               `json:"min_labs_required"`
	MinSamplesPerLab             int64             `json:"min_samples_per_lab"`
	TotalCount                   int64             `json:"total_count"`
	TotalSumScaled               int64             `json:"total_sum_scaled"`
	TotalSumDecimal              string            `json:"total_sum_decimal"`
	WeightedMean                 float64           `json:"weighted_mean"`
	WeightedMeanDecimal          string            `json:"weighted_mean_decimal"`
	WeightedMeanDecimalRounded   bool              `json:"weighted_mean_decimal_rounded"`
	WeightedMeanExactRatio       string            `json:"weighted_mean_exact_ratio"`
	UnweightedMeanOfMeans        float64           `json:"unweighted_mean_of_means"`
	UnweightedMeanDecimal        string            `json:"unweighted_mean_decimal"`
	UnweightedMeanDecimalRounded bool              `json:"unweighted_mean_decimal_rounded"`
	UnweightedMeanExactRatio     string            `json:"unweighted_mean_exact_ratio"`
	Labs                         []LabContribution `json:"labs"`
	DifferentialPrivacyUsed      bool              `json:"differential_privacy_used"`
	DisclosureNotice             string            `json:"disclosure_notice"`
}

// VerifySummary validates a single LabSummary against a StudyDefinition and
// separately pinned Keyring without aggregating across multiple labs.
func VerifySummary(study StudyDefinition, keyring Keyring, summary LabSummary, minSamplesOverride int64) error {
	expectedDigest, err := study.Digest()
	if err != nil {
		return err
	}
	pubKeys, err := keyring.ValidateAndMap()
	if err != nil {
		return err
	}
	effectiveMinSamples := study.MinSamplesPerLab
	if minSamplesOverride > effectiveMinSamples {
		effectiveMinSamples = minSamplesOverride
	}
	return verifyOneSummary(study, expectedDigest, pubKeys, summary, effectiveMinSamples)
}

func verifyOneSummary(study StudyDefinition, expectedDigest string, pubKeys map[string]ed25519PublicKey, summary LabSummary, effectiveMinSamples int64) error {
	if summary.Schema != SummarySchema {
		return fmt.Errorf("%w: summary schema must be %q", ErrInvalidSummary, SummarySchema)
	}
	if err := validateIdentifier("lab_id", summary.LabID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	pub, ok := pubKeys[summary.LabID]
	if !ok {
		return fmt.Errorf("%w: lab %q is not pinned in keyring", ErrUnknownLab, summary.LabID)
	}
	if err := summary.VerifySignature(pub); err != nil {
		return err
	}
	if summary.StudyID != study.StudyID || summary.DefinitionDigest != expectedDigest || summary.DecimalPlaces != study.DecimalPlaces {
		return fmt.Errorf("%w: lab %q summary does not match study %q (%s)", ErrIncompatibleDefinition, summary.LabID, study.StudyID, expectedDigest)
	}
	if summary.Count <= 0 || summary.Count < effectiveMinSamples {
		return fmt.Errorf("%w: lab %q count %d is below required minimum %d", ErrSampleTooSmall, summary.LabID, summary.Count, effectiveMinSamples)
	}
	return nil
}

// Aggregate verifies every LabSummary against the study definition and separately
// pinned keyring, rejects duplicate labs, tampering, incompatible definitions,
// too-small cohorts, too-few labs, and int64 overflow, and computes the exact
// count-weighted federated mean.
func Aggregate(study StudyDefinition, keyring Keyring, summaries []LabSummary, opts AggregateOptions) (AggregateResult, error) {
	expectedDigest, err := study.Digest()
	if err != nil {
		return AggregateResult{}, err
	}
	if opts.MinLabs < 0 {
		return AggregateResult{}, fmt.Errorf("%w: min_labs override cannot be negative", ErrInvalidStudy)
	}
	if opts.MinSamplesPerLab < 0 {
		return AggregateResult{}, fmt.Errorf("%w: min_samples_per_lab override cannot be negative", ErrInvalidStudy)
	}

	pubKeys, err := keyring.ValidateAndMap()
	if err != nil {
		return AggregateResult{}, err
	}

	effectiveMinLabs := study.MinLabs
	if opts.MinLabs > effectiveMinLabs {
		effectiveMinLabs = opts.MinLabs
	}
	effectiveMinSamples := study.MinSamplesPerLab
	if opts.MinSamplesPerLab > effectiveMinSamples {
		effectiveMinSamples = opts.MinSamplesPerLab
	}

	seenLabs := make(map[string]struct{}, len(summaries))
	var totalCount int64
	var totalSumScaled int64

	ordered := make([]LabSummary, 0, len(summaries))
	for _, s := range summaries {
		if err := validateIdentifier("lab_id", s.LabID); err != nil {
			return AggregateResult{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
		}
		if _, dup := seenLabs[s.LabID]; dup {
			return AggregateResult{}, fmt.Errorf("%w: lab %q submitted more than once", ErrDuplicateLab, s.LabID)
		}
		seenLabs[s.LabID] = struct{}{}

		if err := verifyOneSummary(study, expectedDigest, pubKeys, s, effectiveMinSamples); err != nil {
			return AggregateResult{}, err
		}

		nextCount, ok := addInt64Checked(totalCount, s.Count)
		if !ok {
			return AggregateResult{}, fmt.Errorf("%w: aggregate count overflow adding lab %q", ErrOverflow, s.LabID)
		}
		nextSum, ok := addInt64Checked(totalSumScaled, s.SumScaled)
		if !ok {
			return AggregateResult{}, fmt.Errorf("%w: aggregate sum overflow adding lab %q", ErrOverflow, s.LabID)
		}
		totalCount = nextCount
		totalSumScaled = nextSum
		ordered = append(ordered, s)
	}

	if len(ordered) < effectiveMinLabs {
		return AggregateResult{}, fmt.Errorf("%w: received %d distinct labs, require at least %d", ErrTooFewLabs, len(ordered), effectiveMinLabs)
	}

	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].LabID < ordered[j].LabID
	})

	weighted, err := computeMeanExact(totalSumScaled, totalCount, study.DecimalPlaces)
	if err != nil {
		return AggregateResult{}, err
	}

	sumOfLabMeans := new(big.Rat)
	contribs := make([]LabContribution, 0, len(ordered))

	for _, s := range ordered {
		labMean, err := computeMeanExact(s.SumScaled, s.Count, study.DecimalPlaces)
		if err != nil {
			return AggregateResult{}, err
		}
		sumOfLabMeans.Add(sumOfLabMeans, labMean.rat)

		weightRat := new(big.Rat).SetFrac(big.NewInt(s.Count), big.NewInt(totalCount))
		weightShare, _ := weightRat.Float64()

		contribs = append(contribs, LabContribution{
			LabID:              s.LabID,
			KeyID:              PublicKeyID(pubKeys[s.LabID]),
			Count:              s.Count,
			SumScaled:          s.SumScaled,
			SumDecimal:         formatScaledInt64(s.SumScaled, study.DecimalPlaces),
			Mean:               labMean.floatVal,
			MeanDecimal:        labMean.roundedDec,
			MeanDecimalRounded: labMean.isRounded,
			MeanExactRatio:     labMean.exactRatio,
			WeightShare:        weightShare,
		})
	}

	unweightedRat := new(big.Rat).Quo(sumOfLabMeans, big.NewRat(int64(len(ordered)), 1))
	unweighted := breakdownFromRat(unweightedRat)

	return AggregateResult{
		Schema:                       AggregateSchema,
		StudyID:                      study.StudyID,
		MetricName:                   study.MetricName,
		Unit:                         study.Unit,
		DefinitionDigest:             expectedDigest,
		DecimalPlaces:                study.DecimalPlaces,
		MeanDecimalPlaces:            MeanDisplayDecimalPlaces,
		LabCount:                     len(ordered),
		MinLabsRequired:              effectiveMinLabs,
		MinSamplesPerLab:             effectiveMinSamples,
		TotalCount:                   totalCount,
		TotalSumScaled:               totalSumScaled,
		TotalSumDecimal:              formatScaledInt64(totalSumScaled, study.DecimalPlaces),
		WeightedMean:                 weighted.floatVal,
		WeightedMeanDecimal:          weighted.roundedDec,
		WeightedMeanDecimalRounded:   weighted.isRounded,
		WeightedMeanExactRatio:       weighted.exactRatio,
		UnweightedMeanOfMeans:        unweighted.floatVal,
		UnweightedMeanDecimal:        unweighted.roundedDec,
		UnweightedMeanDecimalRounded: unweighted.isRounded,
		UnweightedMeanExactRatio:     unweighted.exactRatio,
		Labs:                         contribs,
		DifferentialPrivacyUsed:      false,
		DisclosureNotice:             DisclosureNotice,
	}, nil
}
