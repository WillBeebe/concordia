package concordia

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"

	"github.com/WillBeebe/concordia/internal/faridomain"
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

func buildAggregateEntry(pubKeys map[string]ed25519.PublicKey, s LabSummary) faridomain.AggregateEntryInput {
	pub, inKeyring := pubKeys[s.LabID]
	var pinnedKeyID, sigErrKind, sigErrMsg string
	sigValid := false
	if inKeyring {
		pinnedKeyID = PublicKeyID(pub)
		if err := s.VerifySignature(pub); err != nil {
			sigErrMsg = err.Error()
			switch {
			case errors.Is(err, ErrInvalidSummary):
				sigErrKind = "invalid_summary"
			case errors.Is(err, ErrInvalidKey):
				sigErrKind = "invalid_key"
			default:
				sigErrKind = "invalid_signature"
			}
		} else {
			sigValid = true
		}
	}
	return faridomain.AggregateEntryInput{
		Schema:           s.Schema,
		StudyId:          s.StudyID,
		DefinitionDigest: s.DefinitionDigest,
		LabId:            s.LabID,
		Count:            s.Count,
		SumScaled:        s.SumScaled,
		DecimalPlaces:    int64(s.DecimalPlaces),
		InKeyring:        inKeyring,
		PinnedKeyId:      pinnedKeyID,
		SigValid:         sigValid,
		SigErrKind:       sigErrKind,
		SigErrMsg:        sigErrMsg,
	}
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
	effectiveMinSamples := max(study.MinSamplesPerLab, minSamplesOverride)
	entry := buildAggregateEntry(pubKeys, summary)
	out, err := faridomain.TryVerifySummaryCohortEntry(study.StudyID, expectedDigest, int64(study.DecimalPlaces), effectiveMinSamples, entry)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	if !out.Ok {
		return fariErr(out.ErrKind, out.Message)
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
	pubKeys, err := keyring.ValidateAndMap()
	if err != nil {
		return AggregateResult{}, err
	}
	entries := make([]faridomain.AggregateEntryInput, len(summaries))
	for i, s := range summaries {
		entries[i] = buildAggregateEntry(pubKeys, s)
	}
	cohort, err := faridomain.TryAggregateCohort(study.toFariInput(), expectedDigest, int64(opts.MinLabs), opts.MinSamplesPerLab, entries)
	if err != nil {
		return AggregateResult{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	if !cohort.Ok {
		return AggregateResult{}, fariErr(cohort.ErrKind, cohort.Message)
	}

	weighted, err := computeMeanExact(cohort.TotalSumScaled, cohort.TotalCount, study.DecimalPlaces)
	if err != nil {
		return AggregateResult{}, err
	}

	sumOfLabMeans := new(big.Rat)
	contribs := make([]LabContribution, 0, len(cohort.Labs))
	for _, lab := range cohort.Labs {
		labMean, err := computeMeanExact(lab.SumScaled, lab.Count, study.DecimalPlaces)
		if err != nil {
			return AggregateResult{}, err
		}
		sumOfLabMeans.Add(sumOfLabMeans, labMean.rat)

		weightRat := new(big.Rat).SetFrac(big.NewInt(lab.Count), big.NewInt(cohort.TotalCount))
		weightShare, _ := weightRat.Float64()

		contribs = append(contribs, LabContribution{
			LabID:              lab.LabId,
			KeyID:              lab.KeyId,
			Count:              lab.Count,
			SumScaled:          lab.SumScaled,
			SumDecimal:         lab.SumDecimal,
			Mean:               labMean.floatVal,
			MeanDecimal:        labMean.roundedDec,
			MeanDecimalRounded: labMean.isRounded,
			MeanExactRatio:     labMean.exactRatio,
			WeightShare:        weightShare,
		})
	}

	unweightedRat := new(big.Rat).Quo(sumOfLabMeans, big.NewRat(cohort.LabCount, 1))
	unweighted := breakdownFromRat(unweightedRat)

	return AggregateResult{
		Schema:                       AggregateSchema,
		StudyID:                      study.StudyID,
		MetricName:                   study.MetricName,
		Unit:                         study.Unit,
		DefinitionDigest:             expectedDigest,
		DecimalPlaces:                study.DecimalPlaces,
		MeanDecimalPlaces:            MeanDisplayDecimalPlaces,
		LabCount:                     int(cohort.LabCount),
		MinLabsRequired:              int(cohort.MinLabsRequired),
		MinSamplesPerLab:             cohort.MinSamplesPerLab,
		TotalCount:                   cohort.TotalCount,
		TotalSumScaled:               cohort.TotalSumScaled,
		TotalSumDecimal:              cohort.TotalSumDecimal,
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
