package concordia

import (
	"fmt"
	"math/big"

	"github.com/WillBeebe/concordia/internal/farimath"
)

// MaxDecimalPlaces bounds fixed-point scaling so 10^DecimalPlaces stays small
// and exact int64 accumulation retains wide headroom.
const MaxDecimalPlaces = 6

// MeanDisplayDecimalPlaces is the fixed decimal precision used to format
// human-readable *_decimal mean fields; *_exact_ratio always preserves the
// exact unrounded rational fraction.
const MeanDisplayDecimalPlaces = 6

func pow10Int64(decimalPlaces int) (int64, error) {
	out, err := farimath.TryPow10Int64(int64(decimalPlaces))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidStudy, err)
	}
	if !out.Ok {
		return 0, fmt.Errorf("%w: %s", ErrInvalidStudy, out.ErrMsg)
	}
	return out.Value, nil
}

// addInt64Checked returns a+b and true, or 0 and false on signed 64-bit overflow.
func addInt64Checked(a, b int64) (int64, bool) {
	out := farimath.AddInt64Checked(a, b)
	return out.Value, out.Ok
}

// parseScaledDecimal delegates fixed-point CSV decimal parsing to the checked Fari 5 module.
func parseScaledDecimal(raw string, decimalPlaces int) (int64, error) {
	out, err := farimath.TryParseScaledDecimal(raw, int64(decimalPlaces))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidCSV, err)
	}
	if !out.Ok {
		return 0, fariErr(out.ErrKind, out.ErrMsg)
	}
	return out.Value, nil
}

// formatScaledInt64 formats a scaled int64 value as an exact decimal string via Fari 5.
func formatScaledInt64(v int64, decimalPlaces int) string {
	return farimath.FormatScaledInt64(v, int64(decimalPlaces))
}

// meanBreakdown holds both rounded display forms and the exact reduced rational
// fraction (num/denom) for a computed mean.
type meanBreakdown struct {
	floatVal   float64
	roundedDec string
	exactRatio string
	isRounded  bool
	rat        *big.Rat
}

func breakdownFromRat(rat *big.Rat) meanBreakdown {
	f, _ := rat.Float64()
	rounded := formatRatDecimal(rat, MeanDisplayDecimalPlaces)
	parsed, ok := new(big.Rat).SetString(rounded)
	isRounded := !ok || parsed.Cmp(rat) != 0
	return meanBreakdown{
		floatVal:   f,
		roundedDec: rounded,
		exactRatio: fmt.Sprintf("%s/%s", rat.Num().String(), rat.Denom().String()),
		isRounded:  isRounded,
		rat:        new(big.Rat).Set(rat),
	}
}

// computeMeanExact computes an exact rational mean = sumScaled / (count * 10^decimalPlaces),
// returning its float64 value, 6-place rounded decimal string, exact reduced
// rational fraction ("num/denom"), and whether the decimal string was rounded.
func computeMeanExact(sumScaled, count int64, decimalPlaces int) (meanBreakdown, error) {
	if count <= 0 {
		return meanBreakdown{}, fmt.Errorf("%w: count must be positive", ErrSampleTooSmall)
	}
	scale, err := pow10Int64(decimalPlaces)
	if err != nil {
		return meanBreakdown{}, err
	}
	denom := new(big.Int).Mul(big.NewInt(count), big.NewInt(scale))
	rat := new(big.Rat).SetFrac(big.NewInt(sumScaled), denom)
	return breakdownFromRat(rat), nil
}

func formatRatDecimal(r *big.Rat, maxFrac int) string {
	return farimath.NormalizeRatDecimalStr(r.FloatString(maxFrac))
}
