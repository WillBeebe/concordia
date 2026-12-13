package concordia

import (
	"fmt"
	"math"
	"math/big"
	"strings"
)

// MaxDecimalPlaces bounds fixed-point scaling so 10^DecimalPlaces stays small
// and exact int64 accumulation retains wide headroom.
const MaxDecimalPlaces = 6

var pow10Table = [...]int64{
	1,
	10,
	100,
	1_000,
	10_000,
	100_000,
	1_000_000,
}

func pow10Int64(decimalPlaces int) (int64, error) {
	if decimalPlaces < 0 || decimalPlaces > MaxDecimalPlaces {
		return 0, fmt.Errorf("%w: decimal_places %d out of range [0, %d]", ErrInvalidStudy, decimalPlaces, MaxDecimalPlaces)
	}
	return pow10Table[decimalPlaces], nil
}

// addInt64Checked returns a+b and true, or 0 and false on signed 64-bit overflow.
func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

// parseScaledDecimal parses an exact decimal number into an int64 scaled by
// 10^decimalPlaces without floating-point rounding. It rejects empty strings,
// scientific notation, excess fractional precision, non-numeric tokens, and
// values outside the signed 64-bit range after scaling.
func parseScaledDecimal(raw string, decimalPlaces int) (int64, error) {
	if decimalPlaces < 0 || decimalPlaces > MaxDecimalPlaces {
		return 0, fmt.Errorf("%w: decimal_places %d out of range [0, %d]", ErrInvalidStudy, decimalPlaces, MaxDecimalPlaces)
	}

	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: empty numeric value", ErrInvalidCSV)
	}

	negative := false
	switch s[0] {
	case '-':
		negative = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, fmt.Errorf("%w: missing digits", ErrInvalidCSV)
	}

	intPart := s
	fracPart := ""
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		if decimalPlaces == 0 {
			return 0, fmt.Errorf("%w: fractional value not allowed when decimal_places is 0", ErrInvalidCSV)
		}
		intPart = s[:dot]
		fracPart = s[dot+1:]
		if strings.ContainsRune(fracPart, '.') {
			return 0, fmt.Errorf("%w: multiple decimal points", ErrInvalidCSV)
		}
		if len(fracPart) > decimalPlaces {
			return 0, fmt.Errorf("%w: fractional precision exceeds decimal_places=%d", ErrInvalidCSV, decimalPlaces)
		}
	}

	if intPart == "" && fracPart == "" {
		return 0, fmt.Errorf("%w: missing digits", ErrInvalidCSV)
	}

	limit := uint64(math.MaxInt64)
	if negative {
		limit = uint64(math.MaxInt64) + 1
	}

	var mag uint64
	accumulateDigit := func(ch byte) error {
		if ch < '0' || ch > '9' {
			return fmt.Errorf("%w: invalid numeric character", ErrInvalidCSV)
		}
		d := uint64(ch - '0')
		if mag > (limit-d)/10 {
			return fmt.Errorf("%w: scaled value exceeds int64 bounds", ErrOverflow)
		}
		mag = mag*10 + d
		return nil
	}

	for i := 0; i < len(intPart); i++ {
		if err := accumulateDigit(intPart[i]); err != nil {
			return 0, err
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if err := accumulateDigit(fracPart[i]); err != nil {
			return 0, err
		}
	}
	for pad := len(fracPart); pad < decimalPlaces; pad++ {
		if err := accumulateDigit('0'); err != nil {
			return 0, err
		}
	}

	if negative {
		if mag == uint64(math.MaxInt64)+1 {
			return math.MinInt64, nil
		}
		return -int64(mag), nil
	}
	return int64(mag), nil
}

// formatScaledInt64 formats a scaled int64 value as an exact decimal string.
func formatScaledInt64(v int64, decimalPlaces int) string {
	if decimalPlaces <= 0 {
		return fmt.Sprintf("%d", v)
	}
	scale := big.NewInt(pow10Table[decimalPlaces])
	r := new(big.Rat).SetFrac(big.NewInt(v), scale)
	return r.FloatString(decimalPlaces)
}

// MeanDisplayDecimalPlaces is the fixed decimal precision used to format
// human-readable *_decimal mean fields; *_exact_ratio always preserves the
// exact unrounded rational fraction.
const MeanDisplayDecimalPlaces = 6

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
	s := r.FloatString(maxFrac)
	if !strings.ContainsRune(s, '.') {
		return s
	}
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "-0" {
		return "0"
	}
	return s
}
