generator decimal_places_gen
    kind int_range
    output Int64
    min_int 0
    max_int 6
end

generator int64_sample_gen
    kind int_range
    output Int64
    min_int -1000000000
    max_int 1000000000
end

property pow10_in_bounds
    forall dp: Int64 from decimal_places_gen
    invariant pow10_is_valid_in_bounds(dp) == true
    max_cases 16
    shrink_max_steps 4
end

property format_parse_roundtrip
    forall v: Int64 from int64_sample_gen
    invariant roundtrip_scaled_ok(v, 2) == true
    max_cases 32
    shrink_max_steps 8
end

scenario math_core_checks
    entry pow10_value
    seed 42
    event at 0ms call 2
    assert p10_zero pow10_value(0) == 1
    assert p10_six pow10_value(6) == 1000000
    assert p10_bad pow10_ok(7) == false
    assert add_ok add_i64_val(100, 200) == 300
    assert add_max_ovf add_i64_max_overflows(1) == true
    assert add_min_ovf add_i64_min_overflows(1) == true
    assert parse_pos parse_dec_val(" 12.34 ", 2) == 1234
    assert parse_neg parse_dec_val("-7.5", 2) == -750
    assert parse_min parse_dec_ok("-9223372036854775808", 0) == true
    assert parse_ovf parse_dec_kind_is("92233720368547758.08", 2, "overflow") == true
    assert parse_prec parse_dec_kind_is("1.234", 2, "invalid_csv") == true
    assert fmt_scaled format_scaled_is(36000, 2, "360.00") == true
    assert fmt_zero format_scaled_is(0, 2, "0.00") == true
    assert fmt_neg format_scaled_is(-5, 2, "-0.05") == true
    assert fmt_min roundtrip_scaled_ok(-9223372036854775808, 0) == true
    assert norm_trim norm_rat_is("22.500000", "22.5") == true
    assert norm_int norm_rat_is("74.000000", "74") == true
    assert norm_negz norm_rat_is("-0.000000", "0") == true
    assert ratio_tiny exact_ratio_is(1, 3, 6, "1/3000000") == true
    assert ratio_zero exact_ratio_is(0, 3, 6, "0/1") == true
end
