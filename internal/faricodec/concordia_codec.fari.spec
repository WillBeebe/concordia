generator codec_depths
    kind int_range
    output Int64
    min_int 0
    max_int 64
end

property strict_depth_valid_invariant
    forall d: Int64 from codec_depths
    invariant strict_depth_invariant_ok(d) == true
    max_cases 8
    shrink_max_steps 2
end

scenario codec_strict_json_checks
    entry strict_json_default_ok
    seed 42
    event at 0ms call "{\"a\":1}"
    assert dup_exact strict_json_default_ok("{\"a\":1,\"a\":2}") == false
    assert dup_case strict_json_default_ok("{\"a\":1,\"A\":2}") == false
    assert mixed_case strict_json_default_ok("{\"Min_Labs\":2}") == false
    assert null_reject strict_json_default_ok("{\"a\":null}") == false
    assert trailing_reject strict_json_default_ok("{\"a\":1}{}") == false
    assert nested_dup strict_json_default_ok("{\"labs\":[{\"lab_id\":\"a\",\"Lab_ID\":\"b\"}]}") == false
    assert study_ok study_sample_valid_check(false) == true
    assert study_missing_dp study_sample_valid_check(true) == false
    assert summary_zeros summary_sample_zero_check(false) == true
    assert summary_unknown summary_sample_zero_check(true) == false
    assert keyring_one keyring_json_count("{\"schema\":\"concordia.keyring/v1\",\"labs\":[{\"lab_id\":\"lab-a\",\"public_key_base64\":\"AA==\"}]}") == 1
end
