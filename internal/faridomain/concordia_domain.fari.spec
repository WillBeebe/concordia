generator sample_counts
    kind int_range
    output Int64
    min_int 0
    max_int 20
end

property sample_threshold_invariant
    forall n: Int64 from sample_counts
    invariant finalize_threshold_respected(n) == true
    max_cases 24
    shrink_max_steps 4
end

scenario domain_policy_checks
    entry valid_id_ok
    seed 42
    event at 0ms call "lab-a"
    assert id_good valid_id_ok("lab-01_a.b") == true
    assert id_empty valid_id_ok("") == false
    assert id_ws valid_id_ok(" lab-a") == false
    assert id_slash valid_id_ok("lab/a") == false
    assert study_good valid_study_sample_ok(3, 2) == true
    assert study_zero_samples valid_study_sample_ok(0, 2) == false
    assert study_zero_labs valid_study_sample_ok(3, 0) == false
    assert accum_ovf sample_accum_overflow_detected() == true
    assert dup_lab cohort_duplicate_lab_rejected() == true
    assert sort_ok cohort_two_labs_sorted_ok() == true
end
