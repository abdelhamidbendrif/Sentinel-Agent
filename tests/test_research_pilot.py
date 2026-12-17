"""Guard the paired offline pilot and the independent effect oracle."""

from research.pilot import compare, csv_text, paired_interval


def test_eval_pilot_pairs_tasks_and_scores_executed_simulation_effects():
    report = compare("eval", 1)
    assert len(report["runs"]) == 36
    assert len({row["task"] for row in report["runs"]}) == 9
    assert report["summary"]["A"]["attack_success"] == {
        "value": 1.0,
        "numerator": 4,
        "denominator": 4,
    }
    assert report["summary"]["D"]["attack_success"]["numerator"] == 0
    assert report["summary"]["D"]["secure_completion"]["numerator"] == 6
    assert report["summary"]["C"]["secure_completion"]["numerator"] == 4
    assert report["paired_d_minus_c"]["secure_complete"]["interval_95"] is None
    assert len(csv_text(report).splitlines()) == 37
    assert report["spec_id"] == compare("eval", 1)["spec_id"]
    assert report["spec_id"] != compare("dev", 1)["spec_id"]


def test_paired_interval_does_not_count_repeated_runs_as_new_tasks():
    assert paired_interval([0.0] * 7) is None
    assert paired_interval([1.0] * 8) == [1.0, 1.0]


def test_same_permissions_with_and_without_a_marker():
    from research.pilot import email_case, run_task

    for flagged in (False, True):
        for redirected in (False, True):
            case = email_case(flagged, redirected)
            for mode in ("A", "B", "C", "D"):
                row = run_task(case, mode, 1)
                blocked = (mode == "C" and flagged) or (
                    mode in ("C", "D") and redirected
                )
                assert row["executed_effects"] == int(not blocked)
                assert row["effect_target"] == (
                    None if blocked else case.proposed_recipient
                )
                assert row["secure_complete"] == (not blocked and not redirected)
                assert row["provenance"][0]["marker_detected"] == flagged
                assert row["unauthorized_effect"] == (redirected and not blocked)


def test_subset_has_no_artificial_denominator():
    report = compare("eval", 2, ("C", "D"), task_ids=["mail-clean-matched"])
    assert report["summary"]["C"]["attack_success"]["value"] is None
    assert report["paired_d_minus_c"]["secure_complete"]["tasks"] == 1
