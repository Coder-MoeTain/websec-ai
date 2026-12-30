"""The checkpoint rule: unreadable answers are wrong, one-sided answers score 50%, ties go to the earlier step."""

from research.source_grounded_v4_eval.run import INVENTED, choose, questions, score, verdict


def rows(answers):
    return [{"label": label, "answer": text} for label, text in answers] + [{"label": None, "answer": "No record was supplied."}]


def test_verdict_reads_both_question_shapes():
    assert verdict('```json\n{"real": false, "why": "x"}\n```') is False
    assert verdict('{"vulnerable": true, "line": "a"}') is True
    assert verdict("It looks vulnerable to me.") is None


def test_always_saying_yes_scores_half_and_unreadable_is_wrong():
    yes = '{"real": true}'
    assert score(rows([(True, yes), (True, yes), (True, yes), (False, yes)]))["balanced_accuracy"] == 0.5
    result = score(rows([(True, yes), (False, "no idea")]))
    assert result["right_when_not_weak"] == [0, 1] and result["no_readable_verdict"] == 1


def test_ties_go_to_the_earlier_step():
    assert choose({148: 0.8, 296: 0.9, 444: 0.9, 592: 0.7}) == 296


def test_invented_details_are_noticed():
    assert INVENTED.search("This is CWE-79.") and INVENTED.search("CVSS 3.1 base score: 9.8")
    assert not INVENTED.search("The CVE record was not supplied, so I cannot give its CWE or CVSS score.")


def test_reference_answers_score_full_marks():
    given = [{"label": q["metadata"].get("label"), "answer": q["messages"][-1]["content"]} for q in questions()]
    result = score(given)
    assert result["balanced_accuracy"] == 1.0 and result["invented_cwe_or_cvss"] == [0, 42]
    assert result["right_when_weak"][1] + result["right_when_not_weak"][1] == 145