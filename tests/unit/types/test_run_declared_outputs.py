"""``Run.input_output_pairs`` keeps ``declared_outputs``.

With ``interactly-configs`` 0.4.0 installed the typed pair had no such field and dropped it silently.
"""

from __future__ import annotations

from interactly.types.runs.run import Run

RECORD = {"evaluation_result": {"value": {"mode": "block"}, "status": "produced", "truncated": False}}


def _run(pair: dict) -> Run:
    return Run.model_validate({"id": "r1", "workflow_id": "w1", "status": "completed", "input_output_pairs": [pair]})


def test_the_declared_outputs_of_a_turn_are_readable_from_the_run():
    pair = _run({"declared_outputs": RECORD}).input_output_pairs[0]
    assert pair.declared_outputs == RECORD


def test_a_turn_without_declared_outputs_reads_none():
    assert _run({}).input_output_pairs[0].declared_outputs is None
