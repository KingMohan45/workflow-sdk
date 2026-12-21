"""Pin the corrected documentation claims so they cannot drift back."""

from __future__ import annotations

from pathlib import Path

from interactly_configs import NodeFailurePolicy

DOCS = Path(__file__).resolve().parents[2] / "docs"


def _text(name: str) -> str:
    return (DOCS / name).read_text()


def test_a_condition_that_cannot_be_evaluated_does_not_match_and_does_not_fail_the_run():
    # Platform behaviour: an unevaluable expression means "edge does not match".
    text = _text("guides/nodes_edges_tools.md")
    assert "fails the **run**, not the save" not in text
    assert "treated as **not matching**" in text


def test_the_condition_grammar_is_written_down_once_with_its_limits():
    text = _text("03_concepts.md")
    for needle in ("### Condition expressions", "isAbsent", "isPresent", "isEmpty", "isNonEmpty", "`None`", "AND"):
        assert needle in text, needle


def test_every_node_failure_policy_value_is_documented():
    text = _text("guides/nodes_edges_tools.md")
    assert "### What a node failure does" in text
    for member in NodeFailurePolicy:
        assert f"`{member.value}`" in text, member.value


def test_tool_result_variable_mappings_are_documented_with_their_fields():
    text = _text("guides/nodes_edges_tools.md")
    for needle in ("### Tool results into variables", "target_variable_name", "result_path", "scope", "`workflow`"):
        assert needle in text, needle


def test_self_loop_outcome_values_and_scoped_forms_are_documented():
    text = _text("guides/self_loops.md")
    for needle in ("`max_retries`", "`expiry_time`", "<logical_id>.self_loop_outcome", "<name>.self_loop_outcome"):
        assert needle in text, needle


def test_variable_syntax_is_stated_once_dynamic_curly_runtime_square():
    text = _text("03_concepts.md")
    assert "`{{name}}`" in text and "`[[name]]`" in text
    assert "global." not in text.split("## Variables")[1].split("## Authoring")[0]
