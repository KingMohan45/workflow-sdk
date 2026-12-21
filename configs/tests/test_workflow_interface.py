"""WorkflowInterface / WorkflowOutputSpec / VariableType / Sensitivity and ``declared_outputs``.

Mirrors the platform's workflow interface types. A workflow declares its outputs through these types and a client reads
them back from ``declared_outputs`` on the run IO pair.
"""

from __future__ import annotations

import interactly.configs as facade
import pytest
from pydantic import ValidationError

import interactly_configs
from interactly_configs import (
    Sensitivity,
    VariableType,
    WorkflowConfig,
    WorkflowInputSpec,
    WorkflowInterface,
    WorkflowOutputSpec,
    WorkflowRunInputOutputPair,
)
from interactly_configs.events.event import EndWorkflowEvent

CONN = "0123456789abcdef01234567"

NAMES = [
    "VariableType",
    "Sensitivity",
    "WorkflowInterface",
    "WorkflowInputSpec",
    "WorkflowOutputSpec",
    "WorkflowVariableSpec",
    "WorkflowInputUpload",
]


@pytest.mark.parametrize("name", NAMES)
def test_exported_from_the_package_and_the_sdk_facade(name):
    assert getattr(interactly_configs, name) is getattr(facade, name)
    assert name in interactly_configs.__all__ and name in facade.__all__


def test_enum_values_match_the_platform():
    assert VariableType.JSON.value == "json" and VariableType.TEXT.value == "text"
    assert {s.value for s in Sensitivity} == {"normal", "internal", "phi"}


def test_an_evaluator_style_interface_round_trips():
    interface = WorkflowInterface(
        inputs=[
            WorkflowInputSpec(name="org_id", required=True),
            WorkflowInputSpec(name="dry_run", type=VariableType.BOOLEAN),
        ],
        outputs=[
            WorkflowOutputSpec(
                name="evaluation_result",
                source="evaluation_result",
                type=VariableType.JSON,
                sensitivity=Sensitivity.PHI,
            ),
            WorkflowOutputSpec(name="mode", source="mode", pinned=True),
        ],
    )
    restored = WorkflowInterface.model_validate(interface.model_dump(mode="json"))
    assert restored.output_named("evaluation_result").sensitivity is Sensitivity.PHI
    assert [o.name for o in restored.pinned_outputs] == ["mode"]
    assert restored.input_named("org_id").required is True


def test_the_interface_rides_on_the_workflow_config():
    config = WorkflowConfig(
        interface=WorkflowInterface(outputs=[WorkflowOutputSpec(name="evaluation_result", source="evaluation_result")])
    )
    again = WorkflowConfig.model_validate(config.model_dump(mode="json"))
    assert again.interface is not None and again.interface.outputs[0].name == "evaluation_result"
    assert WorkflowConfig().interface is None


@pytest.mark.parametrize(
    "build",
    [
        lambda: WorkflowOutputSpec(name="1bad", source="x"),
        lambda: WorkflowOutputSpec(name="ok", source="a..b"),
        lambda: WorkflowOutputSpec(name="ok", source="x", type=VariableType.JSON, pinned=True),
        lambda: WorkflowOutputSpec(name="ok", source="x", type=VariableType.S3_OBJECT),
        lambda: WorkflowInterface(
            outputs=[WorkflowOutputSpec(name="a", source="a"), WorkflowOutputSpec(name="a", source="b")]
        ),
        lambda: WorkflowInputSpec(name="s", type=VariableType.SECRET, default="x"),
    ],
)
def test_bad_declarations_are_refused(build):
    with pytest.raises(ValidationError):
        build()


def test_s3_outputs_need_the_connection_and_normalise_nothing_else():
    spec = WorkflowOutputSpec(name="pdf", source="pdf", type=VariableType.S3_OBJECT, aws_connection_id=CONN)
    assert spec.aws_connection_id == CONN


def test_declared_outputs_survive_on_the_run_io_pair():
    # The v0.4.1 pair silently dropped this field.
    record = {"evaluation_result": {"value": {"mode": "block"}, "status": "produced", "truncated": False}}
    pair = WorkflowRunInputOutputPair.model_validate({"declared_outputs": record})
    assert pair.declared_outputs == record
    assert pair.model_dump()["declared_outputs"] == record
    assert WorkflowRunInputOutputPair().declared_outputs is None


def test_declared_outputs_survive_on_the_end_event():
    record = {"evaluation_result": {"value": 1, "status": "produced"}}
    event = EndWorkflowEvent.model_validate({"type": "end_workflow", "declared_outputs": record})
    assert event.declared_outputs == record
