"""What a workflow takes in and gives back: the inputs a caller provides and the outputs a run produces.

A workflow's interface is optional. Without one, a run's inputs are whatever dynamic variables its caller sent and
its outputs are whatever runtime variables it ended with; the run page has to guess which of those matter and what
they are. With one, the author names each input and output, gives it a type (an S3 object, a URL, a table, ...) and
a sensitivity, and the run page can label it, check it before the run starts, and offer the actions its type allows.

The interface is part of ``WorkflowConfig``, so it is versioned with the workflow and every run's stored config
snapshot carries the interface that run was started under.

Only rules a single interface can decide live here. Whether an AWS connection belongs to the team is decided when
the connection is used, exactly as for the AWS nodes' own ``connection_id``; whether an output's ``source`` will be
written is only knowable from a run, so it is reported from runs rather than guessed at save time. The same goes for
an input's upload folder: its form is checked here, and whether the connection lets files be written there is checked
on each upload.
"""

import re
from enum import Enum
from typing import Any, List, Optional
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator

from interactly_configs.s3_allowlist import S3PrefixError, normalize_prefix

#: A name an input or output can have. Inputs are dynamic variables, so their names must be usable as a template
#: variable (``{{name}}``) and as a top-level key; outputs follow the same rule so the two read alike.
NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")

#: An AWS connection is an integration document, referred to by its Mongo id.
_OBJECT_ID_PATTERN = re.compile(r"^[0-9a-fA-F]{24}$")

#: One segment of an output's ``source`` path: a variable name, a dict key or a list index.
_SOURCE_SEGMENT_PATTERN = re.compile(r"^[^.\s]+$")

#: Where an external link's value goes in its URL template.
VALUE_PLACEHOLDER = "{value}"
#: The longest URL template an author may write.
MAX_URL_TEMPLATE_CHARS = 2048
#: The longest name an external link's button may have.
MAX_LINK_LABEL_CHARS = 40
_WHITESPACE_OR_CONTROL = re.compile(r"[\s\x00-\x1f\x7f]")


class VariableType(str, Enum):
    """What kind of value an input or output holds, which decides how it is shown and what can be done with it."""

    TEXT = "text"
    NUMBER = "number"
    BOOLEAN = "boolean"
    DATETIME = "datetime"
    JSON = "json"
    TABLE = "table"
    URL = "url"
    AWS_ARN = "aws_arn"
    S3_OBJECT = "s3_object"
    S3_PREFIX = "s3_prefix"
    INTERACTLY_REF = "interactly_ref"
    EXTERNAL_REF = "external_ref"
    SECRET = "secret"


#: The types whose value lives in S3 and is read through the workflow's AWS connection.
S3_VARIABLE_TYPES = frozenset({VariableType.S3_OBJECT, VariableType.S3_PREFIX})

#: The types an output may be pinned as: a short value a run list can show in a column.
PINNABLE_TYPES = frozenset({VariableType.NUMBER, VariableType.BOOLEAN, VariableType.TEXT})
#: The most outputs one interface may pin.
MAX_PINNED_OUTPUTS = 5

#: The largest file an input may take as an upload from the run form, in megabytes of 1,048,576 bytes.
MAX_UPLOAD_MB = 100


class Sensitivity(str, Enum):
    """How carefully a value must be handled. The team decides which roles may open each level's files."""

    NORMAL = "normal"
    INTERNAL = "internal"
    PHI = "phi"


class InteractlyRefKind(str, Enum):
    """The kinds of Interactly record an ``interactly_ref`` value can point at."""

    WORKFLOW_RUN = "workflow_run"
    WORKFLOW = "workflow"
    CONVERSATION = "conversation"
    CONTACT = "contact"
    KB_DOCUMENT = "kb_document"
    EXTERNAL_JOB = "external_job"


class PreviewKind(str, Enum):
    """How a file is previewed, when its name or content type does not say."""

    CSV = "csv"
    TSV = "tsv"
    JSON = "json"
    TEXT = "text"
    IMAGE = "image"
    PDF = "pdf"
    HTML = "html"
    XLSX = "xlsx"


class OutputDisplay(str, Enum):
    """How an output is laid out on the run page."""

    INLINE = "inline"
    STAT_GRID = "stat_grid"
    TABLE = "table"


class WorkflowVariableSpec(BaseModel):
    """What inputs and outputs have in common: a name, how to show it, and how to handle its value."""

    name: str = Field(description="The variable's name; for an input, the dynamic variable the caller sets")
    label: Optional[str] = Field(default=None, description="What the run page calls it; the name when absent")
    description: Optional[str] = Field(default=None, description="A sentence for the run page and the run form")
    type: VariableType = Field(default=VariableType.TEXT, description="What kind of value it holds")
    sensitivity: Sensitivity = Field(
        default=Sensitivity.NORMAL, description="How carefully its value, and the file it names, must be handled"
    )
    aws_connection_id: Optional[str] = Field(
        default=None, description="For S3 types: the team's AWS connection used to read the object or folder"
    )
    ref_kind: Optional[InteractlyRefKind] = Field(
        default=None, description="For an Interactly reference: what kind of record it points at"
    )
    preview_as: Optional[PreviewKind] = Field(
        default=None, description="For S3 objects: how to preview the file when its name doesn't say"
    )
    url_template: Optional[str] = Field(
        default=None,
        description="For an external link: an https URL with {value} where the value goes, in its path, query or "
        "fragment, such as https://example.com/records/{value}",
    )
    link_label: Optional[str] = Field(
        default=None,
        description="For an external link: the name of the button that opens it, such as 'Open in Snowflake'",
    )

    @field_validator("name")
    @classmethod
    def _check_name(cls, name: str) -> str:
        if not NAME_PATTERN.match(name or ""):
            raise ValueError(
                f"'{name}' isn't a usable name: start with a letter or underscore, then letters, digits or "
                "underscores, at most 100 characters"
            )
        return name

    @field_validator("aws_connection_id")
    @classmethod
    def _check_connection_id(cls, connection_id: Optional[str]) -> Optional[str]:
        if connection_id is not None and not _OBJECT_ID_PATTERN.match(connection_id):
            raise ValueError(f"'{connection_id}' isn't an AWS connection id")
        return connection_id

    @field_validator("url_template")
    @classmethod
    def _blank_template_is_none(cls, url_template: Optional[str]) -> Optional[str]:
        return url_template if url_template and url_template.strip() else None

    @field_validator("link_label")
    @classmethod
    def _check_link_label(cls, link_label: Optional[str]) -> Optional[str]:
        cleaned = (link_label or "").strip()
        if len(cleaned) > MAX_LINK_LABEL_CHARS:
            raise ValueError(f"A link label is at most {MAX_LINK_LABEL_CHARS} characters, not {len(cleaned)}")
        return cleaned or None

    @model_validator(mode="after")
    def _check_type_fields(self) -> "WorkflowVariableSpec":
        if self.type in S3_VARIABLE_TYPES and not self.aws_connection_id:
            raise ValueError(f"'{self.name}' is an S3 {self.type.value} and needs the AWS connection that reads it")
        if self.type not in S3_VARIABLE_TYPES and self.aws_connection_id:
            raise ValueError(f"'{self.name}' isn't an S3 type, so it takes no AWS connection")
        if self.type == VariableType.INTERACTLY_REF and self.ref_kind is None:
            raise ValueError(f"'{self.name}' is an Interactly reference and needs the kind of record it points at")
        if self.type != VariableType.INTERACTLY_REF and self.ref_kind is not None:
            raise ValueError(f"'{self.name}' isn't an Interactly reference, so it takes no record kind")
        if self.preview_as is not None and self.type != VariableType.S3_OBJECT:
            raise ValueError(f"'{self.name}' isn't an S3 object, so it has no preview kind")
        if self.type == VariableType.EXTERNAL_REF:
            if not self.url_template:
                raise ValueError(
                    f"'{self.name}' is an external link and needs a URL template, such as "
                    f"https://example.com/records/{VALUE_PLACEHOLDER}"
                )
            problem = url_template_problem(self.url_template)
            if problem:
                raise ValueError(f"'{self.name}''s URL template {problem}")
        else:
            if self.url_template is not None:
                raise ValueError(f"'{self.name}' isn't an external link, so it takes no URL template")
            if self.link_label is not None:
                raise ValueError(f"'{self.name}' isn't an external link, so it takes no link label")
        return self

    @property
    def display_label(self) -> str:
        """The label, or the name when there is none."""
        return self.label or self.name


class WorkflowInputUpload(BaseModel):
    """Where the run form uploads a file for an S3 object input, and how large a file it takes."""

    prefix: str = Field(
        description="The S3 folder files are uploaded to, such as s3://my-bucket/uploads/. It must be inside the "
        "folders the input's AWS connection may upload to, and the folders it may read for a run to use the file"
    )
    max_mb: int = Field(
        default=MAX_UPLOAD_MB,
        ge=1,
        le=MAX_UPLOAD_MB,
        description=f"The largest file taken, in megabytes of 1,048,576 bytes: 1 to {MAX_UPLOAD_MB}",
    )

    @field_validator("prefix")
    @classmethod
    def _normalised_prefix(cls, prefix: str) -> str:
        try:
            return normalize_prefix(prefix)
        except S3PrefixError as e:
            raise ValueError(f"The upload folder {e}") from e

    @property
    def max_bytes(self) -> int:
        """The largest file taken, in bytes."""
        return self.max_mb * 1024 * 1024


class WorkflowInputSpec(WorkflowVariableSpec):
    """One input a caller provides, as the dynamic variable of the same name."""

    required: bool = Field(default=False, description="Whether a run refuses to start without it")
    default: Optional[Any] = Field(default=None, description="The value used when the caller sends none")
    accept: Optional[List[str]] = Field(
        default=None, description="For S3 objects: the file extensions the input takes, such as '.csv'"
    )
    use_as_run_title: bool = Field(
        default=False, description="Whether this input's value names the run on the run page and in run lists"
    )
    upload: Optional[WorkflowInputUpload] = Field(
        default=None,
        description="For S3 objects: let the run form upload the file, to this folder and up to this size",
    )

    @field_validator("accept")
    @classmethod
    def _normalise_extensions(cls, extensions: Optional[List[str]]) -> Optional[List[str]]:
        if extensions is None:
            return None
        normalised = []
        for extension in extensions:
            cleaned = (extension or "").strip().lower()
            if not cleaned:
                continue
            normalised.append(cleaned if cleaned.startswith(".") else f".{cleaned}")
        return normalised or None

    @model_validator(mode="after")
    def _check_input_fields(self) -> "WorkflowInputSpec":
        if self.type == VariableType.SECRET and self.default is not None:
            raise ValueError(f"'{self.name}' is a secret, so it can't have a default stored in the workflow")
        if self.use_as_run_title and self.type != VariableType.TEXT:
            raise ValueError(f"'{self.name}' names the run, so it must be text")
        if self.accept and self.type != VariableType.S3_OBJECT:
            raise ValueError(f"'{self.name}' isn't an S3 object, so it takes no file extensions")
        if self.upload is not None and self.type != VariableType.S3_OBJECT:
            raise ValueError(f"'{self.name}' isn't an S3 object, so it takes no upload folder")
        if self.upload is not None and not self.accept:
            raise ValueError(
                f"'{self.name}' takes uploads, so it needs the file types it accepts (accept), such as .csv"
            )
        return self


class WorkflowOutputSpec(WorkflowVariableSpec):
    """One output a run produces, read from the run's final runtime variables."""

    source: str = Field(
        description=(
            "Where the value is in the run's final runtime variables, as a dot path: a variable name, then keys "
            "or list indexes, such as 'collect_outputs.outputs.matched_items'"
        )
    )
    group: Optional[str] = Field(default=None, description="The heading the output is listed under")
    display: Optional[OutputDisplay] = Field(default=None, description="How the output is laid out")
    pinned: bool = Field(
        default=False,
        description="Whether run lists show this output in a column of its own: numbers, booleans and text",
    )

    @field_validator("source")
    @classmethod
    def _check_source(cls, source: str) -> str:
        segments = (source or "").split(".")
        if not source or not all(_SOURCE_SEGMENT_PATTERN.match(segment) for segment in segments):
            raise ValueError(
                f"'{source}' isn't a usable source: name a runtime variable, then any keys or list indexes, "
                "separated by dots"
            )
        if not NAME_PATTERN.match(segments[0]):
            raise ValueError(f"'{source}' must start with a runtime variable's name")
        return source

    @model_validator(mode="after")
    def _check_pinned(self) -> "WorkflowOutputSpec":
        if self.pinned and self.type not in PINNABLE_TYPES:
            raise ValueError(f"'{self.name}' is pinned, so it must be a number, a boolean or text")
        return self

    @property
    def source_segments(self) -> List[str]:
        """The source path split into its variable name and the keys or indexes after it."""
        return self.source.split(".")


class WorkflowInterface(BaseModel):
    """The inputs a workflow takes and the outputs its runs produce, in the order the run page lists them."""

    inputs: List[WorkflowInputSpec] = Field(default_factory=list, description="What a caller provides")
    outputs: List[WorkflowOutputSpec] = Field(default_factory=list, description="What a run produces")

    @model_validator(mode="after")
    def _check_interface(self) -> "WorkflowInterface":
        _refuse_duplicates("input", [spec.name for spec in self.inputs])
        _refuse_duplicates("output", [spec.name for spec in self.outputs])
        titles = [spec.name for spec in self.inputs if spec.use_as_run_title]
        if len(titles) > 1:
            raise ValueError(f"Only one input can name the run; {', '.join(titles)} all do")
        pinned = [spec.name for spec in self.outputs if spec.pinned]
        if len(pinned) > MAX_PINNED_OUTPUTS:
            raise ValueError(f"At most {MAX_PINNED_OUTPUTS} outputs can be pinned; {', '.join(pinned)} are")
        return self

    def input_named(self, name: str) -> Optional[WorkflowInputSpec]:
        """The input called ``name``, if the interface declares one."""
        return next((spec for spec in self.inputs if spec.name == name), None)

    def output_named(self, name: str) -> Optional[WorkflowOutputSpec]:
        """The output called ``name``, if the interface declares one."""
        return next((spec for spec in self.outputs if spec.name == name), None)

    @property
    def run_title_input(self) -> Optional[WorkflowInputSpec]:
        """The input whose value names a run, if one is chosen."""
        return next((spec for spec in self.inputs if spec.use_as_run_title), None)

    @property
    def pinned_outputs(self) -> List[WorkflowOutputSpec]:
        """The outputs run lists show in columns of their own, in declared order."""
        return [spec for spec in self.outputs if spec.pinned]

    @property
    def is_empty(self) -> bool:
        """Whether nothing is declared, so the run page falls back to inferring inputs and outputs."""
        return not self.inputs and not self.outputs


def url_template_problem(template: str) -> Optional[str]:
    """What is wrong with an external link's URL template, as the end of a sentence; None when nothing is.

    The template must be https, name a host, and hold ``{value}`` only where a value can't change where the link
    goes: in its path, query or fragment, never in its scheme or host (which includes any user, password or port).
    """
    if len(template) > MAX_URL_TEMPLATE_CHARS:
        return f"is longer than {MAX_URL_TEMPLATE_CHARS} characters"
    if _WHITESPACE_OR_CONTROL.search(template):
        return "can't contain spaces or control characters"
    if not template.lower().startswith("https://"):
        return "must start with https://"
    try:
        parts = urlsplit(template)
        host = parts.hostname
    except ValueError:
        return "must name a host after https://"
    if VALUE_PLACEHOLDER in parts.scheme or VALUE_PLACEHOLDER in parts.netloc:
        return (
            f"can't put {VALUE_PLACEHOLDER} in the scheme or host; the value may only fill the path, query or fragment"
        )
    if not host:
        return "must name a host after https://"
    if VALUE_PLACEHOLDER not in template:
        return f"must contain {VALUE_PLACEHOLDER}, where the value goes"
    return None


def external_link(template: Optional[str], value: Any) -> Optional[str]:
    """The link an external reference's value opens: its template with every ``{value}`` replaced by the value,
    percent-encoded as one URL component with nothing left unescaped. None for a value that is missing, blank, or not
    text or a whole number, and for a template that isn't usable."""
    if not template or url_template_problem(template) is not None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value).strip()
    if not text:
        return None
    return template.replace(VALUE_PLACEHOLDER, quote(text, safe=""))


def _refuse_duplicates(kind: str, names: List[str]) -> None:
    seen, repeated = set(), []
    for name in names:
        if name in seen and name not in repeated:
            repeated.append(name)
        seen.add(name)
    if repeated:
        raise ValueError(f"Each {kind} needs its own name; {', '.join(repeated)} is used more than once")
