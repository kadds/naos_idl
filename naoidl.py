#!/usr/bin/env python3
"""Small, deterministic NaoIDL compiler used by the NaOS tree.

The grammar is parsed by Lark and transformed into a semantic manifest and a
freestanding C++ binding whose value fields are encoded explicitly in little
endian. The generated manifest describes the schema consumed by the bindings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable

try:
    from lark import Lark, Transformer, UnexpectedInput, v_args
except ModuleNotFoundError as error:
    if error.name != "lark":
        raise
    raise SystemExit("naoidl.py requires lark; install idl/requirements.txt") from error

try:
    from jinja2 import Environment, FileSystemLoader, StrictUndefined
except ModuleNotFoundError as error:
    if error.name != "jinja2":
        raise
    raise SystemExit("naoidl.py requires jinja2; install idl/requirements.txt") from error


TEMPLATE_DIR = pathlib.Path(__file__).resolve().parent / "templates" / "cpp" / "naoidl"
RUST_TEMPLATE_DIR = pathlib.Path(__file__).resolve().parent / "templates" / "rust" / "naoidl"
TEMPLATE_ENVIRONMENT = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    undefined=StrictUndefined,
    autoescape=False,
    keep_trailing_newline=True,
    trim_blocks=True,
    lstrip_blocks=True,
)
RUST_TEMPLATE_ENVIRONMENT = Environment(
    loader=FileSystemLoader(str(RUST_TEMPLATE_DIR)),
    undefined=StrictUndefined,
    autoescape=False,
    keep_trailing_newline=True,
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_template(template_name: str, **context: Any) -> str:
    rendered = TEMPLATE_ENVIRONMENT.get_template(template_name).render(**context)
    return re.sub(r"\n{3,}", "\n\n", rendered)


def render_rust_template(template_name: str, **context: Any) -> str:
    rendered = RUST_TEMPLATE_ENVIRONMENT.get_template(template_name).render(**context)
    return re.sub(r"\n{3,}", "\n\n", rendered)


class IdlError(Exception):
    pass


NAOIDL_MAX_METHOD_ID = 256

# Manifest contract version. Version 2 adds per-method concurrency/error sets,
# the per-protocol named-rights table and persisted reserved-method names.
NAOIDL_MANIFEST_FORMAT = 2

# Universal meta rights carried by na_resource_disposition_t.rights /
# na_handle_info_t.meta_rights.  These are the only rights the disposition
# channel can enforce; every other named right is protocol-local.
META_RIGHTS = {
    "duplicate": {"cpp": "NA_RIGHT_DUPLICATE", "rust": "sys::RIGHT_DUPLICATE", "bit": 1 << 0},
    "transfer": {"cpp": "NA_RIGHT_TRANSFER", "rust": "sys::RIGHT_TRANSFER", "bit": 1 << 1},
    "wait": {"cpp": "NA_RIGHT_WAIT", "rust": "sys::RIGHT_WAIT", "bit": 1 << 2},
    "inspect": {"cpp": "NA_RIGHT_INSPECT", "rust": "sys::RIGHT_INSPECT", "bit": 1 << 3},
}

# Registry of every named protocol right referenced by schemas in this
# tree.  This is the single source of truth for BOTH backends: C++ emits
# the `cpp` macro, Rust emits `rust` when present or `(1 << bit)`.  Method
# @rights(...) and resource-field declared rights must resolve here; an
# unknown name is a hard compile error in both backends.  Bits follow the
# frozen tables in doc/VFS_BLOCK_DEVICE_ADR.md §6 and naos/abi.h.
NAMED_RIGHTS = {
    "terminal_read": {"cpp": "NA_TERMINAL_RIGHT_READ", "rust": "sys::TERMINAL_RIGHT_READ", "bit": 1 << 8},
    "terminal_write": {"cpp": "NA_TERMINAL_RIGHT_WRITE", "rust": "sys::TERMINAL_RIGHT_WRITE", "bit": 1 << 9},
    "terminal_control": {"cpp": "NA_TERMINAL_RIGHT_CONTROL", "rust": None, "bit": 1 << 10},
    "terminal_watch": {"cpp": "NA_TERMINAL_RIGHT_WATCH", "rust": None, "bit": 1 << 11},
    "terminal_admin": {"cpp": "NA_TERMINAL_RIGHT_ADMIN", "rust": None, "bit": 1 << 12},
    "terminal_console_master": {
        "cpp": "NA_TERMINAL_RIGHT_CONSOLE_MASTER",
        "rust": "sys::TERMINAL_RIGHT_CONSOLE_MASTER",
        "bit": 1 << 13,
    },
    "service_directory_admin": {"cpp": "NA_SERVICE_DIRECTORY_RIGHT_ADMIN", "rust": None, "bit": 1 << 1},
    "service_directory_system_manager": {
        "cpp": "NA_SERVICE_DIRECTORY_RIGHT_SYSTEM_MANAGER", "rust": None, "bit": 1 << 3,
    },
    "service_directory_create_view": {
        "cpp": "NA_SERVICE_DIRECTORY_RIGHT_CREATE_VIEW",
        "rust": "sys::SERVICE_DIRECTORY_RIGHT_CREATE_VIEW",
        "bit": 1 << 4,
    },
    "service_directory_observe": {
        "cpp": "NA_SERVICE_DIRECTORY_RIGHT_OBSERVE",
        "rust": "sys::SERVICE_DIRECTORY_RIGHT_OBSERVE",
        "bit": 1 << 7,
    },
    "process_wait": {"cpp": "NA_PROCESS_RIGHT_WAIT", "rust": None, "bit": 1 << 0},
    "process_inspect": {"cpp": "NA_PROCESS_RIGHT_INSPECT", "rust": None, "bit": 1 << 1},
    "process_job_control": {"cpp": "NA_PROCESS_RIGHT_JOB_CONTROL", "rust": None, "bit": 1 << 2},
    "process_start": {"cpp": "NA_PROCESS_RIGHT_START", "rust": None, "bit": 1 << 3},
    "process_image_inspect": {"cpp": "NA_PROCESS_RIGHT_IMAGE_INSPECT", "rust": None, "bit": 1 << 5},
    "process_debug_observe": {"cpp": "NA_PROCESS_RIGHT_DEBUG_OBSERVE", "rust": None, "bit": 1 << 6},
    "process_load_module": {"cpp": "NA_PROCESS_RIGHT_LOAD_MODULE", "rust": None, "bit": 1 << 7},
    "process_profile": {"cpp": "NA_PROCESS_RIGHT_PROFILE", "rust": None, "bit": 1 << 8},
    "process_profile_kernel": {"cpp": "NA_PROCESS_RIGHT_PROFILE_KERNEL", "rust": None, "bit": 1 << 9},
    "process_sched_control": {"cpp": "NA_PROCESS_RIGHT_SCHED_CONTROL", "rust": None, "bit": 1 << 10},
    "process_sched_elevate": {"cpp": "NA_PROCESS_RIGHT_SCHED_ELEVATE", "rust": None, "bit": 1 << 11},
    "process_terminate": {"cpp": "NA_PROCESS_RIGHT_TERMINATE", "rust": None, "bit": 1 << 4},
    "system_status_inspect": {"cpp": "NA_SYSTEM_STATUS_RIGHT_INSPECT", "rust": None, "bit": 1 << 27},
    "system_status_process_list": {
        "cpp": "NA_SYSTEM_STATUS_RIGHT_PROCESS_LIST", "rust": None, "bit": 1 << 42,
    },
    "system_status_process_control": {
        "cpp": "NA_SYSTEM_STATUS_RIGHT_PROCESS_CONTROL", "rust": None, "bit": 1 << 44,
    },
    "system_info_inspect": {"cpp": "NA_SYSTEM_INFO_RIGHT_INSPECT", "rust": None, "bit": 1 << 40},
    "system_info_publish": {"cpp": "NA_SYSTEM_INFO_RIGHT_PUBLISH", "rust": None, "bit": 1 << 41},
    # Directional memory-object permissions: resource fields distinguish
    # read-only buffers from writable ones through these names.
    "memory_object_read": {"cpp": "NA_MEMORY_RIGHT_READ", "rust": None, "bit": 1 << 0},
    "memory_object_write": {"cpp": "NA_MEMORY_RIGHT_WRITE", "rust": None, "bit": 1 << 1},
    "memory_object_map": {"cpp": "NA_MEMORY_RIGHT_MAP", "rust": None, "bit": 1 << 2},
    "memory_object_info": {"cpp": "NA_MEMORY_RIGHT_INFO", "rust": None, "bit": 1 << 3},
    "memory_object_seal": {"cpp": "NA_MEMORY_RIGHT_SEAL", "rust": None, "bit": 1 << 4},
    "display_writer": {"cpp": "NA_DISPLAY_RIGHT_WRITER", "rust": None, "bit": 1 << 3},
    "block_inspect": {"cpp": "NA_BLOCK_DEVICE_RIGHT_INSPECT", "rust": None, "bit": 1 << 13},
    "block_read": {"cpp": "NA_BLOCK_DEVICE_RIGHT_READ", "rust": None, "bit": 1 << 14},
    "block_write": {"cpp": "NA_BLOCK_DEVICE_RIGHT_WRITE", "rust": None, "bit": 1 << 15},
    "block_flush": {"cpp": "NA_BLOCK_DEVICE_RIGHT_FLUSH", "rust": None, "bit": 1 << 16},
    "block_discard": {"cpp": "NA_BLOCK_DEVICE_RIGHT_DISCARD", "rust": None, "bit": 1 << 17},
    "vfs_lookup": {"cpp": "NA_VFS_RIGHT_LOOKUP", "rust": None, "bit": 1 << 18},
    "vfs_mount": {"cpp": "NA_VFS_RIGHT_MOUNT", "rust": None, "bit": 1 << 19},
    "vfs_inspect": {"cpp": "NA_VFS_RIGHT_INSPECT", "rust": None, "bit": 1 << 20},
    "namespace_route": {"cpp": "NA_NAMESPACE_BINDING_RIGHT_ROUTE", "rust": None, "bit": 1 << 21},
    "mount_control": {"cpp": "NA_MOUNT_CONTROL_RIGHT_CONTROL", "rust": None, "bit": 1 << 22},
    "block_factory_inspect": {"cpp": "NA_BLOCK_DEVICE_FACTORY_RIGHT_INSPECT", "rust": None, "bit": 1 << 23},
    "block_factory_acquire": {"cpp": "NA_BLOCK_DEVICE_FACTORY_RIGHT_ACQUIRE", "rust": None, "bit": 1 << 24},
    "mount_ticket_control": {"cpp": "NA_MOUNT_TICKET_RIGHT_CONTROL", "rust": None, "bit": 1 << 25},
    "mutation_ticket_control": {"cpp": "NA_MUTATION_TICKET_RIGHT_CONTROL", "rust": None, "bit": 1 << 26},
    "rtc_admin": {"cpp": "NA_RTC_RIGHT_ADMIN", "rust": "sys::RTC_RIGHT_ADMIN", "bit": 1 << 43},
    "pci_function_route_interrupt": {"cpp": "NA_PCI_FUNCTION_RIGHT_ROUTE_INTERRUPT", "rust": None, "bit": 1 << 28},
    "pci_function_read_config": {"cpp": "NA_PCI_FUNCTION_RIGHT_READ_CONFIG", "rust": None, "bit": 1 << 33},
    "pci_function_grant_driver": {"cpp": "NA_PCI_FUNCTION_RIGHT_GRANT_DRIVER", "rust": None, "bit": 1 << 34},
    "pci_function_open_bar": {"cpp": "NA_PCI_FUNCTION_RIGHT_OPEN_BAR", "rust": None, "bit": 1 << 35},
    "pci_function_create_dma_domain": {"cpp": "NA_PCI_FUNCTION_RIGHT_CREATE_DMA_DOMAIN", "rust": None, "bit": 1 << 36},
    "pci_function_bind_device_resources": {"cpp": "NA_PCI_FUNCTION_RIGHT_BIND_DEVICE_RESOURCES", "rust": None, "bit": 1 << 37},
    "pci_block_catalog_list": {"cpp": "NA_PCI_BLOCK_CATALOG_RIGHT_LIST", "rust": None, "bit": 1 << 38},
    "pci_block_catalog_open": {"cpp": "NA_PCI_BLOCK_CATALOG_RIGHT_OPEN", "rust": None, "bit": 1 << 39},
    "interrupt_source_bind": {"cpp": "NA_INTERRUPT_SOURCE_RIGHT_BIND", "rust": None, "bit": 1 << 29},
    "interrupt_source_wait": {"cpp": "NA_INTERRUPT_SOURCE_RIGHT_WAIT", "rust": None, "bit": 1 << 30},
    "interrupt_source_mask": {"cpp": "NA_INTERRUPT_SOURCE_RIGHT_MASK", "rust": None, "bit": 1 << 31},
    "interrupt_source_ack": {"cpp": "NA_INTERRUPT_SOURCE_RIGHT_ACK", "rust": None, "bit": 1 << 32},
}

# Named rights whose NA_* C++ macros are DEFINED by the generated headers
# (emitted per protocol from this registry) instead of naos/include/naos/abi.h.
# The registry stays the single source for the bit values; abi.h must not
# re-declare any name in this set.  check-collisions enforces that every
# name here is actually referenced by some schema, so a registry typo can
# never silently drop a macro from the generated UAPI surface.
UAPI_DEFINED_RIGHTS = frozenset({
    "block_inspect", "block_read", "block_write", "block_flush", "block_discard",
    "vfs_lookup", "vfs_mount", "vfs_inspect",
    "namespace_route", "mount_control",
    "block_factory_inspect", "block_factory_acquire",
    "mount_ticket_control", "mutation_ticket_control",
    "system_status_inspect",
    "system_status_process_list",
    "system_status_process_control",
    "system_info_inspect",
    "system_info_publish",
    "pci_function_route_interrupt", "pci_function_read_config", "pci_function_grant_driver",
    "pci_function_open_bar", "pci_function_create_dma_domain", "pci_function_bind_device_resources",
    "pci_block_catalog_list", "pci_block_catalog_open",
    "interrupt_source_bind", "interrupt_source_wait",
    "interrupt_source_mask", "interrupt_source_ack",
})

def validate_uapi_right_coverage() -> None:
    """Every UAPI_DEFINED_RIGHTS entry must be referenced by a schema."""
    referenced: set[str] = set()
    root = pathlib.Path(__file__).resolve().parent
    for directory in IDL_SCHEMA_DIRS:
        for path in sorted((root / directory).glob("*.naidl")):
            referenced.update(item["name"] for item in manifest_for(path)["named_rights"])
    missing = sorted(UAPI_DEFINED_RIGHTS - referenced)
    if missing:
        raise IdlError(f"UAPI_DEFINED_RIGHTS names unused by any schema: {missing}")

# Capability scope registry.  There is deliberately no hand-maintained
# name->number table: scopes are derived from the tree's own schemas,
# where every protocol declares @scope(N) plus its UAPI/scope macro
# names.  The literal scope name `resource` is the documented
# generic-resource wildcard: generated validators deliberately do not
# exact-match a scope for it because any protocol scope is acceptable;
# metadata validation passes expected_scope 0, which both runtimes treat
# as "any scope".  Any other unmapped scope name is a hard compile
# error -- validators are never silently weakened.
IDL_SCHEMA_DIRS = ("system", "internal")
_PROTOCOL_ANNOTATION_RE = re.compile(r"@(\w+)\(([^()]*)\)")
_PROTOCOL_HEADER_RE = re.compile(r"^protocol\s+(\w+)\s+([^{]*)", re.M)


def protocol_scope_registry() -> dict[str, tuple[str, int]]:
    """Derive name -> (C++ macro expression, numeric value) from the schemas.

    The key is the snake_case protocol name (the spelling resource-field
    annotations use, e.g. `client_end<terminal_master>`); the C++ macro
    comes from @scope_name falling back to @uapi_name, and the numeric
    value is @scope.  Scope numbers are global, so a number declared by
    two schemas is rejected here before anything can be generated.
    """
    cached = getattr(protocol_scope_registry, "_registry", None)
    if cached is not None:
        return cached
    registry: dict[str, tuple[str, int]] = {}
    root = pathlib.Path(__file__).resolve().parent
    for directory in IDL_SCHEMA_DIRS:
        for path in sorted((root / directory).glob("*.naidl")):
            header = _PROTOCOL_HEADER_RE.search(path.read_text(encoding="utf-8"))
            if header is None:
                raise IdlError(f"{path}: no protocol declaration")
            name = header.group(1)
            annotations = dict(_PROTOCOL_ANNOTATION_RE.findall(header.group(2)))
            if "scope" not in annotations:
                raise IdlError(f"{path}: protocol {name} does not declare @scope(N)")
            value = int(annotations["scope"])
            uapi = unquote(annotations["uapi_name"]) if "uapi_name" in annotations else name
            scope_name = unquote(annotations["scope_name"]) if "scope_name" in annotations else uapi
            entry = (f"NA_SCOPE_{macro_name(scope_name)}", value)
            key = rust_module_name(name)
            previous = registry.get(key)
            if previous is not None and previous != entry:
                raise IdlError(f"{path}: protocol {name} redeclares scope {previous} as {entry}")
            registry[key] = entry
    protocol_scope_registry._registry = registry
    return registry

# Canonical POSIX errno values used by @errors(...) declarations.  The
# kernel attaches negative POSIX errnos to typed failures; unknown error
# names are hard compile errors so manifests never contradict abi.h.
ERRNO_VALUES = {
    "EPERM": 1, "ENOENT": 2, "ESRCH": 3, "EINTR": 4, "EIO": 5, "ENXIO": 6, "E2BIG": 7,
    "ENOEXEC": 8, "EBADF": 9, "ECHILD": 10, "EAGAIN": 11, "EWOULDBLOCK": 11, "ENOMEM": 12, "EACCES": 13,
    "EFAULT": 14, "ENOTBLK": 15, "EBUSY": 16, "EEXIST": 17, "EXDEV": 18, "ENODEV": 19,
    "ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22, "ENFILE": 23, "EMFILE": 24, "ENOTTY": 25,
    "EFBIG": 27, "ENOSPC": 28, "ESPIPE": 29, "EROFS": 30, "EMLINK": 31, "EPIPE": 32,
    "EDOM": 33, "ERANGE": 34, "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOSYS": 38,
    "ENOTEMPTY": 39, "ELOOP": 40, "EIDRM": 43, "EOVERFLOW": 75, "EPROTO": 71, "EMSGSIZE": 90,
    "ENOTSOCK": 88, "EDESTADDRREQ": 89, "EPROTOTYPE": 91, "ENOPROTOOPT": 92, "EPROTONOSUPPORT": 93,
    "EOPNOTSUPP": 95, "ENOTSUP": 95, "EAFNOSUPPORT": 97, "EADDRINUSE": 98, "EADDRNOTAVAIL": 99,
    "ENETDOWN": 100, "ENETUNREACH": 101, "ECONNABORTED": 103, "ECONNRESET": 104, "ENOBUFS": 105,
    "EISCONN": 106, "ENOTCONN": 107, "ETIMEDOUT": 110, "ECONNREFUSED": 111, "EALREADY": 114,
    "ESTALE": 116,
}



def errno_value(name: str) -> int:
    try:
        return ERRNO_VALUES[name]
    except KeyError:
        raise IdlError(f"unknown error name {name!r}: not in ERRNO_VALUES") from None


def unquote(value: str) -> str:
    try:
        return json.loads(value)
    except json.JSONDecodeError as error:
        raise IdlError(f"invalid string literal {value!r}: {error}") from error


@dataclass
class Type:
    name: str
    bound: int | None = None
    element: "Type | None" = None
    scope: str | None = None
    rights: list[str] = field(default_factory=list)
    ownership: str | None = None

    def to_json(self) -> dict[str, Any]:
        result: dict[str, Any] = {"kind": self.name}
        if self.bound is not None:
            result["bound"] = self.bound
        if self.element is not None:
            result["element"] = self.element.to_json()
        if self.scope is not None:
            result["scope"] = self.scope
        if self.rights or self.name in {"handle", "client_end", "server_end", "kernel_view"}:
            result["rights"] = list(self.rights)
        if self.ownership is not None:
            result["ownership"] = self.ownership
        return result


@dataclass
class Field:
    name: str
    ordinal: int
    type: Type
    annotations: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "id": self.ordinal,
            "type": self.type.to_json(),
            "annotations": self.annotations,
        }


@dataclass
class Method:
    name: str
    ordinal: int
    request: list[Field]
    response: list[Field]
    annotations: dict[str, Any] = field(default_factory=dict)
    request_reserved: list[int] = field(default_factory=list)
    response_reserved: list[int] = field(default_factory=list)
    concurrent: bool = False
    errors: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "id": self.ordinal,
            "request": [item.to_json() for item in self.request],
            "response": [item.to_json() for item in self.response],
            "annotations": self.annotations,
            "request_reserved": sorted(self.request_reserved),
            "response_reserved": sorted(self.response_reserved),
            # Per-endpoint execution is serial by default; @concurrent marks
            # a method whose handler permits re-entrant invocation.
            "concurrent": self.concurrent,
            "errors": list(self.errors),
        }


@dataclass
class ReservedMethod:
    ordinal: int
    name: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {"id": self.ordinal, "name": self.name}


@dataclass
class Protocol:
    library: str
    name: str
    uuid: str
    revision: int
    features: int
    annotations: dict[str, Any]
    structs: list[dict[str, Any]]
    enums: list[dict[str, Any]]
    methods: list[Method]
    reserved: list[int] = field(default_factory=list)
    reserved_methods: list[ReservedMethod] = field(default_factory=list)

    def manifest(self, source_name: str) -> dict[str, Any]:
        methods = sorted((method.to_json() for method in self.methods), key=lambda item: item["id"])
        return {
            "format": NAOIDL_MANIFEST_FORMAT,
            "source": source_name,
            "library": self.library,
            "protocol": self.name,
            "uuid": self.uuid,
            "revision": self.revision,
            "features": self.features,
            "annotations": self.annotations,
            "structs": sorted(self.structs, key=lambda item: item["name"]),
            "enums": sorted(self.enums, key=lambda item: item["name"]),
            "methods": methods,
            "reserved": sorted(self.reserved),
            "reserved_methods": sorted(
                (entry.to_json() for entry in self.reserved_methods), key=lambda item: item["id"]
            ),
            # Per-protocol table of named rights referenced by this
            # protocol's methods and capability fields.
            "named_rights": protocol_named_rights(self),
        }
    # Include-chain file names relative to the defining schema's directory,
    # populated by parse_file.
    included: list[str] = field(default_factory=list)


IDL_GRAMMAR = r"""
start: library_decl include_decl* declaration* protocol_decl?
include_decl: "include" ESCAPED_STRING ";"
library_decl: "library" qualified_name ";"
?declaration: struct_decl | enum_decl
struct_decl: "struct" CNAME field_block ";"
enum_decl: _enum_kind CNAME annotations "{" enum_value* "}" ";"
_enum_kind: "enum" | "bits" | "error"
enum_value: CNAME annotations ";"
protocol_decl: "protocol" CNAME annotations "{" protocol_member* "}" ";"
?protocol_member: method_decl | reserved_method
method_decl: "method" CNAME annotations method_request "->" method_response ";"
method_request: field_block -> request_block
              | -> empty_request
method_response: field_block -> response_block
                | -> empty_response
reserved_method: "reserved" annotations ";"
field_block: "{" field_member* "}"
?field_member: field_decl | reserved_field
field_decl: type CNAME annotations ";"
reserved_field: "reserved" annotations ";"
annotations: annotation*
annotation: "@" CNAME -> flag_annotation
          | "@" CNAME "(" [annotation_values] ")" -> value_annotation
annotation_values: annotation_value ("," annotation_value)*
?annotation_value: ESCAPED_STRING -> string_value
                 | INT -> integer_value
                 | CNAME -> identifier_value
type: PRIMITIVE -> primitive_type
    | "bytes" "<" INT ">" -> bytes_type
    | "string" "<" INT ">" -> string_type
    | "string" -> unbounded_string_type
    | "vector" "<" type "," INT ">" -> vector_type
    | "array" "<" type "," INT ">" -> array_type
    | handle_type
    | client_end_type
    | server_end_type
    | kernel_view_type
    | CNAME -> named_type
handle_type: "handle" "<" CNAME "," rights ["," OWNERSHIP] ">"
client_end_type: "client_end" "<" CNAME "," rights ["," OWNERSHIP] ">"
server_end_type: "server_end" "<" CNAME "," rights ["," OWNERSHIP] ">"
kernel_view_type: "kernel_view" "<" CNAME "," rights ["," OWNERSHIP] ">"
rights: CNAME ("+" CNAME)* -> rights_nonempty
      | -> rights_empty
qualified_name: CNAME ("." CNAME)*
PRIMITIVE: "bool" | "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" | "f32" | "f64"
OWNERSHIP: "move" | "duplicate"
%import common.CNAME
%import common.ESCAPED_STRING
%import common.INT
%import common.WS
%ignore WS
%ignore /#[^\n]*/
%ignore /\/\/[^\n]*/
"""


@dataclass
class FieldNode:
    name: str
    type_: Type
    annotations: dict[str, Any]
    line: int
    column: int


@dataclass
class ReservedNode:
    annotations: dict[str, Any]
    line: int
    column: int


@dataclass
class FieldBlock:
    fields: list[FieldNode]
    reserved: list[ReservedNode]


@dataclass
class EnumValueNode:
    name: str
    annotations: dict[str, Any]
    line: int
    column: int


@dataclass
class StructNode:
    name: str
    fields: FieldBlock


@dataclass
class EnumNode:
    name: str
    values: list[EnumValueNode]
    annotations: dict[str, Any] = field(default_factory=dict)


@dataclass
class MethodNode:
    name: str
    annotations: dict[str, Any]
    request: FieldBlock
    response: FieldBlock
    line: int
    column: int


@dataclass
class ProtocolNode:
    name: str
    annotations: dict[str, Any]
    members: list[MethodNode | ReservedNode]
    line: int
    column: int


@dataclass
class IncludeNode:
    path: str
    line: int
    column: int

@dataclass
class DocumentNode:
    library: str
    declarations: list[StructNode | EnumNode]
    protocol: ProtocolNode | None
    includes: list[IncludeNode] = field(default_factory=list)
    # Transitive include-file provenance recorded by load_document:
    # every resolved include target of the root document, depth-first in
    # declaration order.
    included: list[pathlib.Path] = field(default_factory=list)


class AstBuilder(Transformer):
    @staticmethod
    def _position(meta: Any) -> tuple[int, int]:
        return meta.line, meta.column

    @v_args(meta=True, inline=True)
    def include_decl(self, meta: Any, path: Any) -> IncludeNode:
        line, column = self._position(meta)
        return IncludeNode(unquote(str(path)), line, column)

    def start(self, items: list[Any]) -> DocumentNode:
        library = items[0]
        rest = items[1:]
        # The trailing protocol is optional (pure fragments); only strip it
        # when it actually is one, never the last declaration.
        protocol = rest[-1] if rest and isinstance(rest[-1], ProtocolNode) else None
        if protocol is not None:
            rest = rest[:-1]
        includes = [item for item in rest if isinstance(item, IncludeNode)]
        declarations = [item for item in rest if not isinstance(item, IncludeNode)]
        return DocumentNode(library, declarations, protocol, includes)

    def library_decl(self, items: list[Any]) -> str:
        return items[0]

    def qualified_name(self, items: list[Any]) -> str:
        return ".".join(str(item) for item in items)

    @v_args(meta=True, inline=True)
    def struct_decl(self, meta: Any, name: Any, fields: FieldBlock) -> StructNode:
        return StructNode(str(name), fields)

    @v_args(inline=True)
    def enum_decl(self, name: Any, annotations: dict[str, Any], *values: EnumValueNode) -> EnumNode:
        return EnumNode(str(name), list(values), annotations)

    @v_args(meta=True, inline=True)
    def protocol_decl(
        self, meta: Any, name: Any, annotations: dict[str, Any], *members: MethodNode | ReservedNode
    ) -> ProtocolNode:
        line, column = self._position(meta)
        return ProtocolNode(str(name), annotations, list(members), line, column)

    @v_args(meta=True, inline=True)
    def method_decl(
        self,
        meta: Any,
        name: Any,
        annotations: dict[str, Any],
        request: FieldBlock,
        response: FieldBlock,
    ) -> MethodNode:
        line, column = self._position(meta)
        return MethodNode(str(name), annotations, request, response, line, column)

    @v_args(meta=True, inline=True)
    def reserved_method(self, meta: Any, annotations: dict[str, Any]) -> ReservedNode:
        line, column = self._position(meta)
        return ReservedNode(annotations, line, column)

    def request_block(self, items: list[Any]) -> FieldBlock:
        return items[0]

    def empty_request(self, _items: list[Any]) -> FieldBlock:
        return FieldBlock([], [])

    def response_block(self, items: list[Any]) -> FieldBlock:
        return items[0]

    def empty_response(self, _items: list[Any]) -> FieldBlock:
        return FieldBlock([], [])

    @v_args(inline=True)
    def field_block(self, *members: FieldNode | ReservedNode) -> FieldBlock:
        fields = [member for member in members if isinstance(member, FieldNode)]
        reserved = [member for member in members if isinstance(member, ReservedNode)]
        return FieldBlock(fields, reserved)

    @v_args(meta=True, inline=True)
    def field_decl(self, meta: Any, type_: Type, name: Any, annotations: dict[str, Any]) -> FieldNode:
        line, column = self._position(meta)
        return FieldNode(str(name), type_, annotations, line, column)

    @v_args(meta=True, inline=True)
    def reserved_field(self, meta: Any, annotations: dict[str, Any]) -> ReservedNode:
        line, column = self._position(meta)
        return ReservedNode(annotations, line, column)

    @v_args(meta=True, inline=True)
    def enum_value(self, meta: Any, name: Any, annotations: dict[str, Any]) -> EnumValueNode:
        line, column = self._position(meta)
        return EnumValueNode(str(name), annotations, line, column)

    @v_args(inline=True)
    def annotations(self, *items: tuple[str, Any]) -> dict[str, Any]:
        return dict(items)

    @v_args(inline=True)
    def flag_annotation(self, name: Any) -> tuple[str, Any]:
        return str(name), True

    def value_annotation(self, items: list[Any]) -> tuple[str, Any]:
        values = items[1] if len(items) == 2 else []
        return str(items[0]), values[0] if len(values) == 1 else values

    def annotation_values(self, items: list[Any]) -> list[Any]:
        return items

    @v_args(inline=True)
    def string_value(self, value: Any) -> str:
        return unquote(str(value))

    @v_args(inline=True)
    def integer_value(self, value: Any) -> int:
        return int(str(value), 0)

    @v_args(inline=True)
    def identifier_value(self, value: Any) -> str:
        return str(value)

    @v_args(inline=True)
    def primitive_type(self, name: Any) -> Type:
        return Type("u8" if str(name) == "bool" else str(name))

    @v_args(inline=True)
    def bytes_type(self, bound: Any) -> Type:
        return Type("bytes", bound=int(str(bound), 0))

    @v_args(inline=True)
    def string_type(self, bound: Any) -> Type:
        return Type("string", bound=int(str(bound), 0))

    @v_args(inline=True)
    def unbounded_string_type(self) -> Type:
        return Type("string")

    @v_args(inline=True)
    def vector_type(self, element: Type, bound: Any) -> Type:
        return Type("vector", bound=int(str(bound), 0), element=element)

    @v_args(inline=True)
    def array_type(self, element: Type, bound: Any) -> Type:
        return Type("array", bound=int(str(bound), 0), element=element)

    @staticmethod
    def _capability_type(kind: str, items: list[Any]) -> Type:
        scope = str(items[0])
        rights = sorted(str(right) for right in items[1])
        ownership = str(items[2]) if len(items) == 3 else "move"
        return Type(kind, scope=scope, rights=rights, ownership=ownership)

    def handle_type(self, items: list[Any]) -> Type:
        return self._capability_type("handle", items)

    def client_end_type(self, items: list[Any]) -> Type:
        return self._capability_type("client_end", items)

    def server_end_type(self, items: list[Any]) -> Type:
        return self._capability_type("server_end", items)

    def kernel_view_type(self, items: list[Any]) -> Type:
        return self._capability_type("kernel_view", items)

    @v_args(inline=True)
    def rights_nonempty(self, first: Any, *rest: Any) -> list[str]:
        return [str(first), *(str(item) for item in rest)]

    def rights_empty(self, *_args: Any) -> list[str]:
        return []

    @v_args(inline=True)
    def named_type(self, name: Any) -> Type:
        return Type(str(name))

    def type(self, items: list[Type]) -> Type:
        return items[0]


IDL_PARSER = Lark(
    IDL_GRAMMAR,
    parser="lalr",
    lexer="contextual",
    maybe_placeholders=False,
    propagate_positions=True,
)


def _semantic_error(message: str, node: Any) -> IdlError:
    line = getattr(node, "line", 0)
    column = getattr(node, "column", 0)
    return IdlError(f"{message} at {line}:{column}") if line else IdlError(message)


def _required_id(annotations: dict[str, Any], node: Any, description: str) -> int:
    value = annotations.pop("id", None)
    if not isinstance(value, int):
        raise _semantic_error(f"{description} requires @id(N)", node)
    return value


def _assert_unique_ids(items: Iterable[Field | Method], kind: str) -> None:
    ids = [item.ordinal for item in items]
    if len(ids) != len(set(ids)) or any(item_id <= 0 for item_id in ids):
        raise IdlError(f"{kind} IDs must be unique positive integers")


def _build_fields(block: FieldBlock) -> tuple[list[Field], list[int]]:
    fields: list[Field] = []
    for node in block.fields:
        if node.name.startswith("__"):
            raise _semantic_error(
                f"field {node.name}: names starting with '__' are reserved for generated code", node
            )
        _validate_type(node.type_, node)
        annotations = dict(node.annotations)
        fields.append(Field(node.name, _required_id(annotations, node, f"field {node.name}"), node.type_, annotations))
    reserved = [_required_id(dict(node.annotations), node, "reserved field") for node in block.reserved]
    _assert_unique_ids(fields, "field")
    if len(reserved) != len(set(reserved)) or any(item <= 0 for item in reserved):
        raise IdlError("reserved field IDs must be unique positive integers")
    if set(reserved) & {item.ordinal for item in fields}:
        raise IdlError("reserved field ID overlaps a field")
    return fields, sorted(reserved)


def _validate_right_name(name: str) -> None:
    if name not in META_RIGHTS and name not in NAMED_RIGHTS:
        raise IdlError(
            f"unknown right {name!r}: rights must be universal meta rights "
            f"({', '.join(sorted(META_RIGHTS))}) or registered named rights"
        )


def _validate_scope_name(name: str) -> None:
    if name != "resource" and name not in protocol_scope_registry():
        raise IdlError(f"unknown scope {name!r}: no schema in idl/system or idl/internal declares it")


def _validate_type(type_: Type, node: Any) -> None:
    bounds = {
        "bytes": (1, 65536),
        "string": (1, 65536),
        "vector": (1, 65536),
        "array": (1, 256),
    }
    capability_kinds = {"handle", "client_end", "server_end", "kernel_view"}
    if type_.name in {"bytes", "string", "vector", "array", *capability_kinds}:
        if type_.name in bounds:
            if type_.bound is None and type_.name == "string":
                pass
            elif type_.bound is None:
                raise _semantic_error(f"{type_.name} requires an explicit bound", node)
            else:
                lower, upper = bounds[type_.name]
                if not lower <= type_.bound <= upper:
                    raise _semantic_error(f"{type_.name} bound must be in {lower}..{upper}", node)
        elif type_.scope is None:
            raise _semantic_error(f"{type_.name} requires a scope and rights", node)
        else:
            # Capability fields must reference a mapped scope name and known
            # rights; unmapped names previously produced validators that
            # silently skipped checks.
            _validate_scope_name(type_.scope)
            for right in type_.rights:
                _validate_right_name(right)
    if type_.element is not None:
        _validate_type(type_.element, node)


def _build_struct(node: StructNode) -> dict[str, Any]:
    fields, reserved = _build_fields(node.fields)
    return {"name": node.name, "fields": [field.to_json() for field in fields], "reserved": reserved}


def _build_enum(node: EnumNode) -> dict[str, Any]:
    decl_annotations = dict(node.annotations)
    uapi_name = decl_annotations.pop("uapi_name", None)
    if uapi_name is not None and (
        not isinstance(uapi_name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", uapi_name)
    ):
        raise _semantic_error("@uapi_name must be a valid identifier string", node)
    if decl_annotations:
        raise _semantic_error(
            f"enum {node.name}: unknown declaration annotation "
            f"@{next(iter(decl_annotations))}", node
        )
    values: list[dict[str, Any]] = []
    for value_node in node.values:
        annotations = dict(value_node.annotations)
        value = _required_id(annotations, value_node, f"enum value {value_node.name}")
        values.append({"name": value_node.name, "id": value, "annotations": annotations})
    ids = [value["id"] for value in values]
    if len(ids) != len(set(ids)):
        raise IdlError(f"enum {node.name} has duplicate IDs")
    entry = {"name": node.name, "values": sorted(values, key=lambda item: item["id"])}
    if uapi_name is not None:
        entry["uapi_name"] = uapi_name
    return entry

def _build_protocol(document: DocumentNode) -> Protocol:
    annotations = dict(document.protocol.annotations)
    uuid = annotations.pop("uuid", None)
    revision = annotations.pop("revision", 1)
    features = annotations.pop("features", 0)
    if not isinstance(uuid, str) or not re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", uuid
    ):
        raise _semantic_error(
            'protocol requires explicit @uuid("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")', document.protocol
        )
    if not isinstance(revision, int) or revision <= 0 or not isinstance(features, int):
        raise _semantic_error("revision must be positive and features must be an integer", document.protocol)

    methods: list[Method] = []
    reserved: list[int] = []
    reserved_methods: list[ReservedMethod] = []
    for member in document.protocol.members:
        if isinstance(member, ReservedNode):
            member_annotations = dict(member.annotations)
            reserved_name = member_annotations.pop("uapi_name", None)
            if reserved_name is not None and (
                not isinstance(reserved_name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", reserved_name)
            ):
                raise _semantic_error("reserved @uapi_name must be a valid identifier string", member)
            ordinal = _required_id(member_annotations, member, "reserved method")
            if ordinal > NAOIDL_MAX_METHOD_ID:
                raise _semantic_error(f"method IDs must be in 1..{NAOIDL_MAX_METHOD_ID}", member)
            reserved.append(ordinal)
            reserved_methods.append(ReservedMethod(ordinal, reserved_name))
            continue
        request, request_reserved = _build_fields(member.request)
        response, response_reserved = _build_fields(member.response)
        method_annotations = dict(member.annotations)
        ordinal = _required_id(method_annotations, member, f"method {member.name}")
        if ordinal > NAOIDL_MAX_METHOD_ID or ordinal <= 0:
            raise _semantic_error(f"method IDs must be in 1..{NAOIDL_MAX_METHOD_ID}", member)
        concurrent = method_annotations.pop("concurrent", False)
        if concurrent is not True and concurrent is not False:
            raise _semantic_error("@concurrent must be a flag annotation without a value", member)
        declared_errors = method_annotations.pop("errors", [])
        if isinstance(declared_errors, str):
            declared_errors = [declared_errors]
        if not isinstance(declared_errors, list) or not all(isinstance(item, str) for item in declared_errors):
            raise _semantic_error("@errors expects identifiers: @errors(E1,E2,...)", member)
        unknown_errors = [item for item in declared_errors if item not in ERRNO_VALUES]
        if unknown_errors:
            raise _semantic_error(
                f"method {member.name}: unknown error name(s) {', '.join(sorted(unknown_errors))}; "
                "extend ERRNO_VALUES in idl/naoidl.py",
                member,
            )
        duplicate_rights = {item: declared_errors.count(item) for item in set(declared_errors)
                            if declared_errors.count(item) > 1}
        if duplicate_rights:
            raise _semantic_error(f"method {member.name}: duplicate error(s) {', '.join(sorted(duplicate_rights))}", member)
        methods.append(
            Method(member.name, ordinal, request, response, method_annotations, request_reserved,
                   response_reserved, bool(concurrent), sorted(set(declared_errors)))
        )
    _assert_unique_ids(methods, "method")
    if len(reserved) != len(set(reserved)) or any(item <= 0 for item in reserved):
        raise IdlError("reserved IDs must be unique positive integers")
    if set(reserved) & {item.ordinal for item in methods}:
        raise IdlError("reserved method ID overlaps a method")

    structs = [_build_struct(node) for node in document.declarations if isinstance(node, StructNode)]
    enums = [_build_enum(node) for node in document.declarations if isinstance(node, EnumNode)]
    return Protocol(document.library, document.protocol.name, uuid.lower(), revision, features, annotations,
                    structs, enums, methods, reserved, reserved_methods)


def protocol_named_rights(protocol: Protocol) -> list[dict[str, Any]]:
    """Collect the per-protocol named-rights table from method annotations
    and every capability field (including inside named structs)."""
    names: set[str] = set()

    def visit_type(type_json: dict[str, Any]) -> None:
        for right in type_json.get("rights", []):
            if right in NAMED_RIGHTS:
                names.add(right)
        if type_json.get("element") is not None:
            visit_type(type_json["element"])

    for method in protocol.methods:
        configured = method.annotations.get("rights", [])
        if isinstance(configured, str):
            configured = [configured]
        for right in configured:
            if right in NAMED_RIGHTS:
                names.add(right)
        for direction in ("request", "response"):
            for field_ in getattr(method, direction):
                visit_type(field_.type.to_json())
    for struct_ in protocol.structs:
        for field_ in struct_["fields"]:
            visit_type(field_["type"])
    return [{"name": name, "bit": NAMED_RIGHTS[name]["bit"]} for name in sorted(names)]


def _parse_text(path: pathlib.Path, source: str) -> DocumentNode:
    try:
        return AstBuilder().transform(IDL_PARSER.parse(source))
    except UnexpectedInput as error:
        raise IdlError(f"{path}: syntax error at {error.line}:{error.column}: {error}") from error


def load_document(path: pathlib.Path, _chain: tuple[pathlib.Path, ...] = ()) -> DocumentNode:
    """Parse one schema file, resolving `include` directives.

    Includes are resolved relative to the including file and may nest.
    Included files contribute their structs/enums only; the protocol stays
    one-per-file (a fragment legitimately has none).  Redefinitions across
    the merge and include cycles are hard errors.  The returned document's
    declarations are ordered: included declarations first (in include
    order), then the including file's own.
    """
    canonical = path.resolve()
    if canonical in _chain:
        cycle = " -> ".join(str(item) for item in (*_chain, canonical))
        raise IdlError(f"include cycle: {cycle}")
    document = _parse_text(path, path.read_text(encoding="utf-8"))
    merged: dict[str, StructNode | EnumNode] = {}

    def add(node: StructNode | EnumNode) -> None:
        previous = merged.get(node.name)
        if previous is not None:
            raise IdlError(
                f"{path}: redefinition of `{node.name}` (previously defined via includes or earlier declaration)"
            )
        merged[node.name] = node

    chain: list[pathlib.Path] = []
    for include in document.includes:
        target = (path.parent / include.path).resolve()
        if not target.is_file():
            raise IdlError(
                f"{path}:{include.line}:{include.column}: included file not found: {include.path}"
            )
        resolved = load_document(target, (*_chain, canonical))
        if resolved.library != document.library:
            raise IdlError(
                f"{path}: included file {include.path} declares library "
                f"`{resolved.library}`, expected `{document.library}`"
            )
        chain.append(target)
        chain.extend(resolved.included)
        for node in resolved.declarations:
            add(node)
    for node in document.declarations:
        add(node)
    return DocumentNode(document.library, list(merged.values()), document.protocol,
                        document.includes, chain)


def is_fragment(path: pathlib.Path) -> bool:
    """True when a parsed schema declares no protocol (pure fragment)."""
    return load_document(path).protocol is None


def parse_file(path: pathlib.Path) -> Protocol:
    document = load_document(path)
    if document.protocol is None:
        raise IdlError(f"{path}: no protocol declaration (pure fragment)")
    protocol = _build_protocol(document)
    root_dir = path.resolve().parent
    protocol.included = [os.path.relpath(item, root_dir) for item in document.included]
    return protocol

PRIMITIVE_SIZES = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "i8": 1, "i16": 2, "i32": 4, "i64": 8,
                   "f32": 4, "f64": 8}
RESOURCE_KINDS = {"handle", "client_end", "server_end", "kernel_view"}
NAOIDL_MAX_RESOURCES = 64


def resource_bound(type_: dict[str, Any], named_structs: dict[str, dict[str, Any]] | None = None,
                   stack: tuple[str, ...] = ()) -> int:
    """Return the maximum number of resource slots represented by a value."""
    named_structs = named_structs or {}
    kind = type_["kind"]
    if kind in RESOURCE_KINDS:
        return 1
    if kind in ("array", "vector"):
        return int(type_["bound"]) * resource_bound(type_["element"], named_structs, stack)
    struct_ = named_structs.get(kind)
    if struct_ is None or "fields" not in struct_:
        return 0
    if kind in stack:
        raise IdlError(f"recursive resource-bearing struct {kind}")
    return sum(resource_bound(field_["type"], named_structs, (*stack, kind))
               for field_ in struct_["fields"])


def type_has_resources(type_: dict[str, Any], named_structs: dict[str, dict[str, Any]] | None = None) -> bool:
    return resource_bound(type_, named_structs) != 0


def type_size(type_: dict[str, Any], named_sizes: dict[str, int | None] | None = None) -> int | None:
    named_sizes = named_sizes or {}
    kind = type_["kind"]
    if kind in PRIMITIVE_SIZES:
        return PRIMITIVE_SIZES[kind]
    if kind in RESOURCE_KINDS:
        return 4  # canonical resource slot index, never a process-local handle
    if kind == "array":
        element = type_size(type_["element"], named_sizes)
        return None if element is None else element * type_["bound"]
    return named_sizes.get(kind)


def is_dynamic(type_: dict[str, Any], named_sizes: dict[str, int | None] | None = None) -> bool:
    return type_size(type_, named_sizes) is None


def named_type_sizes(manifest: dict[str, Any]) -> dict[str, int | None]:
    sizes: dict[str, int | None] = {item["name"]: 4 for item in manifest["enums"]}
    sizes.update({item["name"]: None for item in manifest["structs"]})
    changed = True
    while changed:
        changed = False
        for struct_ in manifest["structs"]:
            field_sizes = [type_size(field_["type"], sizes) for field_ in struct_["fields"]]
            size = None if any(field_size is None for field_size in field_sizes) else sum(field_sizes)
            if sizes[struct_["name"]] != size:
                sizes[struct_["name"]] = size
                changed = True
    return sizes


def layout_fields(fields: list[dict[str, Any]], named_sizes: dict[str, int | None] | None = None) -> list[dict[str, Any]]:
    offset = 0
    result = []
    for field_ in sorted(fields, key=lambda item: item["id"]):
        size = type_size(field_["type"], named_sizes)
        result.append({"id": field_["id"], "name": field_["name"], "offset": offset, "size": size})
        offset += size if size is not None else 8  # canonical offset/count descriptor
    return result


def cpp_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def macro_name(value: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^A-Za-z0-9]", "_", value).upper()


def protocol_uapi_macro(manifest: dict[str, Any]) -> str:
    """UAPI macro stem for a protocol: @uapi_name or the protocol name."""
    return macro_name(manifest["annotations"].get("uapi_name", manifest["protocol"]))


def method_macro(manifest: dict[str, Any], method: dict[str, Any]) -> str:
    """UAPI macro stem for one method: @uapi_name or the method name."""
    return macro_name(method.get("annotations", {}).get("uapi_name", method["name"]))


def artifact_path(output_dir: pathlib.Path, manifest: dict[str, Any], suffix: str) -> pathlib.Path:
    """Generated-artifact filename for a protocol beside an output directory."""
    return output_dir / f"{manifest['protocol']}{suffix}"


def type_is_dynamic(type_: dict[str, Any], named_sizes: dict[str, int | None]) -> bool:
    return is_dynamic(type_, named_sizes)


def struct_context(struct_: dict[str, Any], named_sizes: dict[str, int | None]) -> dict[str, Any]:
    name = cpp_name(struct_["name"])
    fields = sorted(struct_["fields"], key=lambda item: item["id"])
    if any(type_is_dynamic(field_["type"], named_sizes) for field_ in fields):
        raise IdlError(f"struct {struct_['name']} contains dynamic data; use a method payload in v1")
    return {
        "name": name,
        "fields": fields,
        "cpp_name": cpp_name,
        "resource_kinds": RESOURCE_KINDS,
    }


def generate_struct_code(struct_: dict[str, Any], named_sizes: dict[str, int | None]) -> str:
    return render_template(
        "struct.hpp.htt",
        **struct_context(struct_, named_sizes),
    ).rstrip("\n")


def resource_validator_context(name: str, fields: list[dict[str, Any]],
                               named_structs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "fields": fields,
        "named_structs": named_structs,
        "resource_kinds": RESOURCE_KINDS,
        "type_has_resources": lambda type_: type_has_resources(type_, named_structs),
        "cpp_name": cpp_name,
        "has_resources": any(type_has_resources(field_["type"], named_structs) for field_ in fields),
    }


def resource_metadata_validator_context(name: str, fields: list[dict[str, Any]],
                                        named_structs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "fields": fields,
        "named_structs": named_structs,
        "resource_kinds": RESOURCE_KINDS,
        "bindings": {
            "handle": "NA_BINDING_NONE",
            "client_end": "NA_BINDING_CLIENT_END",
            "server_end": "NA_BINDING_SERVER_END",
            "kernel_view": "NA_BINDING_KERNEL_VIEW",
        },
        "scope": disposition_scope,
        "rights": disposition_rights,
        "protocol_rights": protocol_rights_expression,
        "cpp_name": cpp_name,
        "has_resources": any(type_has_resources(field_["type"], named_structs) for field_ in fields),
    }


def disposition_validator_context(name: str, fields: list[dict[str, Any]],
                                  named_structs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "fields": fields,
        "named_structs": named_structs,
        "resource_kinds": RESOURCE_KINDS,
        "type_has_resources": lambda type_: type_has_resources(type_, named_structs),
        "scope": disposition_scope,
        "rights": disposition_rights,
        "cpp_name": cpp_name,
        "has_resources": any(type_has_resources(field_["type"], named_structs) for field_ in fields),
    }


def message_context(protocol: str, method: dict[str, Any], direction: str,
                    named_sizes: dict[str, int | None]) -> dict[str, Any]:
    suffix = "request" if direction == "request" else "response"
    message_name = f"{cpp_name(method['name'])}_{suffix}"
    fields = [dict(field_) for field_ in sorted(method[direction], key=lambda item: item["id"])]
    dynamic = [field_ for field_ in fields if type_is_dynamic(field_["type"], named_sizes)]
    if any(field_["type"]["kind"] not in ("bytes", "string", "vector") for field_ in dynamic):
        raise IdlError(f"{message_name}: dynamic named fields are not supported in v1")
    inline_dynamic = [field_ for field_ in dynamic if field_.get("annotations", {}).get("inline", False)]
    descriptor_dynamic = [field_ for field_ in dynamic if field_ not in inline_dynamic]
    if inline_dynamic and descriptor_dynamic:
        raise IdlError(f"{message_name}: inline and descriptor dynamic fields cannot be mixed")
    # Inline dynamic payloads always trail the fixed header, but their
    # ordinal position among fields may interleave with fixed fields as
    # long as the count is explicit: only a remainder-counted inline field
    # (no @length_field) must be the final dynamic field.
    for field_ in inline_dynamic:
        if field_.get("annotations", {}).get("length_field") is None and field_ is not dynamic[-1]:
            raise IdlError(
                f"{message_name}: inline field {field_['name']} consumes the payload "
                "remainder and must be the last field; add @length_field to interleave"
            )

    # A descriptor is two little-endian u32 values (offset and count). Keep
    # the header size equal to the bytes written by the generated encoder.
    header_size = sum(type_size(field_["type"], named_sizes) or 8 for field_ in fields if field_ not in inline_dynamic)
    descriptor_index = {id(field_): index for index, field_ in enumerate(descriptor_dynamic)}
    dynamic_index = {id(field_): index for index, field_ in enumerate(dynamic)}
    for field_ in fields:
        field_["cpp_name"] = cpp_name(field_["name"])
        field_["is_dynamic"] = field_ in dynamic
        field_["is_inline"] = field_ in inline_dynamic
        field_["is_descriptor"] = field_ in descriptor_dynamic
        field_["descriptor_index"] = descriptor_index.get(id(field_))
        field_["payload_index"] = dynamic_index.get(id(field_), 0)
        field_["count_member"] = "count" if field_["type"]["kind"] == "vector" else "size"
        length_field = field_.get("annotations", {}).get("length_field")
        field_["length_field"] = cpp_name(length_field) if length_field is not None else None
        field_["count_is_remainder"] = field_["is_inline"] and field_["length_field"] is None
        field_["element_size"] = type_size(field_["type"].get("element"), named_sizes) if field_["type"]["kind"] == "vector" else None
        if field_["element_size"] is None and field_["type"]["kind"] == "vector":
            raise IdlError(f"{message_name}: vector elements must have a fixed canonical size")
    return {
        "name": message_name,
        "protocol": protocol,
        "fields": fields,
        "dynamic_fields": dynamic,
        "descriptor_fields": descriptor_dynamic,
        "header_size": header_size,
    }


def generate_message_code(protocol: str, method: dict[str, Any], direction: str,
                          named_sizes: dict[str, int | None]) -> str:
    return render_template(
        "message.hpp.htt",
        message=message_context(protocol, method, direction, named_sizes),
        cpp_name=cpp_name,
        resource_kinds=RESOURCE_KINDS,
        named_sizes=named_sizes,
        type_size=type_size,
    ).rstrip("\n")

def header_context(manifest: dict[str, Any]) -> dict[str, Any]:
    guard = re.sub(r"[^A-Za-z0-9]", "_", f"NAOIDL_{manifest['library']}_{manifest['protocol']}_H").upper()
    namespace = f"{manifest['library'].replace('.', '::')}::{manifest['protocol']}"
    named_structs = {item["name"]: item for item in manifest["structs"]}
    scope = protocol_scope_value(manifest)

    named_sizes = named_type_sizes(manifest)
    structs = [struct_context(struct_, named_sizes) for struct_ in manifest["structs"]]
    declarations = [
        {
            "message": message_context(manifest["protocol"], method, direction, named_sizes),
            "resource": resource_validator_context(f"{cpp_name(method['name'])}_{direction}", method[direction], named_structs),
            "metadata": resource_metadata_validator_context(f"{cpp_name(method['name'])}_{direction}", method[direction], named_structs),
            "disposition": disposition_validator_context(f"{cpp_name(method['name'])}_{direction}", method[direction], named_structs),
        }
        for method in manifest["methods"]
        for direction in ("request", "response")
    ]

    max_request = max((int(item.get("annotations", {}).get("max_bytes", 65536)) for item in manifest["methods"]), default=65536)
    max_response = max_request
    if max_request == 0:
        max_request = max_response = 65536
    max_method = max((item["id"] for item in manifest["methods"]), default=0)
    max_resources = max((max(
        sum(resource_bound(field_["type"], named_structs) for field_ in item["request"]),
        sum(resource_bound(field_["type"], named_structs) for field_ in item["response"]),
    ) for item in manifest["methods"]), default=0)
    if max_resources > NAOIDL_MAX_RESOURCES:
        raise IdlError(f"protocol requires {max_resources} resources, limit is {NAOIDL_MAX_RESOURCES}")

    method_bitmap = [0] * 4
    oneway_bitmap = [0] * 4
    # The kernel rejects rights for a method that is absent from the bitmap.
    # Leave unused slots empty and populate only declared methods below.
    method_rights = ["0"] * NAOIDL_MAX_METHOD_ID
    protocol_rights = {"NA_PROTOCOL_RIGHT_INVOKE"}
    for method in manifest["methods"]:
        method_id = int(method["id"])
        if method_id <= 0 or method_id > 256:
            raise IdlError("method IDs must be in 1..256")
        method_bitmap[(method_id - 1) // 64] |= 1 << ((method_id - 1) % 64)
        configured_rights = method.get("annotations", {}).get("rights", [])
        if isinstance(configured_rights, str):
            configured_rights = [configured_rights]
        try:
            right_expressions = [NAMED_RIGHTS[item]["cpp"] for item in configured_rights]
        except KeyError as error:
            raise IdlError(f"method {method['name']}: unknown method right {error.args[0]}") from None
        method_rights[method_id - 1] = " | ".join(["NA_PROTOCOL_RIGHT_INVOKE", *right_expressions])
        protocol_rights.update(right_expressions)

    return {
        "guard": guard,
        "namespace": namespace,
        "uuid_values": list(bytes.fromhex(manifest["uuid"].replace("-", ""))),
        "scope": scope,
        "revision": manifest["revision"],
        "features": manifest["features"],
        "protocol_flags": int(bool(manifest["annotations"].get("allow_oneway", False))) * 1,
        "enums": manifest["enums"],
        "methods": manifest["methods"],
        "cpp_name": cpp_name,
        "macro_name": macro_name,
        "type_size": type_size,
        "named_sizes": named_sizes,
        "resource_kinds": RESOURCE_KINDS,
        "structs": structs,
        "declarations": declarations,
        "max_method": max_method,
        "max_request": max_request,
        "max_response": max_response,
        "max_resources": max_resources,
        "method_bitmap": method_bitmap,
        "oneway_bitmap": oneway_bitmap,
        "method_rights": method_rights,
        "protocol_rights": " | ".join(sorted(protocol_rights)),
        "named_rights": [
            {"cpp": NAMED_RIGHTS[item["name"]]["cpp"], "shift": item["bit"].bit_length() - 1}
            for item in manifest["named_rights"]
            if item["name"] in UAPI_DEFINED_RIGHTS
        ],
        "errno_value": errno_value,
    }


def resolve_method_rights(manifest: dict[str, Any]) -> tuple[list[int], set[str]]:
    """Resolve per-method right bit masks from the shared registry.

    Returns the required-rights mask for each of the NAOIDL_MAX_METHOD_ID
    slots plus every referenced named right.  Unknown names are hard
    errors; both backends resolve through this single function so their
    descriptor tables cannot drift.
    """
    masks = [0] * NAOIDL_MAX_METHOD_ID
    used: set[str] = set()
    for method in manifest["methods"]:
        configured_rights = method.get("annotations", {}).get("rights", [])
        if isinstance(configured_rights, str):
            configured_rights = [configured_rights]
        if not isinstance(configured_rights, list):
            raise IdlError(f"method {method['name']}: rights must be identifiers")
        mask = 1  # NA_PROTOCOL_RIGHT_INVOKE
        for right in configured_rights:
            try:
                entry = NAMED_RIGHTS[right]
            except KeyError:
                raise IdlError(f"method {method['name']}: unknown method right {right}") from None
            used.add(right)
            mask |= entry["bit"]
        masks[int(method["id"]) - 1] = mask
    return masks, used

def rust_protocol_descriptor_context(manifest: dict[str, Any]) -> dict[str, Any]:
    header = header_context(manifest)
    method_rights, used = resolve_method_rights(manifest)
    protocol_rights = 1 << 0
    for right in used:
        protocol_rights |= NAMED_RIGHTS[right]["bit"]
    return {
        "protocol_flags": header["protocol_flags"],
        "protocol_features": header["features"],
        "max_method": header["max_method"],
        "max_request": header["max_request"],
        "max_response": header["max_response"],
        "max_resources": header["max_resources"],
        "method_bitmap": header["method_bitmap"],
        "oneway_bitmap": header["oneway_bitmap"],
        "method_rights": method_rights,
        "protocol_rights": protocol_rights,
    }


def generate_header(manifest: dict[str, Any]) -> str:
    return render_template("header.hpp.htt", **header_context(manifest))

def generate_resource_validator(name: str, fields: list[dict[str, Any]],
                                named_structs: dict[str, dict[str, Any]] | None = None) -> str:
    named_structs = named_structs or {}
    return render_template(
        "resource_validator.hpp.htt",
        **resource_validator_context(name, fields, named_structs),
    ).rstrip("\n")


def generate_resource_metadata_validator(name: str, fields: list[dict[str, Any]],
                                         named_structs: dict[str, dict[str, Any]] | None = None) -> str:
    named_structs = named_structs or {}
    return render_template(
        "resource_metadata_validator.hpp.htt",
        **resource_metadata_validator_context(name, fields, named_structs),
    ).rstrip("\n")


def disposition_scope(scope: str | None) -> str | None:
    """Resolve a capability scope name to its C++ macro expression.

    Returns None only for the documented generic-resource wildcard
    (`handle<resource, ...>`): the generated validators deliberately omit
    exact scope matching for it.  Unmapped names are hard errors -- they
    used to silently produce validators that skipped the scope check.
    """
    if scope is None or scope == "resource":
        return None
    try:
        return protocol_scope_registry()[scope][0]
    except KeyError:
        raise IdlError(f"unknown scope {scope!r}: no schema declares it") from None


def disposition_rights(rights: list[str]) -> str | None:
    """C++ expression of the meta-right subset declared on a field."""
    known = []
    for item in rights:
        if item in META_RIGHTS:
            known.append(META_RIGHTS[item]["cpp"])
        elif item not in NAMED_RIGHTS:
            raise IdlError(f"unknown right {item!r} in resource disposition")
    return " | ".join(known) if known else None


def protocol_rights_expression(rights: list[str], cpp: bool = True) -> str | None:
    """Expression over the named-protocol-rights subset of a declaration.

    Unknown names are hard errors; both backends resolve through the same
    NAMED_RIGHTS registry so neither can drift.
    """
    known = []
    for item in rights:
        if item in NAMED_RIGHTS:
            entry = NAMED_RIGHTS[item]
            if cpp:
                known.append(entry["cpp"])
            elif entry["rust"] is not None:
                known.append(entry["rust"])
            else:
                known.append(f"(1 << {entry['bit'].bit_length() - 1})")
        elif item not in META_RIGHTS:
            raise IdlError(f"unknown right {item!r} in resource disposition")
    return " | ".join(known) if known else None


def generate_disposition_validator(name: str, fields: list[dict[str, Any]],
                                   named_structs: dict[str, dict[str, Any]] | None = None) -> str:
    named_structs = named_structs or {}
    return render_template(
        "disposition_validator.hpp.htt",
        **disposition_validator_context(name, fields, named_structs),
    ).rstrip("\n")


def binding_methods(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": cpp_name(method["name"]),
            "request_name": f"{cpp_name(method['name'])}_request",
            "response_name": f"{cpp_name(method['name'])}_response",
            "oneway": bool(method.get("annotations", {}).get("oneway_best_effort", False) or method.get("annotations", {}).get("oneway", False)),
        }
        for method in manifest["methods"]
    ]


def generate_client_binding(manifest: dict[str, Any]) -> str:
    return render_template(
        "client.hpp.htt",
        namespace=f"{manifest['library'].replace('.', '::')}::{manifest['protocol']}",
        protocol=manifest["protocol"],
        class_name=f"{cpp_name(manifest['protocol'])}Client",
        methods=binding_methods(manifest),
    )


def generate_server_binding(manifest: dict[str, Any]) -> str:
    return render_template(
        "server.hpp.htt",
        namespace=f"{manifest['library'].replace('.', '::')}::{manifest['protocol']}",
        protocol=manifest["protocol"],
        class_name=f"{cpp_name(manifest['protocol'])}Server",
        methods=binding_methods(manifest),
    )


def generate_kernel_dispatch_binding(manifest: dict[str, Any]) -> str:
    methods = binding_methods(manifest)
    cpp_keywords = {
        "alignas", "alignof", "and", "and_eq", "asm", "atomic_cancel", "atomic_commit", "atomic_noexcept",
        "auto", "bitand", "bitor", "bool", "break", "case", "catch", "char", "char8_t", "char16_t",
        "char32_t", "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
        "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype", "default", "delete",
        "do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float",
        "for", "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace", "new",
        "noexcept", "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private", "protected",
        "public", "register", "reinterpret_cast", "requires", "return", "short", "signed", "sizeof",
        "static", "static_assert", "static_cast", "struct", "switch", "template", "this", "thread_local",
        "throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using", "virtual",
        "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
    }
    for method in methods:
        method["handler_name"] = method["name"] + "_" if method["name"] in cpp_keywords else method["name"]
    return render_template(
        "kernel_dispatch.hpp.htt",
        namespace=f"{manifest['library'].replace('.', '::')}::{manifest['protocol']}",
        protocol=manifest["protocol"],
        class_name=f"{cpp_name(manifest['protocol'])}KernelDispatcher",
        methods=methods,
    )


RUST_KEYWORDS = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await",
    "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
    "yield",
}


def rust_ident(value: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_]", "_", value)
    if name in RUST_KEYWORDS:
        return f"r#{name}"
    return name


def rust_module_name(protocol: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", protocol).lower()


def rust_disposition_scope(scope: str | None) -> int:
    """Resolve a capability scope name to its numeric value.

    The documented generic-resource wildcard `handle<resource, ...>`
    resolves to 0, which the Rust runtime treats as "any scope".  Unmapped
    names are hard errors instead of silently collapsing to 0.
    """
    if scope is None or scope == "resource":
        return 0
    try:
        return protocol_scope_registry()[scope][1]
    except KeyError:
        raise IdlError(f"unknown scope {scope!r}: no schema declares it") from None


def rust_disposition_rights(rights: list[str]) -> str:
    """Resolve the meta-right subset carried by a resource disposition.

    Protocol rights live in the received handle metadata and are checked
    after transfer; ``na_resource_disposition_t.rights`` can only attenuate
    the universal meta-rights subset.
    """
    known = []
    for item in rights:
        if item in META_RIGHTS:
            known.append(META_RIGHTS[item]["rust"])
        elif item in NAMED_RIGHTS:
            continue
        else:
            raise IdlError(f"unknown right {item!r} in resource disposition")
    return " | ".join(known) if known else "0"


def rust_protocol_rights(rights: list[str]) -> str:
    """Resolve the named protocol-right subset for received-resource checks."""
    return protocol_rights_expression(rights, cpp=False) or "0"


def rust_resource_binding(kind: str) -> str:
    return {
        "handle": "sys::BINDING_NONE",
        "client_end": "sys::BINDING_CLIENT_END",
        "server_end": "sys::BINDING_SERVER_END",
        "kernel_view": "sys::BINDING_KERNEL_VIEW",
    }[kind]


def rust_transport_binding(kind: str) -> int:
    return {
        "handle": 0,
        "client_end": 2,
        "server_end": 3,
        "kernel_view": 1,
    }[kind]


def rust_transport_rights(rights: list[str]) -> int:
    value = 0
    for item in rights:
        if item in META_RIGHTS:
            value |= META_RIGHTS[item]["bit"]
        elif item in NAMED_RIGHTS:
            value |= NAMED_RIGHTS[item]["bit"]
        else:
            raise IdlError(f"unknown right {item!r} in transport resource validator")
    return value


def rust_type(type_: dict[str, Any], named_structs: dict[str, dict[str, Any]], lifetime: str = "'a") -> str:
    kind = type_["kind"]
    if kind == "bytes":
        return f"&{lifetime} [u8]"
    if kind == "string":
        return f"&{lifetime} str"
    if kind == "vector":
        element = rust_type(type_["element"], named_structs, "_")
        return f"alloc::vec::Vec<{element}>"
    if kind == "array":
        element = rust_type(type_["element"], named_structs, "_")
        bound = type_["bound"]
        return f"[{element}; {bound}]"
    if kind in RESOURCE_KINDS:
        return "ResourceSlot"
    if kind in PRIMITIVE_SIZES:
        return kind
    if kind in named_structs:
        return f"{rust_ident(kind)}"
    raise IdlError(f"Rust backend does not know type {kind}")


def rust_message_context(message: dict[str, Any], named_structs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    name = rust_ident(message["name"])
    dynamic = message["dynamic_fields"]
    result = dict(message)
    result["name"] = name
    result["fields"] = sorted(message["fields"], key=lambda item: item["id"])
    result["dynamic_fields"] = dynamic
    result["lifetime"] = "'a" if any(field_["type"]["kind"] in {"bytes", "string"} for field_ in dynamic) else ""
    result["has_resources"] = any(resource_bound(field_["type"], named_structs) for field_ in result["fields"])
    result["resource_count"] = sum(resource_bound(field_["type"], named_structs) for field_ in result["fields"])
    result["resource_count_dynamic"] = any(
        field_["type"]["kind"] == "vector" and type_has_resources(field_["type"]["element"], named_structs)
        for field_ in result["fields"]
    )
    result["derives"] = "Clone, Debug" if any(field_["type"]["kind"] == "vector" for field_ in result["fields"]) else "Clone, Copy, Debug"
    return result


def rust_binding_context(manifest: dict[str, Any]) -> dict[str, Any]:
    named_structs = {item["name"]: item for item in manifest["structs"]}
    named_structs.update({item["name"]: item for item in manifest["enums"]})
    named_sizes = named_type_sizes(manifest)
    rust_structs = []
    for struct_ in manifest["structs"]:
        rust_struct = dict(struct_)
        rust_struct["manual_default"] = any(
            field_["type"]["kind"] == "array" and field_["type"]["bound"] > 32
            for field_ in struct_["fields"]
        )
        rust_structs.append(rust_struct)
    scope = protocol_scope_value(manifest)
    methods = []
    for method in manifest["methods"]:
        request = rust_message_context(message_context(manifest["protocol"], method, "request", named_sizes), named_structs)
        response = rust_message_context(message_context(manifest["protocol"], method, "response", named_sizes), named_structs)
        methods.append({
            "name": rust_ident(method["name"]),
            "macro_name": macro_name(method["name"]),
            "id": method["id"],
            "oneway": bool(method.get("annotations", {}).get("oneway_best_effort", False) or method.get("annotations", {}).get("oneway", False)),
            "errors": list(method.get("errors", [])),
            "concurrent": bool(method.get("concurrent", False)),
            "request": request,
            "response": response,
            "request_resources": sum(resource_bound(field_["type"], named_structs) for field_ in method["request"]),
            "response_resources": sum(resource_bound(field_["type"], named_structs) for field_ in method["response"]),
        })
    for enum_ in manifest["enums"]:
        if not enum_["values"]:
            raise IdlError(f"Rust backend cannot generate empty enum {enum_['name']}")
    return {
        "manifest": manifest,
        "protocol": rust_ident(manifest["protocol"]),
        "protocol_uuid": list(bytes.fromhex(manifest["uuid"].replace("-", ""))),
        "scope": scope,
        **rust_protocol_descriptor_context(manifest),
        "methods": methods,
        "enums": manifest["enums"],
        "structs": rust_structs,
        "named_structs": named_structs,
        "named_sizes": named_sizes,
        "primitive_kinds": PRIMITIVE_SIZES,
        "resource_kinds": RESOURCE_KINDS,
        "rust_ident": rust_ident,
        "rust_type": rust_type,
        "rust_disposition_scope": rust_disposition_scope,
        "rust_disposition_rights": rust_disposition_rights,
        "rust_protocol_rights": rust_protocol_rights,
        "rust_resource_binding": rust_resource_binding,
        "rust_transport_binding": rust_transport_binding,
        "rust_transport_rights": rust_transport_rights,
        "errno_value": errno_value,
        "type_has_resources": lambda type_: type_has_resources(type_, named_structs),
        "has_alloc": any(
            field_["type"]["kind"] == "vector"
            for method in methods
            for message in (method["request"], method["response"])
            for field_ in message["fields"]
        ),
    }


def generate_rust_binding(manifest: dict[str, Any]) -> str:
    return render_rust_template("binding.rs.htt", **rust_binding_context(manifest))


def rust_index_context(sources: Iterable[pathlib.Path]) -> dict[str, Any]:
    modules = []
    seen: set[str] = set()
    for source in sorted(sources):
        manifest = manifest_for(source)
        module = rust_module_name(manifest["protocol"])
        if module in seen:
            raise IdlError(f"duplicate Rust module name: {module}")
        seen.add(module)
        modules.append({
            "name": module,
            "protocol": manifest["protocol"],
            "uuid": list(bytes.fromhex(manifest["uuid"].replace("-", ""))),
            "file_name": pathlib.Path(f"{module}.rs").name,
            "has_alloc": rust_binding_context(manifest)["has_alloc"],
        })
    return {"modules": modules}


def generate_rust_index(sources: Iterable[pathlib.Path]) -> str:
    return render_rust_template("index.rs.htt", **rust_index_context(sources))

def manifest_for(path: pathlib.Path) -> dict[str, Any]:
    protocol = parse_file(path)
    manifest = protocol.manifest(path.name)
    named_sizes = named_type_sizes(manifest)
    for struct_ in manifest["structs"]:
        struct_["layout"] = layout_fields(struct_["fields"], named_sizes)
    for method in manifest["methods"]:
        method["request_layout"] = layout_fields(method["request"], named_sizes)
        method["response_layout"] = layout_fields(method["response"], named_sizes)
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    manifest["schema_hash"] = hashlib.sha256(encoded).hexdigest()
    # Provenance is recorded after hashing so the schema hash stays a pure
    # function of wire-visible declarations; moving an include between files
    # never changes a frozen ABI hash.
    manifest["included"] = list(protocol.included)
    return manifest


def write_json(path: pathlib.Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{json.dumps(value, indent=2, sort_keys=True)}\n", encoding="utf-8")


def command_generate(args: argparse.Namespace) -> int:
    input_path = pathlib.Path(args.input)
    if is_fragment(input_path):
        print(f"naoidl: skipping pure fragment {input_path}", file=sys.stderr)
        return 0
    manifest = manifest_for(input_path)
    output = pathlib.Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    write_json(artifact_path(output, manifest, ".abi.json"), manifest)
    header = generate_header(manifest)
    artifact_path(output, manifest, ".hpp").write_text(header, encoding="utf-8")
    artifact_path(output, manifest, "_types.hpp").write_text(header, encoding="utf-8")
    artifact_path(output, manifest, "_client.hpp").write_text(generate_client_binding(manifest), encoding="utf-8")
    artifact_path(output, manifest, "_server.hpp").write_text(generate_server_binding(manifest), encoding="utf-8")
    artifact_path(output, manifest, "_kernel_dispatch.hpp").write_text(
        generate_kernel_dispatch_binding(manifest), encoding="utf-8")
    uapi_macro = protocol_uapi_macro(manifest)
    scope = protocol_scope_value(manifest)
    uapi = render_template(
        "uapi.h.htt",
        protocol_macro=cpp_name(manifest["protocol"]).upper(),
        scope_macro=macro_name(manifest["annotations"].get("scope_name", uapi_macro)),
        scope=scope,
        revision=manifest["revision"],
        method_count=max((item["id"] for item in manifest["methods"]), default=0),
        methods=[
            {
                "uapi_macro": uapi_macro,
                "name": method_macro(manifest, method),
                "id": method["id"],
            }
            for method in manifest["methods"]
        ],
        reserved_methods=[
            {"name": macro_name(entry["name"]), "id": entry["id"]}
            for entry in manifest.get("reserved_methods", [])
            if entry.get("name")
        ],
    )
    artifact_path(output, manifest, "_uapi.h").write_text(uapi, encoding="utf-8")
    write_json(artifact_path(output, manifest, "_metadata.json"), {
        "uuid": manifest["uuid"], "revision": manifest["revision"], "features": manifest["features"],
        "scope": scope,
        "max_resources": max((max(
            sum(resource_bound(field_["type"], {item["name"]: item for item in manifest["structs"]})
                for field_ in item["request"]),
            sum(resource_bound(field_["type"], {item["name"]: item for item in manifest["structs"]})
                for field_ in item["response"]),
        ) for item in manifest["methods"]), default=0),
        "methods": [
            {
                "id": item["id"],
                "name": item["name"],
                "annotations": item["annotations"],
                "concurrent": item.get("concurrent", False),
                "errors": item.get("errors", []),
            }
            for item in manifest["methods"]
        ],
    })
    return 0


def command_generate_rust(args: argparse.Namespace) -> int:
    input_path = pathlib.Path(args.input)
    if is_fragment(input_path):
        print(f"naoidl: skipping pure fragment {input_path}", file=sys.stderr)
        return 0
    manifest = manifest_for(input_path)
    output = pathlib.Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    write_json(artifact_path(output, manifest, ".abi.json"), manifest)
    module_name = rust_module_name(manifest["protocol"])
    (output / f"{module_name}.rs").write_text(generate_rust_binding(manifest), encoding="utf-8")
    return 0


def command_generate_rust_index(args: argparse.Namespace) -> int:
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(generate_rust_index(
        [pathlib.Path(path) for path in args.inputs if not is_fragment(pathlib.Path(path))]),
        encoding="utf-8")
    return 0


def command_generate_index(args: argparse.Namespace) -> int:
    source_dir = pathlib.Path(args.input)
    manifests = [manifest_for(path) for path in sorted(source_dir.glob("*.naidl"))
                 if not is_fragment(path)]
    protocols: list[dict[str, Any]] = []
    for manifest in manifests:
        protocol = manifest["protocol"]
        uapi_macro = protocol_uapi_macro(manifest)
        protocols.append({
            "name": protocol,
            "scope_macro": macro_name(manifest["annotations"].get("scope_name", uapi_macro)),
            "methods": [
                {
                    "name": (
                        method_macro(manifest, method)
                        if "uapi_name" in method.get("annotations", {})
                        else f"{uapi_macro}_{macro_name(method['name'])}"
                    ),
                    "uapi_macro": uapi_macro,
                    "method_macro": method_macro(manifest, method),
                }
                for method in manifest["methods"]
            ],
            "reserved_methods": [
                {"name": macro_name(entry["name"]), "id": entry["id"]}
                for entry in manifest.get("reserved_methods", [])
                if entry.get("name")
            ],
        })
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # The include subdirectory also derives the header guard so a system
    # index and an internal index can coexist in one translation unit.
    include_subdir = getattr(args, "include_subdir", None) or "system"
    index_guard = f"NAOS_{include_subdir.upper()}_UAPI_H"
    output.write_text(render_template(
        "index.h.htt",
        protocols=protocols,
        include_subdir=include_subdir,
        index_guard=index_guard,
    ), encoding="utf-8")
    return 0


def protocol_scope_value(manifest: dict[str, Any]) -> int:
    scope = int(manifest.get("annotations", {}).get("scope", 0))
    if scope == 0:
        scope = int(hashlib.sha256(manifest["uuid"].encode()).hexdigest()[:16], 16) or 1
    return scope


def find_collisions(manifests: list[dict[str, Any]]) -> list[str]:
    """Reject duplicate protocol UUIDs and duplicate scope numbers across a
    set of schemas.  Scope numbers are global: two protocols sharing one
    would let capability metadata validation pass for the wrong object.
    The schema-derived scope registry seeds the check with every other
    tree schema, so a collision against a directory outside the checked
    set (e.g. internal vs system under generate-system) is caught too."""
    errors: list[str] = []
    uuids: dict[str, str] = {}
    scopes: dict[int, str] = {}
    registry = protocol_scope_registry()
    checked = {rust_module_name(manifest["protocol"]) for manifest in manifests}
    external_scopes = {value: key for key, value in registry.items() if key not in checked}
    for manifest in manifests:
        name = manifest["protocol"]
        previous = uuids.get(manifest["uuid"])
        if previous is not None:
            errors.append(f"{name}: duplicate UUID {manifest['uuid']} (also {previous})")
        else:
            uuids[manifest["uuid"]] = name
        scope = protocol_scope_value(manifest)
        previous_scope = scopes.get(scope) or external_scopes.get(scope)
        if previous_scope is not None:
            errors.append(f"{name}: duplicate scope number {scope} (also {previous_scope})")
        else:
            scopes[scope] = name
    return errors


def command_check_collisions(args: argparse.Namespace) -> int:
    sources: list[pathlib.Path] = []
    for entry in args.inputs:
        path = pathlib.Path(entry)
        if path.is_dir():
            sources.extend(sorted(path.glob("*.naidl")))
        else:
            sources.append(path)
    validate_uapi_right_coverage()
    manifests = [manifest_for(source) for source in sources if not is_fragment(source)]
    errors = find_collisions(manifests)
    for error in errors:
        print(f"collision: {error}", file=sys.stderr)
    return 1 if errors else 0


def command_generate_system(args: argparse.Namespace) -> int:
    source_dir = pathlib.Path(args.input)
    output_dir = pathlib.Path(args.output)
    index = pathlib.Path(args.index)
    output_dir.mkdir(parents=True, exist_ok=True)
    collision_status = command_check_collisions(argparse.Namespace(inputs=[str(source_dir)]))
    if collision_status != 0:
        return collision_status
    for source in (path for path in sorted(source_dir.glob("*.naidl")) if not is_fragment(path)):
        status = command_test(argparse.Namespace(input=str(source)))
        if status != 0:
            return status
        command_generate(argparse.Namespace(input=str(source), output=str(output_dir)))
    command_generate_index(argparse.Namespace(input=str(source_dir), output=str(index)))
    if args.stamp is not None:
        pathlib.Path(args.stamp).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.stamp).write_text("generated\n", encoding="utf-8")
    return 0


def command_test(args: argparse.Namespace) -> int:
    manifest = manifest_for(pathlib.Path(args.input))
    first = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    second = json.dumps(manifest_for(pathlib.Path(args.input)), sort_keys=True, separators=(",", ":"))
    if first != second:
        print("non-deterministic manifest", file=sys.stderr)
        return 1
    if any(item["id"] <= 0 for item in manifest["methods"]):
        print("invalid method ID", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    generate = subparsers.add_parser("generate")
    generate.add_argument("input")
    generate.add_argument("output")
    generate.set_defaults(function=command_generate)
    generate_rust = subparsers.add_parser("generate-rust")
    generate_rust.add_argument("input")
    generate_rust.add_argument("output")
    generate_rust.set_defaults(function=command_generate_rust)
    generate_rust_index = subparsers.add_parser("generate-rust-index")
    generate_rust_index.add_argument("output")
    generate_rust_index.add_argument("inputs", nargs="+")
    generate_rust_index.set_defaults(function=command_generate_rust_index)
    generate_index = subparsers.add_parser("generate-index")
    generate_index.add_argument("input")
    generate_index.add_argument("output")
    generate_index.add_argument("--include-subdir", default="system")
    generate_index.set_defaults(function=command_generate_index)
    check_collisions = subparsers.add_parser("check-collisions")
    check_collisions.add_argument("inputs", nargs="+")
    check_collisions.set_defaults(function=command_check_collisions)
    generate_system = subparsers.add_parser("generate-system")
    generate_system.add_argument("input")
    generate_system.add_argument("output")
    generate_system.add_argument("index")
    generate_system.add_argument("stamp", nargs="?")
    generate_system.set_defaults(function=command_generate_system)
    test = subparsers.add_parser("test")
    test.add_argument("input")
    test.set_defaults(function=command_test)
    args = parser.parse_args()
    try:
        return args.function(args)
    except IdlError as error:
        print(f"naoidl: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
