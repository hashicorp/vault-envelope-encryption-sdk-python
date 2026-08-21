from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar

from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2

DESCRIPTOR: _descriptor.FileDescriptor

class Header(_message.Message):
    __slots__ = ("version", "v1")
    VERSION_FIELD_NUMBER: _ClassVar[int]
    V1_FIELD_NUMBER: _ClassVar[int]
    version: int
    v1: HeaderV1
    def __init__(self, version: int | None = ..., v1: HeaderV1 | _Mapping | None = ...) -> None: ...

class KeyData(_message.Message):
    __slots__ = ("namespace", "mount_path", "key_name", "key_version", "edk")
    NAMESPACE_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    KEY_NAME_FIELD_NUMBER: _ClassVar[int]
    KEY_VERSION_FIELD_NUMBER: _ClassVar[int]
    EDK_FIELD_NUMBER: _ClassVar[int]
    namespace: str
    mount_path: str
    key_name: str
    key_version: int
    edk: bytes
    def __init__(self, namespace: str | None = ..., mount_path: str | None = ..., key_name: str | None = ..., key_version: int | None = ..., edk: bytes | None = ...) -> None: ...

class AlgorithmParameters(_message.Message):
    __slots__ = ("hkdfAlgo", "ciphertextSegmentSize")
    HKDFALGO_FIELD_NUMBER: _ClassVar[int]
    CIPHERTEXTSEGMENTSIZE_FIELD_NUMBER: _ClassVar[int]
    hkdfAlgo: str
    ciphertextSegmentSize: int
    def __init__(self, hkdfAlgo: str | None = ..., ciphertextSegmentSize: int | None = ...) -> None: ...

class HeaderV1(_message.Message):
    __slots__ = ("algorithm", "algo_params", "mime_type", "encoding", "created", "key_data", "salt", "nonce_prefix", "metadata", "length")
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    ALGO_PARAMS_FIELD_NUMBER: _ClassVar[int]
    MIME_TYPE_FIELD_NUMBER: _ClassVar[int]
    ENCODING_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    KEY_DATA_FIELD_NUMBER: _ClassVar[int]
    SALT_FIELD_NUMBER: _ClassVar[int]
    NONCE_PREFIX_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    LENGTH_FIELD_NUMBER: _ClassVar[int]
    algorithm: str
    algo_params: AlgorithmParameters
    mime_type: str
    encoding: str
    created: _timestamp_pb2.Timestamp
    key_data: KeyData
    salt: bytes
    nonce_prefix: bytes
    metadata: _struct_pb2.Struct
    length: int
    def __init__(self, algorithm: str | None = ..., algo_params: AlgorithmParameters | _Mapping | None = ..., mime_type: str | None = ..., encoding: str | None = ..., created: _timestamp_pb2.Timestamp | _Mapping | None = ..., key_data: KeyData | _Mapping | None = ..., salt: bytes | None = ..., nonce_prefix: bytes | None = ..., metadata: _struct_pb2.Struct | _Mapping | None = ..., length: int | None = ...) -> None: ...
