# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Public streaming encryption and decryption API.

Python port of NewEncryptingWriter and NewDecryptingReader from
envelope_encryption.go.

Wire format (byte-identical to the Go SDK):
    MAGIC (6 bytes)
    LE-uint32 header length (4 bytes)
    protobuf Header (N bytes)
    tink AES-GCM-HKDF streaming ciphertext

The tink AAD is: preamble_bytes + caller_aad
(Go: ``aad := append(buffer.Bytes(), opts.aad...)``)
"""

from __future__ import annotations

import datetime
import io
import logging
import struct
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from _typeshed import ReadableBuffer

from google.protobuf import timestamp_pb2

from vault_envelope._aad import build_aad
from vault_envelope._aead import setup_aead
from vault_envelope._constants import ALGORITHM_NAME, MAGIC
from vault_envelope._proto.envelope_encryption_pb2 import Header
from vault_envelope.exceptions import DecryptionError, EncryptionError
from vault_envelope.header import new_header, write_preamble
from vault_envelope.key_provider import KeyProvider, _to_transit_ciphertext

logger = logging.getLogger(__name__)


class EncryptingStream:
    """Context manager that encrypts writes and flushes the AEAD tag on close.

    Do not instantiate directly — use new_encrypting_stream().

    Go equivalent: io.WriteCloser returned by NewEncryptingWriter.
    """

    def __init__(self, tink_writer: io.IOBase) -> None:
        self._writer = tink_writer

    def write(self, data: bytes) -> int:
        n = self._writer.write(data)
        return n if n is not None else 0

    def close(self) -> None:
        self._writer.close()

    def __enter__(self) -> EncryptingStream:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class _Sink(io.RawIOBase):
    """Write-only raw stream that keeps its buffer alive after tink calls close().

    Tink's encrypting stream calls close() on the underlying writer when its
    own close() is invoked.  Using io.BytesIO directly would make getvalue()
    raise ValueError afterwards, so we override close() here to be a no-op.
    """

    def __init__(self, dest: BinaryIO) -> None:
        self._dest = dest

    def write(self, b: ReadableBuffer, /) -> int:
        n = self._dest.write(bytes(b))
        return n if n is not None else 0

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass  # keep dest open; tink must not close the caller's stream


def new_encrypting_stream(
    kp: KeyProvider | None,
    dest: BinaryIO | None,
    *,
    aad: bytes = b"",
    header: Header | None = None,
    length: int | None = None,
    omit_key_data: bool = False,
) -> EncryptingStream:
    """Create a stream that encrypts all data and writes it to *dest*.

    A preamble (MAGIC + proto Header) is written to *dest* before returning.
    The caller must call close() (or use as a context manager) to flush the
    final AEAD authentication tag.

    Args:
        kp:            KeyProvider that supplies the DEK/EDK pair.
        dest:          Destination stream to write ciphertext to.
        aad:           Optional additional authenticated data (caller-supplied).
        header:        Custom Header; a default one is created if omitted.
        length:        Optional plaintext length hint stored in the header.
        omit_key_data: If True, scrub namespace/mount_path/key_name from header.

    Returns:
        An EncryptingStream context manager.

    Raises:
        EncryptionError: for None kp, None dest, or AEAD setup failure.

    Go equivalent: NewEncryptingWriter
    """
    if kp is None:
        raise EncryptionError("key provider was nil")
    if dest is None:
        raise EncryptionError("writer was nil")

    h = header if header is not None else new_header()

    if length is not None:
        h.v1.length = length

    # Fetch a fresh DEK/EDK pair from the key provider.
    try:
        key_pair = kp.get_key_pair()
    except Exception as exc:
        raise EncryptionError(f"error getting key pair: {exc}") from exc

    # Populate header key data from the provider.
    key_data = kp.get_key_data()
    key_data.edk = key_pair.edk
    key_data.key_version = key_pair.key_version

    if omit_key_data:
        # Caller has requested to omit key data, scrub it.
        # Go: keyData.MountPath = nil; keyData.KeyName = nil; keyData.Namespace = nil
        key_data.ClearField("mount_path")
        key_data.ClearField("key_name")
        key_data.ClearField("namespace")

    h.v1.key_data.CopyFrom(key_data)
    h.v1.algorithm = ALGORITHM_NAME
    h.v1.created.CopyFrom(
        timestamp_pb2.Timestamp(
            seconds=int(datetime.datetime.now(datetime.UTC).timestamp())
        )
    )

    # Write MAGIC + length-prefix + proto header to dest; capture preamble bytes.
    # Go: dest.Write(buffer.Bytes())
    try:
        preamble = write_preamble(h, dest)
    except Exception as exc:
        raise EncryptionError(f"error committing header: {exc}") from exc

    # Build the tink AEAD.
    # Go: setupAead(header, keyPair.DEK)
    try:
        sa = setup_aead(h, key_pair.dek)
    except Exception as exc:
        raise EncryptionError(f"error creating aead: {exc}") from exc

    # Go: aad := append(buffer.Bytes(), opts.aad...)
    tink_aad = build_aad(preamble, aad)
    sink = _Sink(dest)
    tink_writer = sa.new_encrypting_stream(
        io.BufferedWriter(sink),
        tink_aad,
    )
    logger.debug("new_encrypting_stream: key_version=%d", key_pair.key_version)
    return EncryptingStream(tink_writer)


def new_decrypting_stream(
    kp: KeyProvider | None,
    src: BinaryIO | None,
    *,
    aad: bytes = b"",
    length: int | None = None,
) -> tuple[io.IOBase, Header]:
    """Create a stream that decrypts the SDK blob from *src*.

    Reads and parses the preamble first, then uses the EDK embedded in the
    header to recover the DEK via *kp*, and returns a tink decrypting stream.

    Args:
        kp:     KeyProvider that can decrypt the EDK in the header.
        src:    Source stream containing the full SDK-encrypted blob.
        aad:    The same additional authenticated data used during encryption.
        length: If provided, limit reading from *src* to this many bytes.

    Returns:
        A tuple of (decrypting_stream, parsed_header).
        Read plaintext from the decrypting_stream; the header is available for
        metadata inspection without needing a separate channel
        (cf. Go's WithHeaderOutChan option which sends the header to a channel).

    Raises:
        EncryptionError:  for None kp or None src.
        InvalidMagicError / HeaderParseError: on bad preamble.
        DecryptionError:  on key decryption failure or AEAD tag mismatch.

    Go equivalent: NewDecryptingReader
    """
    if kp is None:
        raise EncryptionError("key provider was nil")
    if src is None:
        raise EncryptionError("reader was nil")

    # Read the full blob into memory so we can extract the preamble bytes
    # without a separate tee stream (keeps the tink reader interface simple).
    #
    # Known limitation: this buffers the entire ciphertext in RAM, unlike the
    # Go SDK which uses io.TeeReader to stream. For large payloads this trades
    # simplicity for memory. A streaming TeeReader implementation is tracked as
    # a follow-up; correctness is not affected.
    raw = src.read(length) if length is not None else src.read()

    # Parse magic + LE header length + proto header manually to get preamble.
    magic_len = len(MAGIC)
    if len(raw) < magic_len + 4:
        from vault_envelope.exceptions import InvalidMagicError

        raise InvalidMagicError("stream too short")

    if raw[:magic_len] != MAGIC:
        from vault_envelope.exceptions import InvalidMagicError

        raise InvalidMagicError("invalid envelope encryption magic value")

    (header_length,) = struct.unpack("<I", raw[magic_len : magic_len + 4])
    preamble_end = magic_len + 4 + header_length

    if len(raw) < preamble_end:
        from vault_envelope.exceptions import HeaderParseError

        raise HeaderParseError(
            f"error reading header: expected {header_length} bytes, got {len(raw) - magic_len - 4}"
        )

    preamble_bytes = raw[:preamble_end]

    # Parse the header proto.
    from google.protobuf import message as pb_message

    from vault_envelope.exceptions import HeaderParseError

    header = Header()
    try:
        header.ParseFromString(raw[magic_len + 4 : preamble_end])
    except pb_message.DecodeError as exc:
        raise HeaderParseError(f"error unmarshalling header: {exc}") from exc

    # Decrypt the EDK using the key provider.
    # Go: kp.DecryptDataKey(header.GetV1().KeyData.vaultString())
    edk_bytes = header.v1.key_data.edk
    edk_version = header.v1.key_data.key_version
    edk_str = _to_transit_ciphertext(edk_version, edk_bytes)

    try:
        dek = kp.decrypt_data_key(edk_str)
    except Exception as exc:
        raise DecryptionError(f"error decrypting key: {exc}") from exc

    try:
        sa = setup_aead(header, dek)
    except Exception as exc:
        raise DecryptionError(f"error creating aead: {exc}") from exc

    # Go: aad := append(buffer.Bytes(), opts.aad...)
    tink_aad = build_aad(preamble_bytes, aad)

    # Pass tink only the ciphertext bytes (after the preamble).
    ciphertext_buf = io.BufferedReader(io.BytesIO(raw[preamble_end:]))
    r = sa.new_decrypting_stream(ciphertext_buf, tink_aad)

    logger.debug("new_decrypting_stream: key_version=%d", edk_version)
    return r, header
