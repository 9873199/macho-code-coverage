import hashlib
import struct

import lief


CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000

CS_HASHTYPE_SHA1 = 1
CS_HASHTYPE_SHA256 = 2
CS_HASHTYPE_SHA256_TRUNCATED = 3
CS_HASHTYPE_SHA384 = 4
CS_HASHTYPE_SHA512 = 5

HASH_NAMES = {
    CS_HASHTYPE_SHA1: "sha1",
    CS_HASHTYPE_SHA256: "sha256",
    CS_HASHTYPE_SHA256_TRUNCATED: "sha256",
    CS_HASHTYPE_SHA384: "sha384",
    CS_HASHTYPE_SHA512: "sha512",
}

HASH_SIZES = {
    CS_HASHTYPE_SHA1: 20,
    CS_HASHTYPE_SHA256: 32,
    CS_HASHTYPE_SHA256_TRUNCATED: 20,
    CS_HASHTYPE_SHA384: 48,
    CS_HASHTYPE_SHA512: 64,
}

HEADER_SIZES = {
    0x20001: 44,
    0x20100: 48,
    0x20200: 52,
    0x20300: 64,
    0x20400: 88,
    0x20500: 96,
}


def _digest(data: bytes, hash_type: int) -> bytes:
    digest = hashlib.new(HASH_NAMES[hash_type], data).digest()
    return digest[: HASH_SIZES[hash_type]]


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _code_directory(
    image: bytes,
    *,
    version: int = 0x20500,
    hash_type: int = CS_HASHTYPE_SHA256,
    page_log2: int = 12,
    code_limit: int | None = None,
    n_code_slots: int | None = None,
    n_special_slots: int | None = None,
    special_hashes: dict[int, bytes] | None = None,
    scatter_offset: int = 0,
    pre_encrypt_offset: int = 0,
    identifier: bytes = b"com.example.test\x00",
) -> bytes:
    special_hashes = special_hashes or {}
    if code_limit is None:
        code_limit = len(image)
    hash_size = HASH_SIZES[hash_type]
    header_size = HEADER_SIZES.get(version, 96)
    special_count = (
        n_special_slots
        if n_special_slots is not None
        else max(special_hashes, default=0)
    )

    if page_log2 == 0:
        expected_code_slots = 1 if code_limit else 0
        page_size = 0
    else:
        page_size = 1 << page_log2
        expected_code_slots = (
            code_limit // page_size + (code_limit % page_size != 0)
        )
    if n_code_slots is None:
        n_code_slots = expected_code_slots

    header = bytearray(header_size)
    struct.pack_into(
        ">IIIIIIIII",
        header,
        0,
        CSMAGIC_CODEDIRECTORY,
        0,
        version,
        0,
        0,
        0,
        special_count,
        n_code_slots,
        min(code_limit, 0xFFFFFFFF),
    )
    header[36] = hash_size
    header[37] = hash_type
    header[38] = 0
    header[39] = page_log2
    if version >= 0x20100:
        struct.pack_into(">I", header, 44, scatter_offset)
    if version >= 0x20300 and code_limit > 0xFFFFFFFF:
        struct.pack_into(">Q", header, 56, code_limit)
    if version >= 0x20500:
        struct.pack_into(">I", header, 92, pre_encrypt_offset)

    ident_offset = len(header)
    special_start = ident_offset + len(identifier)
    hash_offset = special_start + special_count * hash_size
    total_size = hash_offset + n_code_slots * hash_size

    cd = bytearray(total_size)
    cd[:header_size] = header
    cd[ident_offset : ident_offset + len(identifier)] = identifier
    struct.pack_into(">I", cd, 4, total_size)
    struct.pack_into(">I", cd, 16, hash_offset)
    struct.pack_into(">I", cd, 20, ident_offset)

    for slot, value in special_hashes.items():
        start = hash_offset - slot * hash_size
        cd[start : start + hash_size] = value[:hash_size]

    for slot in range(n_code_slots):
        start = slot * page_size if page_size else 0
        end = min(code_limit, start + page_size) if page_size else code_limit
        digest = _digest(image[start:end], hash_type)
        hash_start = hash_offset + slot * hash_size
        cd[hash_start : hash_start + hash_size] = digest
    return bytes(cd)


def _superblob(
    directories: list[tuple[int, bytes]],
    specials: dict[int, bytes] | None = None,
) -> bytes:
    specials = specials or {}
    blobs = directories + list(specials.items())
    index_size = 12 + len(blobs) * 8
    offset = index_size
    entries = []
    payload = bytearray()
    for blob_type, blob in blobs:
        entries.append((blob_type, offset))
        payload += blob
        offset += len(blob)
    out = bytearray(
        struct.pack(
            ">III",
            CSMAGIC_EMBEDDED_SIGNATURE,
            index_size + len(payload),
            len(blobs),
        )
    )
    for blob_type, blob_offset in entries:
        out += struct.pack(">II", blob_type, blob_offset)
    out += payload
    return bytes(out)


def _blob_offset(signature: bytes, blob_type: int) -> int:
    count = struct.unpack_from(">I", signature, 8)[0]
    for index in range(count):
        entry_type, offset = struct.unpack_from(">II", signature, 12 + index * 8)
        if entry_type == blob_type:
            return offset
    raise AssertionError(f"blob type {blob_type:#x} not found")


def _entitlements(payload: bytes = b"payload123") -> bytes:
    return struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(payload)) + payload


def _signed_image(
    code: bytes,
    *,
    specials: dict[int, bytes] | None = None,
    special_hashes: dict[int, bytes] | None = None,
    n_special_slots: int | None = None,
    page_log2: int = 12,
    version: int = 0x20500,
    hash_type: int = CS_HASHTYPE_SHA256,
    n_code_slots: int | None = None,
) -> tuple[bytes, bytes, int]:
    specials = specials or {}
    if special_hashes is None:
        special_hashes = {
            slot: _digest(blob, hash_type) for slot, blob in specials.items()
        }
    cd = _code_directory(
        code,
        version=version,
        hash_type=hash_type,
        page_log2=page_log2,
        code_limit=len(code),
        n_code_slots=n_code_slots,
        n_special_slots=n_special_slots,
        special_hashes=special_hashes,
    )
    signature = _superblob([(CSSLOT_CODEDIRECTORY, cd)], specials)
    return code + signature, signature, len(code)


def _macho_prefix(cpu_type: int, signature_offset: int, signature_size: int) -> bytes:
    segment_size = 72
    code_signature_size = 16
    total_size = signature_offset + signature_size
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        cpu_type,
        3,
        2,
        2,
        segment_size + code_signature_size,
        0,
        0,
    )
    segment = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        segment_size,
        b"__TEXT".ljust(16, b"\x00"),
        0x100000000,
        total_size,
        0,
        total_size,
        5,
        5,
        0,
        0,
    )
    code_signature = struct.pack(
        "<IIII", 0x1D, code_signature_size, signature_offset, signature_size
    )
    return header + segment + code_signature


def _macho_slice(
    *,
    cpu_type: int = 0x01000007,
    specials: dict[int, bytes] | None = None,
    cd_options: list[dict] | None = None,
) -> bytes:
    specials = specials if specials is not None else {CSSLOT_ENTITLEMENTS: _entitlements()}
    signature_offset = 32 + 72 + 16
    cd_options = cd_options or [{"slot": CSSLOT_CODEDIRECTORY}]

    def make_signature(image: bytes) -> bytes:
        directories = []
        for raw_options in cd_options:
            options = dict(raw_options)
            slot = options.pop("slot")
            mutated_image = options.pop("image", image)
            cd = _code_directory(
                mutated_image,
                code_limit=len(image),
                special_hashes={
                    special_slot: _digest(blob, options.get("hash_type", CS_HASHTYPE_SHA256))
                    for special_slot, blob in specials.items()
                },
                **options,
            )
            directories.append((slot, cd))
        return _superblob(directories, specials)

    dummy_signature = make_signature(bytes(signature_offset))
    prefix = _macho_prefix(cpu_type, signature_offset, len(dummy_signature))
    signature = make_signature(prefix)
    assert len(signature) == len(dummy_signature)
    return prefix + signature


def _fat(slices: list[bytes]) -> bytes:
    fat_header_size = 8 + len(slices) * 20
    alignment = 0x1000
    offset = (fat_header_size + alignment - 1) // alignment * alignment
    entries = []
    payload = bytearray()
    for index, data in enumerate(slices):
        cpu_type = 0x01000007 if index == 0 else 0x0100000C
        cpu_subtype = 3 if index == 0 else 0
        entries.append((cpu_type, cpu_subtype, offset, len(data)))
        if len(payload) < offset - fat_header_size:
            payload += bytes(offset - fat_header_size - len(payload))
        payload += data
        offset = (fat_header_size + len(payload) + alignment - 1) // alignment * alignment
    out = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    for entry in entries:
        out += struct.pack(">IIIII", *entry, 12)
    out += payload
    return bytes(out)


def _verify(image: bytes, signature: bytes, signature_offset: int, image_offset: int = 0):
    return lief.MachO.CodeSignatureVerifier.verify(
        image, signature, signature_offset, image_offset
    )


def _parse_slice(data: bytes):
    fat = lief.MachO.parse(data)
    assert fat is not None
    binary = fat.at(0)
    assert binary is not None
    return binary


def test_positive_thin_and_fat():
    thin = _macho_slice()
    result = _parse_slice(thin).code_signature.verify()
    assert result.structural_valid
    assert result.bytes_match
    assert result.complete
    assert not result.trust_evaluated
    assert result.coverage == lief.MachO.CodeSignatureVerification.COVERAGE.MATCH
    assert len(result.directories) == 1
    assert result.directories[0].code_pages_failed == 0
    assert result.directories[0].verified_special_slots == [CSSLOT_ENTITLEMENTS]

    slices = [_macho_slice(), _macho_slice(cpu_type=0x0100000C)]
    fat = lief.MachO.parse(_fat(slices))
    assert fat is not None
    assert len(fat) == 2
    assert fat.at(0).code_signature.image_offset == 0x1000
    assert fat.at(1).code_signature.image_offset == 0x2000
    for binary in fat:
        result = binary.code_signature.verify()
        assert result.structural_valid
        assert result.bytes_match
        assert result.complete
        assert result.image_offset == binary.code_signature.image_offset


def test_code_pages_last_page_and_page_size_zero():
    code = bytes((index * 7) & 0xFF for index in range(5000))
    image, signature, signature_offset = _signed_image(code, page_log2=12)
    result = _verify(image, signature, signature_offset)
    assert result.complete
    assert result.directories[0].code_pages_checked == 2

    mutated = bytearray(image)
    mutated[4100] ^= 0xFF
    result = _verify(bytes(mutated), signature, signature_offset)
    assert not result.bytes_match
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.CODE_PAGE
    assert issue.slot == 1
    assert issue.file_offset == 4096
    assert issue.file_size == 904

    image, signature, signature_offset = _signed_image(code, page_log2=0)
    result = _verify(image, signature, signature_offset)
    assert result.complete
    assert result.directories[0].code_pages_checked == 1
    mutated = bytearray(image)
    mutated[4999] ^= 1
    result = _verify(bytes(mutated), signature, signature_offset)
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.CODE_PAGE
    assert issue.slot == 0
    assert issue.file_offset == 0
    assert issue.file_size == 5000


def test_special_slot_binding_and_zero_slots():
    code = b"A" * 64
    entitlements = _entitlements()
    image, signature, signature_offset = _signed_image(
        code,
        specials={CSSLOT_ENTITLEMENTS: entitlements},
        n_special_slots=5,
    )
    result = _verify(image, signature, signature_offset)
    assert result.complete
    directory = result.directories[0]
    assert directory.verified_special_slots == [CSSLOT_ENTITLEMENTS]
    assert directory.zero_special_slots == [1, 2, 3, 4]

    entitlement_blob_offset = _blob_offset(signature, CSSLOT_ENTITLEMENTS)
    entitlement_offset = signature_offset + entitlement_blob_offset
    mutated = bytearray(signature)
    mutated[entitlement_blob_offset + 9] ^= 1
    result = _verify(image, bytes(mutated), signature_offset)
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.SPECIAL_SLOT
    assert issue.slot == -CSSLOT_ENTITLEMENTS
    assert issue.file_offset == entitlement_offset
    assert issue.file_size == len(entitlements)

    # A declared, non-zero embedded slot without its blob is a mismatch.
    image, signature, signature_offset = _signed_image(
        code,
        specials={},
        special_hashes={CSSLOT_ENTITLEMENTS: _digest(b"orphan", CS_HASHTYPE_SHA256)},
        n_special_slots=5,
    )
    result = _verify(image, signature, signature_offset)
    assert not result.bytes_match
    assert result.directories[0].zero_special_slots == [1, 2, 3, 4]
    assert any(issue.slot == -CSSLOT_ENTITLEMENTS for issue in result.issues)

    # An embedded blob paired with a zero slot must not be accepted.
    image, signature, signature_offset = _signed_image(
        code,
        specials={CSSLOT_ENTITLEMENTS: entitlements},
        special_hashes={CSSLOT_ENTITLEMENTS: bytes(32)},
        n_special_slots=5,
    )
    result = _verify(image, signature, signature_offset)
    assert not result.bytes_match
    assert any(issue.slot == -CSSLOT_ENTITLEMENTS for issue in result.issues)


def test_external_and_unsupported_slots():
    code = b"A" * 64
    image, signature, signature_offset = _signed_image(
        code,
        specials={},
        special_hashes={CSSLOT_INFOSLOT: _digest(b"external-info", CS_HASHTYPE_SHA256)},
        n_special_slots=1,
    )
    result = _verify(image, signature, signature_offset)
    assert result.bytes_match
    assert result.has_external_components
    assert not result.complete
    assert result.directories[0].external_special_slots == [CSSLOT_INFOSLOT]

    image, signature, signature_offset = _signed_image(
        code,
        specials={},
        special_hashes={12: _digest(b"unknown", CS_HASHTYPE_SHA256)},
        n_special_slots=12,
    )
    result = _verify(image, signature, signature_offset)
    assert result.has_unsupported
    assert result.coverage == lief.MachO.CodeSignatureVerification.COVERAGE.UNSUPPORTED
    assert not result.complete

    image, signature, signature_offset = _signed_image(
        code,
        specials={},
        special_hashes={
            CSSLOT_DER_ENTITLEMENTS: _digest(b"missing-der", CS_HASHTYPE_SHA256)
        },
        n_special_slots=CSSLOT_DER_ENTITLEMENTS,
    )
    result = _verify(image, signature, signature_offset)
    assert result.has_unsupported
    assert not result.complete


def test_structure_and_unsupported_versions():
    code = b"A" * 64
    image, signature, signature_offset = _signed_image(code, version=0x99999)
    result = _verify(image, signature, signature_offset)
    assert result.structural_valid
    assert result.has_unsupported
    assert not result.complete

    image, signature, signature_offset = _signed_image(code, version=0x20100)
    cd_offset = _blob_offset(signature, CSSLOT_CODEDIRECTORY)
    mutated = bytearray(signature)
    struct.pack_into(">I", mutated, cd_offset + 44, 48)
    result = _verify(image, bytes(mutated), signature_offset)
    assert result.has_unsupported
    assert not result.complete

    image, signature, signature_offset = _signed_image(code)
    mutated = bytearray(signature)
    struct.pack_into(">I", mutated, 12 + 4, 12)
    result = _verify(image, bytes(mutated), signature_offset)
    assert not result.structural_valid
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.STRUCTURE
    assert issue.file_offset == signature_offset + 12

    image, signature, signature_offset = _signed_image(code, n_code_slots=2)
    result = _verify(image, signature, signature_offset)
    assert not result.structural_valid
    assert not result.bytes_match

    image, signature, signature_offset = _signed_image(code)
    cd_offset = _blob_offset(signature, CSSLOT_CODEDIRECTORY)
    mutated = bytearray(signature)
    struct.pack_into(">I", mutated, cd_offset + 16, 0xFFFFFF)
    result = _verify(image, bytes(mutated), signature_offset)
    assert not result.structural_valid
    assert not result.bytes_match
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.STRUCTURE
    assert issue.file_offset == signature_offset + cd_offset + 0xFFFFFF

    result = _verify(image, signature, len(image))
    assert not result.structural_valid
    issue = result.issues[0]
    assert issue.kind == lief.MachO.CodeSignatureVerification.ISSUE_KIND.STRUCTURE
    assert issue.file_offset == len(image)


def test_alternate_code_directories_must_all_match():
    good = _macho_slice()
    bad_image = bytearray(good)
    bad_image[40] ^= 1
    alternate = _macho_slice(
        cd_options=[
            {"slot": CSSLOT_CODEDIRECTORY},
            {"slot": CSSLOT_ALTERNATE_CODEDIRECTORIES, "image": bytes(bad_image[:120])},
        ]
    )
    binary = _parse_slice(alternate)
    result = binary.code_signature.verify()
    assert len(result.directories) == 2
    assert result.directories[0].coverage == (
        lief.MachO.CodeSignatureVerification.COVERAGE.MATCH
    )
    assert result.directories[1].coverage == (
        lief.MachO.CodeSignatureVerification.COVERAGE.MISMATCH
    )
    assert not result.bytes_match
    assert not result.complete
    assert any(issue.directory_index == 1 for issue in result.issues)


def test_fat_failure_is_located_in_the_correct_slice():
    first = _macho_slice()
    second = bytearray(_macho_slice(cpu_type=0x0100000C))
    fat = _fat([first, bytes(second)])
    second_offset = struct.unpack_from(">I", fat, 8 + 20 + 8)[0]
    mutated = bytearray(fat)
    mutated[second_offset + 28] ^= 1

    parsed = lief.MachO.parse(bytes(mutated))
    assert parsed is not None
    assert parsed.at(0).code_signature.verify().complete
    result = parsed.at(1).code_signature.verify()
    assert not result.bytes_match
    issue = result.issues[0]
    assert issue.slice_offset == second_offset
    assert issue.file_offset == second_offset
    assert issue.file_size == 120


def test_supported_hash_and_version_lists_are_exact():
    verifier = lief.MachO.CodeSignatureVerifier
    assert verifier.supported_versions() == [
        0x20001,
        0x20100,
        0x20200,
        0x20300,
        0x20400,
        0x20500,
    ]
    assert verifier.supported_hash_types() == [
        CS_HASHTYPE_SHA1,
        CS_HASHTYPE_SHA256,
        CS_HASHTYPE_SHA256_TRUNCATED,
        CS_HASHTYPE_SHA384,
        CS_HASHTYPE_SHA512,
    ]
    for hash_type in verifier.supported_hash_types():
        code = b"A" * 64
        image, signature, signature_offset = _signed_image(
            code, hash_type=hash_type
        )
        result = _verify(image, signature, signature_offset)
        assert result.complete, hash_type
