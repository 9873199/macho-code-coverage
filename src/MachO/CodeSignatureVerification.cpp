/* Copyright 2017 - 2026 R. Thomas
 * Copyright 2017 - 2026 Quarkslab
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <algorithm>
#include <cstdint>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "LIEF/MachO/CodeSignature.hpp"
#include "LIEF/MachO/CodeSignatureVerification.hpp"

#include "hash_stream.hpp"

namespace LIEF::MachO {

namespace {

constexpr uint32_t CSMAGIC_CODEDIRECTORY = 0xfade0c02;
constexpr uint32_t CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
constexpr uint32_t CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171;
constexpr uint32_t CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172;

constexpr uint32_t CSSLOT_CODEDIRECTORY = 0;
constexpr uint32_t CSSLOT_INFOSLOT = 1;
constexpr uint32_t CSSLOT_ENTITLEMENTS = 5;
constexpr uint32_t CSSLOT_DER_ENTITLEMENTS = 7;
constexpr uint32_t CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000;
constexpr uint32_t CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT = 0x1005;

constexpr uint32_t CS_SUPPORTSSCATTER = 0x20100;
constexpr uint32_t CS_SUPPORTSTEAMID = 0x20200;
constexpr uint32_t CS_SUPPORTSCODELIMIT64 = 0x20300;
constexpr uint32_t CS_SUPPORTSEXECSEG = 0x20400;
constexpr uint32_t CS_SUPPORTSRUNTIME = 0x20500;

constexpr uint8_t CS_HASHTYPE_SHA1 = 1;
constexpr uint8_t CS_HASHTYPE_SHA256 = 2;
constexpr uint8_t CS_HASHTYPE_SHA256_TRUNCATED = 3;
constexpr uint8_t CS_HASHTYPE_SHA384 = 4;
constexpr uint8_t CS_HASHTYPE_SHA512 = 5;

constexpr size_t MAX_REPORTED_PAGE_FAILURES = 4096;

uint32_t read_be32(const uint8_t* data) {
  return (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
         (uint32_t(data[2]) << 8) | uint32_t(data[3]);
}

uint64_t read_be64(const uint8_t* data) {
  return (uint64_t(read_be32(data)) << 32) | uint64_t(read_be32(data + 4));
}

bool read_u32(span<const uint8_t> data, uint64_t offset, uint32_t& value) {
  if (offset > data.size() || sizeof(uint32_t) > data.size() - offset) {
    return false;
  }
  value = read_be32(data.data() + offset);
  return true;
}

bool read_u64(span<const uint8_t> data, uint64_t offset, uint64_t& value) {
  if (offset > data.size() || sizeof(uint64_t) > data.size() - offset) {
    return false;
  }
  value = read_be64(data.data() + offset);
  return true;
}

bool range_ok(uint64_t offset, uint64_t size, uint64_t total) {
  return offset <= total && size <= total - offset;
}

uint64_t saturating_add(uint64_t lhs, uint64_t rhs) {
  if (rhs > std::numeric_limits<uint64_t>::max() - lhs) {
    return std::numeric_limits<uint64_t>::max();
  }
  return lhs + rhs;
}

bool is_zero(span<const uint8_t> data) {
  return std::all_of(data.begin(), data.end(), [](uint8_t v) { return v == 0; });
}

const char* coverage_to_string(CodeSignatureVerification::COVERAGE coverage) {
  using COVERAGE = CodeSignatureVerification::COVERAGE;
  switch (coverage) {
    case COVERAGE::MATCH: return "MATCH";
    case COVERAGE::MISMATCH: return "MISMATCH";
    case COVERAGE::UNSUPPORTED: return "UNSUPPORTED";
    case COVERAGE::NOT_CHECKED: return "NOT_CHECKED";
  }
  return "UNKNOWN";
}

const char* issue_kind_to_string(CodeSignatureVerification::ISSUE_KIND kind) {
  using KIND = CodeSignatureVerification::ISSUE_KIND;
  switch (kind) {
    case KIND::STRUCTURE: return "STRUCTURE";
    case KIND::UNSUPPORTED: return "UNSUPPORTED";
    case KIND::CODE_PAGE: return "CODE_PAGE";
    case KIND::SPECIAL_SLOT: return "SPECIAL_SLOT";
    case KIND::EXTERNAL_COMPONENT: return "EXTERNAL_COMPONENT";
  }
  return "UNKNOWN";
}

bool hash_type_details(uint8_t hash_type, uint8_t& expected_size,
                       hashstream::HASH& hasher) {
  switch (hash_type) {
    case CS_HASHTYPE_SHA1:
      expected_size = 20;
      hasher = hashstream::HASH::SHA1;
      return true;
    case CS_HASHTYPE_SHA256:
      expected_size = 32;
      hasher = hashstream::HASH::SHA256;
      return true;
    case CS_HASHTYPE_SHA256_TRUNCATED:
      expected_size = 20;
      hasher = hashstream::HASH::SHA256;
      return true;
    case CS_HASHTYPE_SHA384:
      expected_size = 48;
      hasher = hashstream::HASH::SHA384;
      return true;
    case CS_HASHTYPE_SHA512:
      expected_size = 64;
      hasher = hashstream::HASH::SHA512;
      return true;
    default:
      return false;
  }
}

bool compute_hash(hashstream::HASH type, span<const uint8_t> data,
                  std::vector<uint8_t>& digest) {
  hashstream hasher(type);
  hasher.write(data.data(), data.size());
  hasher.get(digest);
  return !digest.empty();
}

struct BlobIndex {
  uint32_t type = 0;
  uint32_t offset = 0;
  uint32_t length = 0;
  uint32_t magic = 0;
};

struct SuperBlob {
  uint32_t length = 0;
  std::vector<BlobIndex> blobs;
};

} // namespace

namespace details {

struct CodeSignatureVerificationBuilder {
  CodeSignatureVerification result;
  span<const uint8_t> image;
  span<const uint8_t> signature;
  uint64_t signature_file_offset = 0;
  SuperBlob superblob;
  uint32_t page_failures_reported = 0;

  CodeSignatureVerificationBuilder(span<const uint8_t> image_,
                                   span<const uint8_t> signature_,
                                   uint64_t signature_file_offset_,
                                   uint64_t image_offset_) :
    image(image_),
    signature(signature_),
    signature_file_offset(signature_file_offset_) {
    result.image_offset_ = image_offset_;
    result.image_size_ = image.size();
  }

  void issue(CodeSignatureVerification::ISSUE_KIND kind,
             uint32_t directory_index, uint32_t directory_slot, int64_t slot,
             uint64_t slice_relative_offset, uint64_t size,
             uint64_t hash_relative_offset, std::string message) {
    CodeSignatureVerification::Issue item;
    item.kind_ = kind;
    item.directory_index_ = directory_index;
    item.directory_slot_ = directory_slot;
    item.slot_ = slot;
    item.slice_offset_ = result.image_offset_;
    item.file_offset_ =
      saturating_add(result.image_offset_, slice_relative_offset);
    item.file_size_ = size;
    item.hash_offset_ =
      saturating_add(result.image_offset_, hash_relative_offset);
    item.message_ = std::move(message);
    result.issues_.push_back(std::move(item));
  }

  void structure_issue(CodeSignatureVerification::Directory& dir,
                       uint64_t cd_relative_offset, uint64_t size,
                       std::string message) {
    dir.structural_valid_ = false;
    result.structural_valid_ = false;
    const uint64_t offset =
      saturating_add(signature_file_offset, cd_relative_offset);
    issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, dir.index_,
          dir.slot_, 0, offset, size, offset,
          std::move(message));
  }

  void unsupported_issue(CodeSignatureVerification::Directory& dir,
                         uint64_t cd_relative_offset, uint64_t size,
                         std::string message) {
    dir.coverage_ = CodeSignatureVerification::COVERAGE::UNSUPPORTED;
    result.has_unsupported_ = true;
    const uint64_t offset =
      saturating_add(signature_file_offset, cd_relative_offset);
    issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED, dir.index_,
          dir.slot_, 0, offset, size, offset,
          std::move(message));
  }

  void page_mismatch(CodeSignatureVerification::Directory& dir,
                     uint32_t page, uint64_t page_offset, uint64_t page_size,
                     uint64_t hash_relative_offset) {
    dir.code_pages_failed_++;
    if (page_failures_reported < MAX_REPORTED_PAGE_FAILURES) {
      page_failures_reported++;
      std::ostringstream oss;
      oss << "code page " << page << " hash mismatch";
      issue(CodeSignatureVerification::ISSUE_KIND::CODE_PAGE, dir.index_,
            dir.slot_, page, page_offset, page_size, hash_relative_offset,
            oss.str());
    }
  }

  bool parse_superblob() {
    if (signature.empty()) {
      result.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, 0, signature_file_offset,
            "empty LC_CODE_SIGNATURE payload");
      return false;
    }
    if (image.empty()) {
      result.has_unsupported_ = true;
      result.coverage_ = CodeSignatureVerification::COVERAGE::UNSUPPORTED;
      issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED, 0, 0, 0,
            signature_file_offset, 0, signature_file_offset,
            "Mach-O slice bytes are not available for verification");
      return false;
    }
    if (!range_ok(signature_file_offset, signature.size(), image.size())) {
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, signature.size(), signature_file_offset,
            "LC_CODE_SIGNATURE range crosses the Mach-O slice boundary");
      return false;
    }

    uint32_t magic = 0;
    uint32_t length = 0;
    uint32_t count = 0;
    if (!read_u32(signature, 0, magic) || !read_u32(signature, 4, length) ||
        !read_u32(signature, 8, count))
    {
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, signature.size(), signature_file_offset,
            "truncated SuperBlob header");
      return false;
    }

    if (magic != CSMAGIC_EMBEDDED_SIGNATURE) {
      std::ostringstream oss;
      oss << "unexpected SuperBlob magic 0x" << std::hex << magic;
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, 4, signature_file_offset, oss.str());
      return false;
    }

    if (length < 12 || length > signature.size()) {
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, length, signature_file_offset,
            "SuperBlob length is outside the LC_CODE_SIGNATURE payload");
      return false;
    }
    superblob.length = length;

    const uint64_t index_size = uint64_t(count) * 8;
    if (index_size > length - 12) {
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, length, signature_file_offset,
            "SuperBlob index count exceeds its declared length");
      return false;
    }
    const uint64_t index_end = 12 + index_size;

    bool ok = true;
    std::set<uint32_t> seen_types;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (uint32_t i = 0; i < count; ++i) {
      const uint64_t entry_offset = 12 + uint64_t(i) * 8;
      uint32_t type = 0;
      uint32_t blob_offset = 0;
      if (!read_u32(signature, entry_offset, type) ||
          !read_u32(signature, entry_offset + 4, blob_offset))
      {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, 0, 0,
              signature_file_offset + entry_offset, 8,
              signature_file_offset + entry_offset,
              "truncated SuperBlob index entry");
        continue;
      }

      if (blob_offset < index_end) {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, type, 0,
              signature_file_offset + blob_offset, 0,
              signature_file_offset + entry_offset,
              "SuperBlob blob offset overlaps the index table");
        continue;
      }

      uint32_t blob_magic = 0;
      uint32_t blob_length = 0;
      if (!read_u32(signature, blob_offset, blob_magic) ||
          !read_u32(signature, uint64_t(blob_offset) + 4, blob_length))
      {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, type, 0,
              signature_file_offset + blob_offset, 8,
              signature_file_offset + entry_offset,
              "SuperBlob blob header is outside the declared SuperBlob");
        continue;
      }

      if (blob_length < 8 ||
          !range_ok(blob_offset, blob_length, length))
      {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, type, 0,
              signature_file_offset + blob_offset, blob_length,
              signature_file_offset + entry_offset,
              "SuperBlob blob range is invalid");
        continue;
      }

      if (!seen_types.insert(type).second) {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, type, 0,
              signature_file_offset + blob_offset, blob_length,
              signature_file_offset + entry_offset,
              "duplicate SuperBlob index type");
      }

      superblob.blobs.push_back(
        BlobIndex{type, blob_offset, blob_length, blob_magic});
      ranges.emplace_back(blob_offset, uint64_t(blob_offset) + blob_length);
    }

    std::sort(ranges.begin(), ranges.end());
    if (ranges.empty()) {
      if (length != 12) {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
              signature_file_offset, length, signature_file_offset,
              "empty SuperBlob has trailing bytes");
      }
    } else {
      if (ranges.front().first != index_end) {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
              signature_file_offset + ranges.front().first, 0,
              signature_file_offset + index_end,
              "SuperBlob blobs do not start immediately after the index");
      }
      for (size_t i = 1; i < ranges.size(); ++i) {
        if (ranges[i].first != ranges[i - 1].second) {
          ok = false;
          const uint64_t rel = ranges[i].first;
          const bool overlap = ranges[i].first < ranges[i - 1].second;
          issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, i, 0, 0,
                signature_file_offset + rel, 0,
                signature_file_offset + rel,
                overlap ? "overlapping SuperBlob blobs"
                        : "gap between SuperBlob blobs");
        }
      }
      if (ranges.back().second != length) {
        ok = false;
        issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
              signature_file_offset + ranges.back().second, 0,
              signature_file_offset + length,
              "SuperBlob blobs do not end at the declared length");
      }
    }

    return ok;
  }

  const BlobIndex* find_blob(uint32_t type) const {
    const auto it = std::find_if(
      superblob.blobs.begin(), superblob.blobs.end(),
      [type](const BlobIndex& blob) { return blob.type == type; });
    return it == superblob.blobs.end() ? nullptr : &*it;
  }

  void verify_directory(const BlobIndex& blob, uint32_t index) {
    CodeSignatureVerification::Directory dir;
    dir.index_ = index;
    dir.slot_ = blob.type;
    dir.blob_offset_ = blob.offset;
    dir.blob_size_ = blob.length;
    dir.structural_valid_ = true;
    result.directories_.push_back(std::move(dir));
    CodeSignatureVerification::Directory& directory = result.directories_.back();

    const uint64_t cd_start = uint64_t(blob.offset);
    const span<const uint8_t> cd =
      signature.subspan(cd_start, blob.length);

    if (blob.magic != CSMAGIC_CODEDIRECTORY) {
      structure_issue(directory, cd_start, 8,
                      "SuperBlob slot does not contain a CodeDirectory");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }
    if (blob.length < 44) {
      structure_issue(directory, cd_start, blob.length,
                      "truncated CodeDirectory header");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    uint32_t version = 0;
    uint32_t flags = 0;
    uint32_t hash_offset = 0;
    uint32_t ident_offset = 0;
    uint32_t n_special_slots = 0;
    uint32_t n_code_slots = 0;
    uint32_t code_limit32 = 0;
    uint32_t hash_size = 0;
    uint32_t hash_type = 0;
    uint32_t page_size = 0;
    read_u32(cd, 8, version);
    read_u32(cd, 12, flags);
    read_u32(cd, 16, hash_offset);
    read_u32(cd, 20, ident_offset);
    read_u32(cd, 24, n_special_slots);
    read_u32(cd, 28, n_code_slots);
    read_u32(cd, 32, code_limit32);
    hash_size = cd[36];
    hash_type = cd[37];
    page_size = cd[39];

    directory.version_ = version;
    directory.flags_ = flags;
    directory.hash_type_ = static_cast<uint8_t>(hash_type);
    directory.hash_size_ = static_cast<uint8_t>(hash_size);
    directory.page_size_ = page_size;
    directory.n_special_slots_ = n_special_slots;
    directory.n_code_slots_ = n_code_slots;

    const std::vector<uint32_t>& versions =
      CodeSignatureVerifier::supported_versions();
    if (std::find(versions.begin(), versions.end(), version) == versions.end()) {
      unsupported_issue(directory, cd_start, 4,
                        "unsupported CodeDirectory version");
      return;
    }

    uint64_t header_size = 44;
    if (version >= CS_SUPPORTSSCATTER) {
      header_size = 48;
    }
    if (version >= CS_SUPPORTSTEAMID) {
      header_size = 52;
    }
    if (version >= CS_SUPPORTSCODELIMIT64) {
      header_size = 64;
    }
    if (version >= CS_SUPPORTSEXECSEG) {
      header_size = 88;
    }
    if (version >= CS_SUPPORTSRUNTIME) {
      header_size = 96;
    }

    if (blob.length < header_size) {
      structure_issue(directory, cd_start, blob.length,
                      "CodeDirectory version requires a larger header");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    uint32_t scatter_offset = 0;
    uint32_t team_offset = 0;
    uint64_t code_limit64 = 0;
    uint32_t pre_encrypt_offset = 0;
    if (version >= CS_SUPPORTSSCATTER) {
      read_u32(cd, 44, scatter_offset);
    }
    if (version >= CS_SUPPORTSTEAMID) {
      read_u32(cd, 48, team_offset);
    }
    if (version >= CS_SUPPORTSCODELIMIT64) {
      read_u64(cd, 56, code_limit64);
    }
    if (version >= CS_SUPPORTSRUNTIME) {
      read_u32(cd, 92, pre_encrypt_offset);
    }

    if (scatter_offset != 0) {
      if (scatter_offset < header_size ||
          !range_ok(scatter_offset, 24, blob.length))
      {
        structure_issue(directory, cd_start + scatter_offset, 24,
                        "scatter vector is outside the CodeDirectory");
        directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
        return;
      }
      unsupported_issue(directory, cd_start + scatter_offset, 24,
                        "scatter vectors are not implemented");
      return;
    }
    if (pre_encrypt_offset != 0) {
      const uint64_t pre_encrypt_size = uint64_t(n_code_slots) * hash_size;
      if (pre_encrypt_offset < header_size ||
          !range_ok(pre_encrypt_offset, pre_encrypt_size, blob.length))
      {
        structure_issue(directory, cd_start + pre_encrypt_offset,
                        pre_encrypt_size,
                        "pre-encrypt hash array is outside the CodeDirectory");
        directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
        return;
      }
      unsupported_issue(directory, cd_start + pre_encrypt_offset,
                        pre_encrypt_size,
                        "pre-encrypt hash arrays are not implemented");
      return;
    }

    uint8_t expected_hash_size = 0;
    hashstream::HASH hasher_type = hashstream::HASH::SHA256;
    if (!hash_type_details(static_cast<uint8_t>(hash_type),
                           expected_hash_size, hasher_type))
    {
      unsupported_issue(directory, cd_start + 37, 1,
                        "unsupported CodeDirectory hash algorithm");
      return;
    }
    if (hash_size != expected_hash_size) {
      structure_issue(directory, cd_start + 36, 1,
                      "CodeDirectory hashSize does not match hashType");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    if (ident_offset >= blob.length ||
        std::find(cd.begin() + ident_offset, cd.end(), uint8_t{0}) == cd.end())
    {
      structure_issue(directory, cd_start + ident_offset, 0,
                      "CodeDirectory identifier is not NUL-terminated");
    }
    if (version >= CS_SUPPORTSTEAMID && team_offset != 0 &&
        (team_offset >= blob.length ||
         std::find(cd.begin() + team_offset, cd.end(), uint8_t{0}) == cd.end()))
    {
      structure_issue(directory, cd_start + team_offset, 0,
                      "CodeDirectory team identifier is not NUL-terminated");
    }

    const uint64_t code_limit =
      version >= CS_SUPPORTSCODELIMIT64 && code_limit64 != 0 ?
        code_limit64 :
        uint64_t(code_limit32);
    directory.code_limit_ = code_limit;

    if (image.empty()) {
      unsupported_issue(directory, 0, 0,
                        "Mach-O slice bytes are not available for verification");
      return;
    }
    if (code_limit > image.size()) {
      directory.structural_valid_ = false;
      result.structural_valid_ = false;
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE,
            directory.index_, directory.slot_, 0, 0, code_limit,
            signature_file_offset,
            "codeLimit exceeds the Mach-O slice");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    uint64_t expected_code_slots = 0;
    uint64_t page_bytes = 0;
    if (page_size == 0) {
      expected_code_slots = code_limit == 0 ? 0 : 1;
    } else {
      if (page_size >= 64) {
        structure_issue(directory, cd_start + 39, 1,
                        "CodeDirectory pageSize overflows the page size");
        directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
        return;
      }
      if (code_limit == 0) {
        structure_issue(directory, cd_start + 32, 4,
                        "paged CodeDirectory has a zero codeLimit");
        directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
        return;
      }
      page_bytes = uint64_t(1) << page_size;
      expected_code_slots =
        code_limit / page_bytes + (code_limit % page_bytes != 0);
    }

    if (expected_code_slots != n_code_slots) {
      std::ostringstream oss;
      oss << "nCodeSlots=" << n_code_slots
          << " does not cover codeLimit=" << code_limit
          << " with pageSize=" << page_size;
      structure_issue(directory, cd_start + 28, 4, oss.str());
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    const uint64_t special_bytes = uint64_t(n_special_slots) * hash_size;
    const uint64_t code_bytes = uint64_t(n_code_slots) * hash_size;
    if (special_bytes > hash_offset) {
      structure_issue(directory, cd_start + 16, 4,
                      "special hash array underflows hashOffset");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }
    const uint64_t special_start = hash_offset - special_bytes;
    if (special_start < header_size) {
      structure_issue(directory, cd_start + special_start, special_bytes,
                      "hash array overlaps the CodeDirectory header");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }
    if (!range_ok(hash_offset, code_bytes, blob.length)) {
      structure_issue(directory, cd_start + hash_offset, code_bytes,
                      "code hash array is outside the CodeDirectory");
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return;
    }

    bool unsupported = false;
    bool mismatch = false;
    const span<const uint8_t> code_hashes =
      cd.subspan(hash_offset, code_bytes);

    for (uint32_t slot = 1; slot <= n_special_slots; ++slot) {
      const uint64_t slot_index = uint64_t(slot) * hash_size;
      const uint64_t local_hash_offset = hash_offset - slot_index;
      const span<const uint8_t> expected =
        cd.subspan(local_hash_offset, hash_size);
      const bool zero = is_zero(expected);
      const BlobIndex* component = find_blob(slot);

      if (component == nullptr) {
        if (zero) {
          directory.zero_special_slots_.push_back(slot);
        } else if (slot == CSSLOT_INFOSLOT) {
          directory.external_special_slots_.push_back(slot);
          result.has_external_components_ = true;
          issue(CodeSignatureVerification::ISSUE_KIND::EXTERNAL_COMPONENT,
                directory.index_, directory.slot_, -int64_t(slot),
                signature_file_offset + cd_start + local_hash_offset,
                hash_size,
                signature_file_offset + cd_start + local_hash_offset,
                "slot -1 references an external Info.plist, which is not "
                "part of this Mach-O slice");
        } else if (slot == CSSLOT_DER_ENTITLEMENTS) {
          unsupported = true;
          result.has_unsupported_ = true;
          issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED,
                directory.index_, directory.slot_, -int64_t(slot),
                signature_file_offset + cd_start + local_hash_offset,
                hash_size,
                signature_file_offset + cd_start + local_hash_offset,
                "DER entitlement slot is set but no embedded DER blob exists");
        } else if (slot <= 11) {
          mismatch = true;
          issue(CodeSignatureVerification::ISSUE_KIND::SPECIAL_SLOT,
                directory.index_, directory.slot_, -int64_t(slot),
                signature_file_offset + cd_start + local_hash_offset,
                hash_size,
                signature_file_offset + cd_start + local_hash_offset,
                "declared special slot has no corresponding embedded blob");
        } else {
          unsupported = true;
          result.has_unsupported_ = true;
          issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED,
                directory.index_, directory.slot_, -int64_t(slot),
                signature_file_offset + cd_start + local_hash_offset,
                hash_size,
                signature_file_offset + cd_start + local_hash_offset,
                "unknown non-zero special slot");
        }
        continue;
      }

      if (zero) {
        mismatch = true;
        issue(CodeSignatureVerification::ISSUE_KIND::SPECIAL_SLOT,
              directory.index_, directory.slot_, -int64_t(slot),
              signature_file_offset + component->offset, component->length,
              signature_file_offset + cd_start + local_hash_offset,
              "special slot is zero while the matching blob is present");
        continue;
      }

      if (slot == CSSLOT_ENTITLEMENTS &&
          component->magic != CSMAGIC_EMBEDDED_ENTITLEMENTS)
      {
        structure_issue(directory, component->offset, 4,
                        "entitlements slot does not contain an entitlements "
                        "blob");
      }
      if (slot == CSSLOT_DER_ENTITLEMENTS &&
          component->magic != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS)
      {
        structure_issue(directory, component->offset, 4,
                        "DER entitlements slot does not contain a DER "
                        "entitlements blob");
      }

      std::vector<uint8_t> digest;
      const span<const uint8_t> component_data =
        signature.subspan(component->offset, component->length);
      if (!compute_hash(hasher_type, component_data, digest)) {
        unsupported = true;
        result.has_unsupported_ = true;
        issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED,
              directory.index_, directory.slot_, -int64_t(slot),
              signature_file_offset + component->offset, component->length,
              signature_file_offset + cd_start + local_hash_offset,
              "failed to compute special slot digest");
        continue;
      }

      if (digest.size() < hash_size ||
          !std::equal(expected.begin(), expected.end(), digest.begin()))
      {
        mismatch = true;
        issue(CodeSignatureVerification::ISSUE_KIND::SPECIAL_SLOT,
              directory.index_, directory.slot_, -int64_t(slot),
              signature_file_offset + component->offset, component->length,
              signature_file_offset + cd_start + local_hash_offset,
              "special slot hash mismatch");
      } else {
        directory.verified_special_slots_.push_back(slot);
      }
    }

    for (const BlobIndex& component : superblob.blobs) {
      if (component.type == CSSLOT_CODEDIRECTORY || component.type > 11) {
        continue;
      }
      if (component.type > n_special_slots) {
        mismatch = true;
        issue(CodeSignatureVerification::ISSUE_KIND::SPECIAL_SLOT,
              directory.index_, directory.slot_, -int64_t(component.type),
              signature_file_offset + component.offset, component.length,
              signature_file_offset + cd_start,
              "embedded special blob is not declared by this CodeDirectory");
      }
    }

    for (uint32_t page = 0; page < n_code_slots; ++page) {
      uint64_t page_start = 0;
      uint64_t this_page = code_limit;
      if (page_bytes != 0) {
        page_start = uint64_t(page) * page_bytes;
        this_page = std::min(page_bytes, code_limit - page_start);
      }

      const span<const uint8_t> page_data =
        image.subspan(page_start, this_page);
      std::vector<uint8_t> digest;
      if (!compute_hash(hasher_type, page_data, digest)) {
        unsupported = true;
        result.has_unsupported_ = true;
        issue(CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED,
              directory.index_, directory.slot_, page, page_start, this_page,
              signature_file_offset + cd_start + hash_offset +
                uint64_t(page) * hash_size,
              "failed to compute code page digest");
        continue;
      }

      directory.code_pages_checked_++;
      const span<const uint8_t> expected(
        code_hashes.data() + uint64_t(page) * hash_size, hash_size);
      if (digest.size() < hash_size ||
          !std::equal(expected.begin(), expected.end(), digest.begin()))
      {
        mismatch = true;
        page_mismatch(directory, page, page_start, this_page,
                      signature_file_offset + cd_start + hash_offset +
                        uint64_t(page) * hash_size);
      }
    }

    if (unsupported) {
      directory.coverage_ = CodeSignatureVerification::COVERAGE::UNSUPPORTED;
    } else if (mismatch) {
      directory.coverage_ = CodeSignatureVerification::COVERAGE::MISMATCH;
    } else if (directory.structural_valid_) {
      directory.coverage_ = CodeSignatureVerification::COVERAGE::MATCH;
    } else {
      directory.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
    }
  }

  CodeSignatureVerification run() {
    result.structural_valid_ = false;
    result.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;

    if (!parse_superblob()) {
      result.structural_valid_ = false;
      if (!result.has_unsupported_) {
        result.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      }
      return std::move(result);
    }
    result.structural_valid_ = true;

    std::vector<BlobIndex> directories;
    bool has_primary = false;
    for (const BlobIndex& blob : superblob.blobs) {
      if (blob.type == CSSLOT_CODEDIRECTORY) {
        has_primary = true;
        directories.push_back(blob);
      } else if (blob.type >= CSSLOT_ALTERNATE_CODEDIRECTORIES &&
                 blob.type < CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT)
      {
        directories.push_back(blob);
      }
    }
    std::sort(directories.begin(), directories.end(),
              [](const BlobIndex& lhs, const BlobIndex& rhs) {
                return lhs.type < rhs.type;
              });

    if (!has_primary) {
      result.structural_valid_ = false;
      issue(CodeSignatureVerification::ISSUE_KIND::STRUCTURE, 0, 0, 0,
            signature_file_offset, 0, signature_file_offset,
            "SuperBlob has no primary CodeDirectory");
    }
    if (directories.empty()) {
      result.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
      return std::move(result);
    }

    for (uint32_t i = 0; i < directories.size(); ++i) {
      verify_directory(directories[i], i);
    }

    bool any_checked = false;
    bool any_match = true;
    bool any_mismatch = false;
    bool any_unsupported = false;
    for (const CodeSignatureVerification::Directory& dir :
         result.directories_)
    {
      if (!dir.structural_valid_) {
        result.structural_valid_ = false;
      }
      switch (dir.coverage_) {
        case CodeSignatureVerification::COVERAGE::MATCH:
          any_checked = true;
          break;
        case CodeSignatureVerification::COVERAGE::MISMATCH:
          any_checked = true;
          any_match = false;
          any_mismatch = true;
          break;
        case CodeSignatureVerification::COVERAGE::UNSUPPORTED:
          any_checked = true;
          any_match = false;
          any_unsupported = true;
          result.has_unsupported_ = true;
          break;
        case CodeSignatureVerification::COVERAGE::NOT_CHECKED:
          any_match = false;
          break;
      }
    }

    if (any_mismatch) {
      result.coverage_ = CodeSignatureVerification::COVERAGE::MISMATCH;
    } else if (any_unsupported) {
      result.coverage_ = CodeSignatureVerification::COVERAGE::UNSUPPORTED;
    } else if (any_checked && any_match) {
      result.coverage_ = CodeSignatureVerification::COVERAGE::MATCH;
    } else {
      result.coverage_ = CodeSignatureVerification::COVERAGE::NOT_CHECKED;
    }

    return std::move(result);
  }
};

} // namespace details

const std::vector<uint32_t>& CodeSignatureVerifier::supported_versions() {
  static const std::vector<uint32_t> versions = {
    0x20001, 0x20100, 0x20200, 0x20300, 0x20400, 0x20500,
  };
  return versions;
}

const std::vector<uint8_t>& CodeSignatureVerifier::supported_hash_types() {
  static const std::vector<uint8_t> types = {
    CS_HASHTYPE_SHA1,
    CS_HASHTYPE_SHA256,
    CS_HASHTYPE_SHA256_TRUNCATED,
    CS_HASHTYPE_SHA384,
    CS_HASHTYPE_SHA512,
  };
  return types;
}

CodeSignatureVerification CodeSignatureVerifier::verify(
  const CodeSignature& signature) {
  return verify(signature.image_, signature.content(), signature.data_offset(),
                signature.image_offset_);
}

CodeSignatureVerification CodeSignatureVerifier::verify(
  span<const uint8_t> image, span<const uint8_t> signature,
  uint64_t signature_file_offset, uint64_t image_offset) {
  details::CodeSignatureVerificationBuilder builder(
    image, signature, signature_file_offset, image_offset);
  return builder.run();
}

std::string CodeSignatureVerification::to_string() const {
  std::ostringstream oss;
  oss << "CodeSignatureVerification(slice_offset=" << image_offset_
      << ", image_size=" << image_size_
      << ", structural=" << (structural_valid_ ? "valid" : "invalid")
      << ", coverage=" << coverage_to_string(coverage_)
      << ", trust_evaluated=false";
  if (has_external_components_) {
    oss << ", external_components=unverified";
  }
  if (has_unsupported_) {
    oss << ", unsupported=true";
  }
  oss << ", directories=" << directories_.size()
      << ", issues=" << issues_.size() << ")";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os,
                         const CodeSignatureVerification& result) {
  os << result.to_string();
  for (const CodeSignatureVerification::Issue& issue : result.issues()) {
    os << "\n  [" << issue_kind_to_string(issue.kind()) << "]"
       << " slice=" << issue.slice_offset()
       << " range=[" << issue.file_offset() << ", "
       << saturating_add(issue.file_offset(), issue.file_size()) << ")"
       << " directory=" << issue.directory_index()
       << " slot=" << issue.slot()
       << " hash_offset=" << issue.hash_offset()
       << ": " << issue.message();
  }
  return os;
}

} // namespace LIEF::MachO
