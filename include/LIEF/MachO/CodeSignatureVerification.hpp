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
#ifndef LIEF_MACHO_CODE_SIGNATURE_VERIFICATION_H
#define LIEF_MACHO_CODE_SIGNATURE_VERIFICATION_H
#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

#include "LIEF/span.hpp"
#include "LIEF/visibility.h"

namespace LIEF::MachO {

class CodeSignature;
namespace details {
struct CodeSignatureVerificationBuilder;
}

/// Result of an offline CodeDirectory coverage check.
///
/// This object deliberately does **not** evaluate platform trust, certificate
/// chains, notarization, or developer identity. It only reports whether the
/// bytes covered by the embedded CodeDirectory are consistent with the hashes
/// stored in that CodeDirectory.
class LIEF_API CodeSignatureVerification {
  public:
  enum class ISSUE_KIND : uint8_t {
    STRUCTURE,
    UNSUPPORTED,
    CODE_PAGE,
    SPECIAL_SLOT,
    EXTERNAL_COMPONENT,
  };

  /// Status of the byte-coverage check.
  enum class COVERAGE : uint8_t {
    MATCH,
    MISMATCH,
    UNSUPPORTED,
    NOT_CHECKED,
  };

  /// A single diagnostic. File ranges are absolute in the input when the
  /// signature was parsed from a fat binary; `slice_offset` identifies the
  /// containing slice.
  class LIEF_API Issue {
    public:
    Issue() = default;

    ISSUE_KIND kind() const {
      return kind_;
    }

    uint32_t directory_index() const {
      return directory_index_;
    }

    uint32_t directory_slot() const {
      return directory_slot_;
    }

    /// Non-negative for a code page, negative for a special slot, 0 otherwise.
    int64_t slot() const {
      return slot_;
    }

    uint64_t slice_offset() const {
      return slice_offset_;
    }

    /// Offset of the checked bytes (not the hash slot).
    uint64_t file_offset() const {
      return file_offset_;
    }

    uint64_t file_size() const {
      return file_size_;
    }

    /// Offset of the corresponding hash slot in the input.
    uint64_t hash_offset() const {
      return hash_offset_;
    }

    const std::string& message() const {
      return message_;
    }

    private:
    friend class CodeSignatureVerifier;
    friend struct details::CodeSignatureVerificationBuilder;
    ISSUE_KIND kind_ = ISSUE_KIND::STRUCTURE;
    uint32_t directory_index_ = 0;
    uint32_t directory_slot_ = 0;
    int64_t slot_ = 0;
    uint64_t slice_offset_ = 0;
    uint64_t file_offset_ = 0;
    uint64_t file_size_ = 0;
    uint64_t hash_offset_ = 0;
    std::string message_;
  };

  /// Summary for one primary or alternate CodeDirectory.
  class LIEF_API Directory {
    public:
    Directory() = default;

    uint32_t index() const {
      return index_;
    }

    /// SuperBlob type: 0 for the primary CodeDirectory, 0x1000+n for alternates.
    uint32_t slot() const {
      return slot_;
    }

    uint32_t version() const {
      return version_;
    }

    uint32_t flags() const {
      return flags_;
    }

    uint8_t hash_type() const {
      return hash_type_;
    }

    uint8_t hash_size() const {
      return hash_size_;
    }

    uint32_t page_size() const {
      return page_size_;
    }

    uint32_t n_special_slots() const {
      return n_special_slots_;
    }

    uint32_t n_code_slots() const {
      return n_code_slots_;
    }

    uint64_t code_limit() const {
      return code_limit_;
    }

    uint64_t blob_offset() const {
      return blob_offset_;
    }

    uint64_t blob_size() const {
      return blob_size_;
    }

    bool structural_valid() const {
      return structural_valid_;
    }

    COVERAGE coverage() const {
      return coverage_;
    }

    uint32_t code_pages_checked() const {
      return code_pages_checked_;
    }

    uint32_t code_pages_failed() const {
      return code_pages_failed_;
    }

    const std::vector<uint32_t>& verified_special_slots() const {
      return verified_special_slots_;
    }

    const std::vector<uint32_t>& zero_special_slots() const {
      return zero_special_slots_;
    }

    const std::vector<uint32_t>& external_special_slots() const {
      return external_special_slots_;
    }

    private:
    friend class CodeSignatureVerifier;
    friend struct details::CodeSignatureVerificationBuilder;
    uint32_t index_ = 0;
    uint32_t slot_ = 0;
    uint32_t version_ = 0;
    uint32_t flags_ = 0;
    uint8_t hash_type_ = 0;
    uint8_t hash_size_ = 0;
    uint32_t page_size_ = 0;
    uint32_t n_special_slots_ = 0;
    uint32_t n_code_slots_ = 0;
    uint64_t code_limit_ = 0;
    uint64_t blob_offset_ = 0;
    uint64_t blob_size_ = 0;
    bool structural_valid_ = false;
    COVERAGE coverage_ = COVERAGE::NOT_CHECKED;
    uint32_t code_pages_checked_ = 0;
    uint32_t code_pages_failed_ = 0;
    std::vector<uint32_t> verified_special_slots_;
    std::vector<uint32_t> zero_special_slots_;
    std::vector<uint32_t> external_special_slots_;
  };

  CodeSignatureVerification() = default;

  /// Whether the SuperBlob and every listed CodeDirectory are structurally
  /// well-formed.
  bool structural_valid() const {
    return structural_valid_;
  }

  /// Whether all file-resident bytes covered by the checked CodeDirectories
  /// match. This is false for mismatches, unsupported inputs, and unchecked
  /// directories.
  bool bytes_match() const {
    return coverage_ == COVERAGE::MATCH;
  }

  /// True only when structure and coverage are complete, no external
  /// component is left unverified, and no feature was unsupported.
  bool complete() const {
    return structural_valid_ && coverage_ == COVERAGE::MATCH &&
           !has_external_components() && !has_unsupported();
  }

  /// Always `false`. This check is offline and does not evaluate trust.
  bool trust_evaluated() const {
    return false;
  }

  bool has_unsupported() const {
    return has_unsupported_;
  }

  bool has_external_components() const {
    return has_external_components_;
  }

  COVERAGE coverage() const {
    return coverage_;
  }

  uint64_t image_offset() const {
    return image_offset_;
  }

  uint64_t image_size() const {
    return image_size_;
  }

  const std::vector<Directory>& directories() const {
    return directories_;
  }

  const std::vector<Issue>& issues() const {
    return issues_;
  }

  std::string to_string() const;

  private:
  friend class CodeSignatureVerifier;
  friend struct details::CodeSignatureVerificationBuilder;
  bool structural_valid_ = false;
  bool has_unsupported_ = false;
  bool has_external_components_ = false;
  COVERAGE coverage_ = COVERAGE::NOT_CHECKED;
  uint64_t image_offset_ = 0;
  uint64_t image_size_ = 0;
  std::vector<Directory> directories_;
  std::vector<Issue> issues_;
};

/// Offline verifier for embedded Mach-O code signatures.
///
/// It does not execute the analyzed binary and does not call any platform code
/// signing service.
class LIEF_API CodeSignatureVerifier {
  public:
  /// Supported CodeDirectory format versions.
  ///
  /// The exact set is:
  /// - `0x20001`: base format
  /// - `0x20100`: scatter field present (non-zero scatter is unsupported)
  /// - `0x20200`: team identifier field
  /// - `0x20300`: 64-bit code limit field
  /// - `0x20400`: executable segment fields
  /// - `0x20500`: runtime and pre-encrypt fields (non-zero pre-encrypt offset
  ///   is unsupported)
  ///
  /// Versions outside this exact set are reported as `UNSUPPORTED`.
  static const std::vector<uint32_t>& supported_versions();

  /// Supported hash algorithms (Apple `CS_HASHTYPE_*` values):
  /// `1` SHA-1, `2` SHA-256, `3` SHA-256 truncated to 20 bytes,
  /// `4` SHA-384, and `5` SHA-512.
  static const std::vector<uint8_t>& supported_hash_types();

  /// Verify a CodeSignature command using the image bytes captured when the
  /// Mach-O slice was parsed.
  static CodeSignatureVerification verify(const CodeSignature& signature);

  /// Verify an embedded signature against explicitly provided slice bytes.
  ///
  /// @param image          Bytes of exactly one Mach-O slice.
  /// @param signature      Contents of LC_CODE_SIGNATURE.
  /// @param signature_file_offset
  ///                       Offset of `signature` in the enclosing input.
  /// @param image_offset   Offset of the slice in a fat binary.
  static CodeSignatureVerification verify(
    span<const uint8_t> image, span<const uint8_t> signature,
    uint64_t signature_file_offset = 0, uint64_t image_offset = 0);
};

LIEF_API std::ostream& operator<<(std::ostream& os,
                                  const CodeSignatureVerification& result);

}

#endif
