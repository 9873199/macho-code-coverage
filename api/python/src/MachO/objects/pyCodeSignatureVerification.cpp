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
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "LIEF/MachO/CodeSignatureVerification.hpp"

#include "MachO/pyMachO.hpp"
#include "enums_wrapper.hpp"

namespace LIEF::MachO::py {

template<>
void create<CodeSignatureVerification>(nb::module_& m) {
  nb::class_<CodeSignatureVerification> cls(
      m, "CodeSignatureVerification",
      "Offline CodeDirectory coverage check. This does not evaluate trust."_doc
  );

  enum_<CodeSignatureVerification::ISSUE_KIND>(cls, "ISSUE_KIND")
      .value("STRUCTURE", CodeSignatureVerification::ISSUE_KIND::STRUCTURE)
      .value("UNSUPPORTED", CodeSignatureVerification::ISSUE_KIND::UNSUPPORTED)
      .value("CODE_PAGE", CodeSignatureVerification::ISSUE_KIND::CODE_PAGE)
      .value("SPECIAL_SLOT", CodeSignatureVerification::ISSUE_KIND::SPECIAL_SLOT)
      .value("EXTERNAL_COMPONENT",
             CodeSignatureVerification::ISSUE_KIND::EXTERNAL_COMPONENT);

  enum_<CodeSignatureVerification::COVERAGE>(cls, "COVERAGE")
      .value("MATCH", CodeSignatureVerification::COVERAGE::MATCH)
      .value("MISMATCH", CodeSignatureVerification::COVERAGE::MISMATCH)
      .value("UNSUPPORTED", CodeSignatureVerification::COVERAGE::UNSUPPORTED)
      .value("NOT_CHECKED", CodeSignatureVerification::COVERAGE::NOT_CHECKED);

  nb::class_<CodeSignatureVerification::Issue> issue(
      cls, "Issue", "A precise coverage diagnostic."_doc);
  issue.def_prop_ro("kind", &CodeSignatureVerification::Issue::kind)
      .def_prop_ro("directory_index",
                   &CodeSignatureVerification::Issue::directory_index)
      .def_prop_ro("directory_slot",
                   &CodeSignatureVerification::Issue::directory_slot)
      .def_prop_ro("slot", &CodeSignatureVerification::Issue::slot)
      .def_prop_ro("slice_offset", &CodeSignatureVerification::Issue::slice_offset)
      .def_prop_ro("file_offset", &CodeSignatureVerification::Issue::file_offset)
      .def_prop_ro("file_size", &CodeSignatureVerification::Issue::file_size)
      .def_prop_ro("hash_offset", &CodeSignatureVerification::Issue::hash_offset)
      .def_prop_ro("message", &CodeSignatureVerification::Issue::message);

  nb::class_<CodeSignatureVerification::Directory> directory(
      cls, "Directory", "Summary for one embedded CodeDirectory."_doc);
  directory
      .def_prop_ro("index", &CodeSignatureVerification::Directory::index)
      .def_prop_ro("slot", &CodeSignatureVerification::Directory::slot)
      .def_prop_ro("version", &CodeSignatureVerification::Directory::version)
      .def_prop_ro("flags", &CodeSignatureVerification::Directory::flags)
      .def_prop_ro("hash_type", &CodeSignatureVerification::Directory::hash_type)
      .def_prop_ro("hash_size", &CodeSignatureVerification::Directory::hash_size)
      .def_prop_ro("page_size", &CodeSignatureVerification::Directory::page_size)
      .def_prop_ro("n_special_slots",
                   &CodeSignatureVerification::Directory::n_special_slots)
      .def_prop_ro("n_code_slots",
                   &CodeSignatureVerification::Directory::n_code_slots)
      .def_prop_ro("code_limit", &CodeSignatureVerification::Directory::code_limit)
      .def_prop_ro("blob_offset",
                   &CodeSignatureVerification::Directory::blob_offset)
      .def_prop_ro("blob_size", &CodeSignatureVerification::Directory::blob_size)
      .def_prop_ro("structural_valid",
                   &CodeSignatureVerification::Directory::structural_valid)
      .def_prop_ro("coverage", &CodeSignatureVerification::Directory::coverage)
      .def_prop_ro("code_pages_checked",
                   &CodeSignatureVerification::Directory::code_pages_checked)
      .def_prop_ro("code_pages_failed",
                   &CodeSignatureVerification::Directory::code_pages_failed)
      .def_prop_ro(
          "verified_special_slots",
          [](const CodeSignatureVerification::Directory& self) {
            return self.verified_special_slots();
          })
      .def_prop_ro(
          "zero_special_slots",
          [](const CodeSignatureVerification::Directory& self) {
            return self.zero_special_slots();
          })
      .def_prop_ro(
          "external_special_slots",
          [](const CodeSignatureVerification::Directory& self) {
            return self.external_special_slots();
          });

  cls.def_prop_ro("structural_valid",
                  &CodeSignatureVerification::structural_valid,
                  "Whether the SuperBlob and all CodeDirectories are well-formed"_doc)
      .def_prop_ro("bytes_match", &CodeSignatureVerification::bytes_match,
                   "Whether all verifiable file bytes match the CodeDirectory"_doc)
      .def_prop_ro("complete", &CodeSignatureVerification::complete,
                   "Structural and byte coverage are complete, with no external "
                   "or unsupported components"_doc)
      .def_prop_ro("trust_evaluated",
                   &CodeSignatureVerification::trust_evaluated,
                   "Always False: trust, certificates and identity are not evaluated"_doc)
      .def_prop_ro("has_unsupported",
                   &CodeSignatureVerification::has_unsupported)
      .def_prop_ro("has_external_components",
                   &CodeSignatureVerification::has_external_components)
      .def_prop_ro("coverage", &CodeSignatureVerification::coverage)
      .def_prop_ro("image_offset", &CodeSignatureVerification::image_offset,
                   "Offset of the checked slice in a fat binary"_doc)
      .def_prop_ro("image_size", &CodeSignatureVerification::image_size)
      .def_prop_ro(
          "directories",
          [](const CodeSignatureVerification& self) {
            return self.directories();
          },
          "All primary and alternate CodeDirectories"_doc)
      .def_prop_ro(
          "issues",
          [](const CodeSignatureVerification& self) { return self.issues(); },
          "Precise structure/coverage diagnostics"_doc)
      .def("__str__", &CodeSignatureVerification::to_string);

  nb::class_<CodeSignatureVerifier>(m, "CodeSignatureVerifier")
      .def_static("supported_versions",
                  &CodeSignatureVerifier::supported_versions,
                  "Supported CodeDirectory versions: 0x20001, 0x20100, "
                  "0x20200, 0x20300, 0x20400 and 0x20500. Scatter and "
                  "pre-encrypt arrays are reported as unsupported."_doc)
      .def_static("supported_hash_types",
                  &CodeSignatureVerifier::supported_hash_types,
                  "Supported CS_HASHTYPE values: 1=SHA-1, 2=SHA-256, "
                  "3=SHA-256/20, 4=SHA-384, 5=SHA-512."_doc)
      .def_static(
          "verify",
          [](nb::bytes image, nb::bytes signature,
             uint64_t signature_file_offset, uint64_t image_offset) {
            return CodeSignatureVerifier::verify(
              span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(image.data()), image.size()),
              span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(signature.data()),
                signature.size()),
              signature_file_offset, image_offset);
          },
          "image"_a, "signature"_a, "signature_file_offset"_a = 0,
          "image_offset"_a = 0,
          "Verify explicit slice bytes. This does not evaluate trust."_doc);
}

}
