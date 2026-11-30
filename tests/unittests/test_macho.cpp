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
#include <array>
#include <cstdint>
#include <sstream> // IWYU pragma: keep
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_predicate.hpp>
#include <catch2/matchers/catch_matchers_quantifiers.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "LIEF/MachO/Binary.hpp"
#include "LIEF/MachO/BuildToolVersion.hpp"
#include "LIEF/MachO/BuildVersion.hpp"
#include "LIEF/MachO/ChainedBindingInfo.hpp"
#include "LIEF/MachO/CodeSignatureVerification.hpp"
#include "LIEF/MachO/DataCodeEntry.hpp"
#include "LIEF/MachO/DyldChainedFixups.hpp"
#include "LIEF/MachO/DyldChainedFixupsCreator.hpp"
#include "LIEF/MachO/DyldChainedFormat.hpp"
#include "LIEF/MachO/DyldExportsTrie.hpp"
#include "LIEF/MachO/DylibCommand.hpp"
#include "LIEF/MachO/DylinkerCommand.hpp"
#include "LIEF/MachO/DynamicSymbolCommand.hpp"
#include "LIEF/MachO/EnumToString.hpp"
#include "LIEF/MachO/FatBinary.hpp"
#include "LIEF/MachO/Header.hpp"
#include "LIEF/MachO/LoadCommand.hpp"
#include "LIEF/MachO/MainCommand.hpp"
#include "LIEF/MachO/Parser.hpp"
#include "LIEF/MachO/RPathCommand.hpp"
#include "LIEF/MachO/Relocation.hpp"
#include "LIEF/MachO/RelocationFixup.hpp"
#include "LIEF/MachO/Section.hpp"
#include "LIEF/MachO/Symbol.hpp"
#include "LIEF/logging.hpp"

#include "LIEF/Abstract/Parser.hpp"
#include "LIEF/BinaryStream/SpanStream.hpp"

#include "utils.hpp"

using namespace LIEF;
using namespace std::string_literals;
using Catch::Matchers::Equals;

namespace {

void put_be32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(uint8_t(value >> 24));
  out.push_back(uint8_t(value >> 16));
  out.push_back(uint8_t(value >> 8));
  out.push_back(uint8_t(value));
}

std::vector<uint8_t> make_sha1_codedirectory() {
  // One SHA-1 code slot for the single byte "A", with no special slots.
  static constexpr std::array<uint8_t, 20> digest = {
    0x86, 0xf7, 0xe4, 0x37, 0xfa, 0xa5, 0xa7, 0xfc, 0xe1, 0x5d,
    0x1d, 0xdc, 0xb9, 0xea, 0xea, 0xea, 0x37, 0x76, 0x67, 0xb8,
  };
  std::vector<uint8_t> cd;
  put_be32(cd, 0xfade0c02); // magic
  put_be32(cd, 66);         // length
  put_be32(cd, 0x20001);    // version
  put_be32(cd, 0);          // flags
  put_be32(cd, 46);         // hashOffset
  put_be32(cd, 44);         // identOffset
  put_be32(cd, 0);          // nSpecialSlots
  put_be32(cd, 1);          // nCodeSlots
  put_be32(cd, 1);          // codeLimit
  cd.push_back(20);         // hashSize
  cd.push_back(1);          // hashType: SHA-1
  cd.push_back(0);          // platform
  cd.push_back(0);          // pageSize: all covered bytes are one page
  put_be32(cd, 0);          // spare2
  cd.push_back('x');
  cd.push_back(0);
  cd.insert(cd.end(), digest.begin(), digest.end());
  return cd;
}

std::vector<uint8_t> make_superblob(const std::vector<uint8_t>& cd) {
  std::vector<uint8_t> blob;
  put_be32(blob, 0xfade0cc0); // embedded signature
  put_be32(blob, uint32_t(20 + cd.size()));
  put_be32(blob, 1);
  put_be32(blob, 0); // primary CodeDirectory
  put_be32(blob, 20);
  blob.insert(blob.end(), cd.begin(), cd.end());
  return blob;
}

} // namespace

std::unique_ptr<MachO::Binary> reload(MachO::Binary& bin) {
  std::ostringstream oss;
  bin.write(oss);
  std::string buffer = oss.str();

  auto stream =
      std::make_unique<SpanStream>((const uint8_t*)buffer.data(), buffer.size());
  return MachO::Parser::parse(std::move(stream))->take(0);
}

TEST_CASE("lief.test.macho", "[lief][test][macho]") {
  SECTION("CodeSignatureVerification") {
    const std::vector<uint8_t> cd = make_sha1_codedirectory();
    const std::vector<uint8_t> signature = make_superblob(cd);
    std::vector<uint8_t> image = {'A'};
    const uint64_t signature_offset = image.size();
    image.insert(image.end(), signature.begin(), signature.end());

    MachO::CodeSignatureVerification result =
      MachO::CodeSignatureVerifier::verify(
        LIEF::span<const uint8_t>(image),
        LIEF::span<const uint8_t>(signature), signature_offset);

    CHECK(result.structural_valid());
    CHECK(result.bytes_match());
    CHECK(result.complete());
    CHECK_FALSE(result.trust_evaluated());
    REQUIRE(result.directories().size() == 1);
    CHECK(result.directories()[0].code_pages_checked() == 1);
    CHECK(result.directories()[0].code_pages_failed() == 0);

    image[0] = 'B';
    result = MachO::CodeSignatureVerifier::verify(
      LIEF::span<const uint8_t>(image),
      LIEF::span<const uint8_t>(signature), signature_offset);
    CHECK(result.structural_valid());
    CHECK_FALSE(result.bytes_match());
    CHECK_FALSE(result.complete());
    REQUIRE(result.issues().size() == 1);
    CHECK(result.issues()[0].kind() ==
          MachO::CodeSignatureVerification::ISSUE_KIND::CODE_PAGE);
    CHECK(result.issues()[0].slot() == 0);
    CHECK(result.issues()[0].file_offset() == 0);
    CHECK(result.issues()[0].file_size() == 1);
  }

  SECTION("classof") {
    std::string path = test::get_macho_sample("alivcffmpeg_armv7.dylib");
    std::unique_ptr<LIEF::Binary> bin = LIEF::Parser::parse(path);
    CHECK(LIEF::MachO::Binary::classof(bin.get()));
  }

  SECTION("BuildVersion") {
    // Test the explicit constructor (platform, minos, sdk, tools)
    MachO::BuildVersion::version_t minos = {14, 0, 0};
    MachO::BuildVersion::version_t sdk = {14, 2, 0};
    MachO::BuildVersion::tools_list_t tools;
    MachO::BuildVersion bv(MachO::BuildVersion::PLATFORMS::MACOS, minos, sdk,
                           tools);

    CHECK(bv.platform() == MachO::BuildVersion::PLATFORMS::MACOS);
    CHECK(bv.minos() == minos);
    CHECK(bv.sdk() == sdk);
    CHECK(bv.tools().empty());

    // Test the print() method
    {
      std::ostringstream oss;
      bv.print(oss);
      std::string output = oss.str();
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("MACOS"));
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("14.0.0"));
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("14.2.0"));
    }

    // Test to_string with invalid enum value (covers fallback "UNKNOWN")
    CHECK_THAT(MachO::to_string(static_cast<MachO::BuildVersion::PLATFORMS>(9999)),
               Equals("UNKNOWN"));
  }

  SECTION("MainCommand") {
    MachO::MainCommand main_cmd(0x1234, 0x8000);
    CHECK(main_cmd.entrypoint() == 0x1234);
    CHECK(main_cmd.stack_size() == 0x8000);

    std::ostringstream oss;
    main_cmd.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("0x1234"));
  }

  SECTION("DylinkerCommand") {
    MachO::DylinkerCommand dylinker("/usr/lib/dyld");
    CHECK(dylinker.name() == "/usr/lib/dyld");

    std::ostringstream oss;
    dylinker.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("/usr/lib/dyld"));
  }

  SECTION("DynamicSymbolCommand") {
    MachO::DynamicSymbolCommand dyscmd;
    CHECK(dyscmd.command() == MachO::LoadCommand::TYPE::DYSYMTAB);

    std::ostringstream oss;
    dyscmd.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("local symbol"));
  }

  SECTION("DylibCommand-factories") {
    auto reexport = MachO::DylibCommand::reexport_dylib("/usr/lib/libfoo.dylib");
    CHECK(reexport.command() == MachO::LoadCommand::TYPE::REEXPORT_DYLIB);
    CHECK(reexport.name() == "/usr/lib/libfoo.dylib");

    auto upward = MachO::DylibCommand::load_upward_dylib("/usr/lib/libbar.dylib");
    CHECK(upward.command() == MachO::LoadCommand::TYPE::LOAD_UPWARD_DYLIB);

    auto lazy = MachO::DylibCommand::lazy_load_dylib("/usr/lib/libbaz.dylib");
    CHECK(lazy.command() == MachO::LoadCommand::TYPE::LAZY_LOAD_DYLIB);
  }

  SECTION("RPathCommand") {
    MachO::RPathCommand rpath("@executable_path/../Frameworks");
    CHECK(rpath.path() == "@executable_path/../Frameworks");
    CHECK(rpath.command() == MachO::LoadCommand::TYPE::RPATH);
    CHECK(rpath.size() > 0);
  }

  SECTION("LoadCommand-is_linkedit_data") {
    SECTION("DyldInfo, DynamicSymbolCommand, FunctionStarts, DataInCode, "
            "CodeSignature, SymbolCommand") {
      std::string path = test::get_macho_sample("MachO64_x86-64_binary_sshd.bin");
      auto bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);
      size_t linkedit_count = 0;
      for (const auto& cmd : bin->commands()) {
        if (MachO::LoadCommand::is_linkedit_data(cmd)) {
          linkedit_count++;
        }
      }
      CHECK(linkedit_count >= 5);
    }
    SECTION("DyldExportsTrie, DyldChainedFixups") {
      std::string path = test::get_macho_sample(
          "9edfb04c55289c6c682a25211a4b30b927a86fe50b014610d04d6055bd4ac23d_"
          "crypt_and_hash.macho"
      );
      auto fat = MachO::Parser::parse(path);
      REQUIRE(fat != nullptr);
      auto bin = fat->take(MachO::Header::CPU_TYPE::ARM64);
      REQUIRE(bin != nullptr);
      size_t linkedit_count = 0;
      for (const auto& cmd : bin->commands()) {
        if (MachO::LoadCommand::is_linkedit_data(cmd)) {
          linkedit_count++;
        }
      }
      CHECK(linkedit_count >= 6);
    }
    SECTION("SegmentSplitInfo") {
      std::string path =
          test::get_macho_sample("FAT_MachO_x86_x86-64_library_libdyld.dylib");
      auto fat = MachO::Parser::parse(path);
      REQUIRE(fat != nullptr);
      auto bin = fat->take(1);
      REQUIRE(bin != nullptr);
      const auto is_ssi = [](const MachO::LoadCommand& cmd) {
        return MachO::LoadCommand::is_linkedit_data(cmd) &&
               cmd.command() == MachO::LoadCommand::TYPE::SEGMENT_SPLIT_INFO;
      };
      CHECK_THAT(bin->commands(),
                 Catch::Matchers::AnyMatch(
                     Catch::Matchers::Predicate<const MachO::LoadCommand&>(
                         is_ssi, "is a SEGMENT_SPLIT_INFO linkedit command"
                     )
                 ));
    }
  }

  SECTION("to_string-fallbacks") {
    // BuildToolVersion: invalid TOOLS enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::BuildToolVersion::TOOLS>(9999)),
               Equals("UNKNOWN"));

    // DataCodeEntry: invalid TYPES enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DataCodeEntry::TYPES>(9999)),
               Equals("UNKNOWN"));

    // DYLD_CHAINED_FORMAT: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DYLD_CHAINED_FORMAT>(9999)),
               Equals("UNKNOWN"));

    // DYLD_CHAINED_PTR_FORMAT: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DYLD_CHAINED_PTR_FORMAT>(9999)),
               Equals("UNKNOWN"));

    // Header::FLAGS: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::FLAGS>(0x40000000)),
               Equals("UNKNOWN"));

    // Header::FILE_TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::FILE_TYPE>(9999)),
               Equals("UNKNOWN"));

    // Header::CPU_TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::CPU_TYPE>(9999)),
               Equals("UNKNOWN"));

    // LoadCommand::TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::LoadCommand::TYPE>(0xFFFFFFFF)),
               Equals("UNKNOWN"));
  }

  SECTION("DyldChainedFixupsCreator") {
    SECTION("x86-64 relative targets and segment ownership") {
      std::unique_ptr<LIEF::MachO::Binary> bin =
          MachO::Parser::parse(
              test::get_macho_sample("libsystem_blocks_x86_64.dylib")
          )
              ->take(0);

      REQUIRE(bin != nullptr);
      REQUIRE(bin->header().cpu_type() == MachO::Header::CPU_TYPE::X86_64);

      // clang-format off
      const std::pair<std::string, std::string> hooks[] = {
        {"__ZL20_Block_retain_object",    "__ZL28_Block_retain_object_defaultPKv"},
        {"__ZL21_Block_release_object",   "__ZL29_Block_release_object_defaultPKv"},
        {"__ZL23_Block_destructInstance", "__ZL31_Block_destructInstance_defaultPKv"},
      };
      // clang-format on

      MachO::DyldChainedFixupsCreator creator;
      for (const auto& [ptr, impl] : hooks) {
        creator.add_relocation(bin->get_symbol(ptr)->value(),
                               bin->get_symbol(impl)->value());
      }
      REQUIRE(creator.create(*bin) != nullptr);

      const auto check = [&](const MachO::Binary& image) {
        auto relocations = image.relocations();
        REQUIRE(relocations.size() == std::size(hooks));

        for (size_t i = 0; i < std::size(hooks); ++i) {
          const auto& fixup =
              static_cast<const MachO::RelocationFixup&>(relocations[i]);
          CHECK(fixup.ptr_format() ==
                MachO::DYLD_CHAINED_PTR_FORMAT::PTR_64_OFFSET);
          CHECK(fixup.address() == image.get_symbol(hooks[i].first)->value());
          CHECK(fixup.target() == image.get_symbol(hooks[i].second)->value());
          CHECK(fixup.segment() == image.get_segment("__DATA_DIRTY"));
        }
      };

      check(*bin);

      std::unique_ptr<MachO::Binary> rebuilt = reload(*bin);
      REQUIRE(rebuilt != nullptr);

      check(*rebuilt);
    }

    SECTION("Simple Imports") {
      std::string path = test::get_macho_sample("liblog_srp.dylib");
      std::unique_ptr<MachO::Binary> bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);

      uint64_t __auth_got = bin->get_section("__auth_got")->virtual_address();
      MachO::DyldChainedFixupsCreator()
          .add_binding(__auth_got + 0 * sizeof(uint64_t), "_calloc")
          .add_binding(__auth_got + 4 * sizeof(uint64_t), "_dlopen")
          .create(*bin);
      std::unique_ptr<MachO::Binary> new_bin = reload(*bin);
      const MachO::DyldChainedFixups* fixups = new_bin->dyld_chained_fixups();
      REQUIRE(fixups != nullptr);
      auto bindings = fixups->bindings();
      REQUIRE(bindings.size() == 2);
      CHECK(bindings[0].address() == __auth_got);
      CHECK(bindings[0].symbol()->name() == "_calloc");
      CHECK(bindings[0].library()->name() == "/usr/lib/libSystem.B.dylib");

      CHECK(bindings[1].address() == __auth_got + 4 * sizeof(uint64_t));
      CHECK(bindings[1].symbol()->name() == "_dlopen");
      CHECK(bindings[1].library()->name() == "/usr/lib/libSystem.B.dylib");
    }

    SECTION("Imports with relocations") {
      std::string path = test::get_macho_sample("liblog_srp.dylib");
      std::unique_ptr<MachO::Binary> bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);

      uint64_t __auth_got = bin->get_section("__auth_got")->virtual_address();
      {
        logging::Scoped Scope(logging::Level::Warn);
        MachO::DyldChainedFixupsCreator()
            .add_binding(__auth_got + 0 * sizeof(uint64_t), "_calloc")
            .add_relocation(__auth_got + 2 * sizeof(uint64_t),
                            bin->imagebase() + 0xdeadc0de)
            .add_binding(__auth_got + 4 * sizeof(uint64_t), "_dlopen")
            .create(*bin);
      }
      std::unique_ptr<MachO::Binary> new_bin = reload(*bin);
      const MachO::DyldChainedFixups* fixups = new_bin->dyld_chained_fixups();
      REQUIRE(fixups != nullptr);
      auto bindings = fixups->bindings();
      REQUIRE(bindings.size() == 2);
      CHECK(bindings[0].address() == __auth_got);
      CHECK(bindings[0].symbol()->name() == "_calloc");
      CHECK(bindings[0].library()->name() == "/usr/lib/libSystem.B.dylib");

      CHECK(bindings[1].address() == __auth_got + 4 * sizeof(uint64_t));
      CHECK(bindings[1].symbol()->name() == "_dlopen");
      CHECK(bindings[1].library()->name() == "/usr/lib/libSystem.B.dylib");
      auto relocations = new_bin->relocations();
      REQUIRE(relocations.size() == 1);
      auto& fixup = static_cast<const MachO::RelocationFixup&>(relocations[0]);

      CHECK(fixup.address() == __auth_got + 2 * sizeof(uint64_t));
      CHECK(fixup.target() - new_bin->imagebase() == 0xdeadc0de);
    }
  }
}
