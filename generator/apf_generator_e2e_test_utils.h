/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef APF_GENERATOR_E2E_TEST_UTILS_H
#define APF_GENERATOR_E2E_TEST_UTILS_H

#include "apf_generator.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <ios>
#include <memory>
#include <string>
#include <vector>

#include "disassembler.h"

namespace apf_e2e_test {

constexpr int kDrop = 0;
constexpr int kPass = 1;

struct ApfGeneratorDeleter {
    void operator()(struct apf_generator* gen) const { apf_generator_free(gen); }
};

using UniqueApfGenerator = std::unique_ptr<struct apf_generator, ApfGeneratorDeleter>;

inline std::vector<uint8_t> GenerateProgram(struct apf_generator* gen) {
    EXPECT_EQ(apf_gen_get_error(gen, nullptr), APF_GEN_OK);
    size_t req_len = 0;
    EXPECT_EQ(apf_gen_generate(gen, nullptr, 0, &req_len), 0);
    EXPECT_GT(req_len, 0u);
    std::vector<uint8_t> prog(req_len, 0);
    size_t out_len = 0;
    EXPECT_EQ(apf_gen_generate(gen, prog.data(), prog.size(), &out_len), 0);
    EXPECT_EQ(out_len, req_len);
    EXPECT_TRUE(apf_program_is_v6(prog.data(), static_cast<uint32_t>(prog.size())));

    // Ensure every generated program disassembles cleanly across its exact byte length.
    uint32_t pc = 0;
    while (pc < prog.size()) {
        const uint32_t prev_pc = pc;
        (void)apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        if (pc <= prev_pc) {
            ADD_FAILURE() << "apf_disassemble stalled at pc=" << pc;
            break;
        }
    }
    EXPECT_EQ(pc, prog.size());
    return prog;
}

inline std::vector<std::string> DisassembleProgram(const std::vector<uint8_t>& prog) {
    std::vector<std::string> lines;
    const uint32_t len = static_cast<uint32_t>(prog.size());
    for (uint32_t pc = 0; pc < len;) {
        const uint32_t prev_pc = pc;
        const disas_ret ret = apf_disassemble(prog.data(), len, &pc, true);
        lines.emplace_back(ret.content);
        if (pc <= prev_pc) {
            ADD_FAILURE() << "apf_disassemble stalled at pc=" << pc;
            break;
        }
    }
    return lines;
}

// Extracts the u16 EXCEPTIONBUFFER length emitted by apf_generator's APFv6+ prologue:
//   [0x75, jmpdata_len_hi, jmpdata_len_lo, <jmpdata>, 0xAA, 0x30, except_sz_hi, except_sz_lo]
inline uint16_t ParseExceptionBufferSize(const std::vector<uint8_t>& prog) {
    constexpr uint8_t kJmpDataOpcode = 0x75u;          // JMP_OPCODE(14) | len=2 | R=1
    constexpr uint8_t kExtImm1Opcode = 0xAAu;          // EXT_OPCODE(21) | len=1 | R=0
    constexpr uint8_t kExceptionBufferExtOpcode = 48u;  // EXCEPTIONBUFFER_EXT_OPCODE

    if (prog.size() < 7u || prog[0] != kJmpDataOpcode) {
        ADD_FAILURE() << "Missing APFv6+ JMPDATA prologue (size=" << prog.size() << ")";
        return 0u;
    }
    const size_t jmpdata_len =
        (static_cast<size_t>(prog[1]) << 8u) | static_cast<size_t>(prog[2]);
    const size_t except_ofs = 3u + jmpdata_len;
    if (except_ofs + 4u > prog.size() || prog[except_ofs] != kExtImm1Opcode ||
        prog[except_ofs + 1u] != kExceptionBufferExtOpcode) {
        ADD_FAILURE() << "Missing EXCEPTIONBUFFER prologue at offset " << except_ofs;
        return 0u;
    }
    return static_cast<uint16_t>((static_cast<uint32_t>(prog[except_ofs + 2u]) << 8u) |
                                 static_cast<uint32_t>(prog[except_ofs + 3u]));
}

inline void ExpectExceptionBufferZero(const uint8_t* buf, size_t len) {
    ASSERT_GT(len, 0u);
    for (size_t i = 0; i < len; ++i) {
        if (buf[i] != 0u) {
            ADD_FAILURE() << "Unexpected EXCEPTIONBUFFER dump: first non-zero byte at offset "
                          << i << " is 0x" << std::hex << static_cast<unsigned>(buf[i]);
            return;
        }
    }
}

// On EXCEPTION during a packet run, apf_run_program() dumps apf_context at ram[program_len..],
// whose first 4 bytes are [u16 except_buf_sz, u8 ptr_size, u8 v6=1].
inline void ExpectExceptionBufferDumped(const uint8_t* buf, size_t len) {
    ASSERT_GE(len, 4u);
    EXPECT_EQ(buf[2], static_cast<uint8_t>(sizeof(void*)));
    EXPECT_EQ(buf[3], 1u);
}

}  // namespace apf_e2e_test

#endif  // APF_GENERATOR_E2E_TEST_UTILS_H
