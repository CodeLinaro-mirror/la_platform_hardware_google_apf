/*
 * Copyright 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Minimal APFv6+ bytecode builder and runner for next-nan host tests.
// Kept separate from libapfgenerator because next-nan opcodes are added there later and opcode
// tests emit invalid configs, truncated instructions, and forced jump widths.
// Link with libapf_nan, test_fw_callbacks.cc, and libapfdisassembler.

#ifndef ANDROID_APF_NEXT_NAN_TEST_PROGRAM_H
#define ANDROID_APF_NEXT_NAN_TEST_PROGRAM_H

#include <stdint.h>
#include <map>
#include <string>
#include <vector>
#include <gtest/gtest.h>

#include "apf_interpreter.h"
#include "apf_defs.h"  // no include guard; test files must not include directly
#include "apf.h"
#include "disassembler.h"

namespace apf {

constexpr uint8_t kNanFormat = 0x06;  // NAN attributes: 2-byte little-endian Length
constexpr int kPacketSizeSlot = 14;   // memory_type.named.packet_size

// Exit counters (10..15) and register-readback counters (7..8); interpreter owns 1..6.
constexpr uint8_t kR0 = 7;
constexpr uint8_t kR1 = 8;
constexpr uint8_t kFellThrough = 10;
constexpr uint8_t kJumped = 11;

class Program {
  public:
    Program& Data0() { return Op(JMP_OPCODE, 0, 1); }  // enables APFv6 mode
    Program& Ldh(int reg, uint8_t ofs) { return Op(LDH_OPCODE, 1, reg).Byte(ofs); }
    Program& Li(int reg, int32_t value) {
        const uint32_t u = static_cast<uint32_t>(value);
        if (value >= -128 && value <= 127) {
            return Op(LI_OPCODE, 1, reg).Byte(static_cast<int>(u));
        }
        if (value >= -32768 && value <= 32767) {
            return Op(LI_OPCODE, 2, reg).Byte(static_cast<int>(u >> 8)).Byte(static_cast<int>(u));
        }
        return Op(LI_OPCODE, 3, reg)
                .Byte(static_cast<int>(u >> 24)).Byte(static_cast<int>(u >> 16))
                .Byte(static_cast<int>(u >> 8)).Byte(static_cast<int>(u));
    }
    Program& Add(int reg) { return Op(ADD_OPCODE, 0, reg); }
    Program& AddImm(int reg, int8_t imm) { return Op(ADD_OPCODE, 1, reg).Byte(imm); }
    Program& Ldm(int reg, int slot) { return Op(EXT_OPCODE, 1, reg).Byte(LDM_EXT_OPCODE + slot); }
    Program& Stm(int reg, int slot) { return Op(EXT_OPCODE, 1, reg).Byte(STM_EXT_OPCODE + slot); }
    Program& Stdw(int reg, int counter) { return Op(STDW_OPCODE, 1, reg).Byte(counter); }
    Program& Jmp(const std::string& label) { return Op(JMP_OPCODE, 3, 0).Target(label, 4, 0); }
    Program& Jtlv(int r, uint8_t config, uint8_t type, const std::string& label, int width = 1) {
        return ExtJump(JTLVMATCH_EXT_OPCODE, r, label, width, 2).Byte(config).Byte(type);
    }
    Program& JtlvNe(uint8_t config, uint8_t type, const std::string& label) {
        return Jtlv(0, config, type, label);
    }
    Program& JtlvEq(uint8_t config, uint8_t type, const std::string& label) {
        return Jtlv(1, config, type, label);
    }
    Program& Drop(uint8_t counter) { return Op(PASSDROP_OPCODE, 1, 1).Byte(counter); }
    Program& Label(const std::string& name) {
        labels_[name] = bytes_.size();
        return *this;
    }
    Program& Byte(int b) {
        bytes_.push_back(static_cast<uint8_t>(b));
        return *this;
    }
    std::vector<uint8_t> Build() const {
        std::vector<uint8_t> out = bytes_;
        for (const Fixup& f : fixups_) {
            if (!labels_.count(f.label)) {
                ADD_FAILURE() << "unknown label: " << f.label;
                continue;
            }
            const uint32_t offset = static_cast<uint32_t>(labels_.at(f.label) - f.insn_end);
            if (f.width < 4) EXPECT_LT(offset, 1u << (8 * f.width)) << f.label;
            for (int i = 0; i < f.width; i++) {
                out[f.pos + static_cast<size_t>(i)] =
                        static_cast<uint8_t>(offset >> (8 * (f.width - 1 - i)));
            }
        }
        return out;
    }

  private:
    struct Fixup {
        size_t pos;
        int width;
        size_t insn_end;
        std::string label;
    };
    Program& Op(int opcode, int len_field, int r) {
        return Byte((opcode << 3) | (len_field << 1) | r);
    }
    Program& ExtJump(int ext, int r, const std::string& label, int width, int trailing_bytes) {
        EXPECT_TRUE(width == 1 || width == 2 || width == 4) << width;
        Op(EXT_OPCODE, width == 4 ? 3 : width, r);
        for (int i = 1; i < width; i++) Byte(0);
        return Byte(ext).Target(label, width, trailing_bytes);
    }
    Program& Target(const std::string& label, int width, int trailing_bytes) {
        const size_t pos = bytes_.size();
        fixups_.push_back({pos, width, pos + static_cast<size_t>(width + trailing_bytes), label});
        for (int i = 0; i < width; i++) Byte(0);
        return *this;
    }
    std::vector<uint8_t> bytes_;
    std::map<std::string, size_t> labels_;
    std::vector<Fixup> fixups_;
};

template <size_t N>
inline std::vector<uint8_t> Frame(const uint8_t (&a)[N]) {
    return std::vector<uint8_t>(a, a + N);
}

struct RunResult {
    int verdict;                    // 0 = DROP, 1 = PASS
    std::vector<uint32_t> counter;  // counters 1..15 (index 0 unused)
};

inline RunResult RunProgram(const std::vector<uint8_t>& program,
                            const std::vector<uint8_t>& packet) {
    RunResult result = {-1, std::vector<uint32_t>(16, 0)};
    struct apf_state* const state = apf_enable(nullptr, 1024);
    EXPECT_NE(state, nullptr);
    if (!state) return result;
    EXPECT_EQ(apf_write(state, -1, program.data(), static_cast<uint32_t>(program.size())), 0);
    result.verdict = apf_run_packet(state, packet.data(), static_cast<uint32_t>(packet.size()));
    const uint32_t ram_size = apf_get_ram_size(state);
    for (uint32_t n = 1; n < 16; n++) {
        uint32_t value = 0;
        EXPECT_EQ(apf_read(state, ram_size - 4 * n, reinterpret_cast<uint8_t*>(&value), 4), 0);
        result.counter[n] = value;
    }
    apf_disable(state);
    return result;
}

// Returns the exit counter in [kFellThrough, 15], or 0 on EXCEPTION (PASS with none incremented).
inline int Path(const std::vector<uint8_t>& program, const std::vector<uint8_t>& packet) {
    const RunResult result = RunProgram(program, packet);
    int path = 0;
    for (size_t n = kFellThrough; n < 16; n++) {
        if (result.counter[n]) {
            EXPECT_EQ(path, 0) << "two paths taken";
            EXPECT_EQ(result.counter[n], 1u);
            path = static_cast<int>(n);
        }
    }
    EXPECT_EQ(result.verdict, path ? 0 : 1);
    return path;
}

// Asserts EXCEPTION abort: PASS with untouched interpreter markers (1..2) and zeroed counters.
inline void ExpectAbort(const std::vector<uint8_t>& program, const std::vector<uint8_t>& packet) {
    const RunResult r = RunProgram(program, packet);
    EXPECT_EQ(r.verdict, 1);
    EXPECT_EQ(r.counter[1], 0x12345678u);
    EXPECT_EQ(r.counter[2], 1u);
    for (size_t n = 3; n < r.counter.size(); n++) EXPECT_EQ(r.counter[n], 0u) << "counter " << n;
}

struct Seen {
    bool jumped;
    uint32_t r0;
    uint32_t r1;
};

inline Seen RunAndReadBack(const std::vector<uint8_t>& program,
                           const std::vector<uint8_t>& packet) {
    const RunResult result = RunProgram(program, packet);
    EXPECT_EQ(result.verdict, 0);
    EXPECT_EQ(result.counter[kJumped] + result.counter[kFellThrough], 1u);
    return {result.counter[kJumped] == 1, result.counter[kR0], result.counter[kR1]};
}

inline std::string Disassemble(const std::vector<uint8_t>& program, uint32_t pc = 0) {
    const disas_ret ret = apf_disassemble(program.data(), static_cast<uint32_t>(program.size()),
                                          &pc, true);
    EXPECT_EQ(pc, program.size());
    return ret.content;
}

inline std::string DisassembleAll(const std::vector<uint8_t>& program) {
    const uint32_t len = static_cast<uint32_t>(program.size());
    const bool is_v6 = apf_program_is_v6(program.data(), len);
    std::string out;
    for (uint32_t pc = 0; pc < len;) {
        const disas_ret ret = apf_disassemble(program.data(), len, &pc, is_v6);
        if (!out.empty()) out += '\n';
        out += ret.content;
    }
    return out;
}

}  // namespace apf

#endif  // ANDROID_APF_NEXT_NAN_TEST_PROGRAM_H
