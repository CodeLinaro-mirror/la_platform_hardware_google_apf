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

#include "apf_generator.h"

#include <gtest/gtest.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <string>
#include <vector>

#include "disassembler.h"

namespace {

constexpr uint32_t kDefaultRamLen = 4096;
constexpr uint32_t kApfVersionV8 = 8000;
constexpr uint32_t kApfVersionNext = 20261204;
constexpr uint32_t kApfVersionNextNan = 20261204;

struct ApfGeneratorDeleter {
    void operator()(struct apf_generator *gen) const { apf_generator_free(gen); }
};

struct FreeDeleter {
    void operator()(void *ptr) const { free(ptr); }
};

using UniqueApfGenerator = std::unique_ptr<struct apf_generator, ApfGeneratorDeleter>;
using UniqueByteBuf = std::unique_ptr<uint8_t, FreeDeleter>;

UniqueApfGenerator AllocGen(uint32_t version = APF_VERSION_61,
                            uint32_t ram_len = kDefaultRamLen) {
    return UniqueApfGenerator(apf_generator_alloc(version, ram_len));
}

UniqueByteBuf GenerateProgram(struct apf_generator *gen, size_t *out_len) {
    if (!out_len) {
        return nullptr;
    }
    size_t req_len = 0;
    if (apf_gen_generate(gen, nullptr, 0, &req_len) != 0) {
        *out_len = 0;
        return nullptr;
    }
    if (req_len == 0) {
        *out_len = 0;
        return nullptr;
    }
    UniqueByteBuf buf(static_cast<uint8_t *>(malloc(req_len)));
    if (!buf) {
        *out_len = 0;
        return nullptr;
    }
    if (apf_gen_generate(gen, buf.get(), req_len, out_len) != 0) {
        return nullptr;
    }
    EXPECT_EQ(*out_len, req_len);
    return buf;
}

std::string Trim(const std::string &s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::vector<std::string> DisassembleProgram(const uint8_t *prog, size_t len, bool is_v6 = true) {
    std::vector<std::string> lines;
    for (uint32_t pc = 0; pc < len;) {
        const disas_ret ret = apf_disassemble(prog, static_cast<uint32_t>(len), &pc, is_v6);
        lines.push_back(Trim(ret.content));
    }
    return lines;
}

uint8_t HexNibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    return 0;
}

std::vector<uint8_t> HexToBytes(const char *hex) {
    std::vector<uint8_t> out;
    size_t len = strlen(hex);
    out.reserve(len / 2);
    for (size_t i = 0; i + 1 < len; i += 2) {
        out.push_back(static_cast<uint8_t>((HexNibble(hex[i]) << 4) | HexNibble(hex[i + 1])));
    }
    return out;
}

int AddJbsneHex(struct apf_generator *gen, apf_label tgt_label, const char *hex) {
    std::vector<uint8_t> bytes = HexToBytes(hex);
    return apf_gen_add_jbsne(gen, tgt_label, bytes.data(), static_cast<uint16_t>(bytes.size()));
}

}  // namespace

TEST(ApfGeneratorTest, testDisassembleLddwStdwVersionMode) {
    // Runs first (before any data instruction has been disassembled) to ensure
    // standalone APFv6 lddw/stdw fragments honor is_v6 = true without a prior
    // jmpdata instruction, and APFv4 lddw/stdw honor is_v6 = false even after
    // decoding an APFv6 jmpdata instruction.
    const std::vector<uint8_t> v6_counters = HexToBytes("b207ba07bb07");
    EXPECT_FALSE(apf_program_is_v6(nullptr, 0));
    EXPECT_FALSE(apf_program_is_v6(v6_counters.data(), 0));
    EXPECT_FALSE(apf_program_is_v6(v6_counters.data(), static_cast<uint32_t>(v6_counters.size())));
    EXPECT_EQ(DisassembleProgram(v6_counters.data(), v6_counters.size(), true /* is_v6 */),
              (std::vector<std::string>{
                  "0: lddw        r0, counter=7",
                  "2: stdw        counter=7, r0",
                  "4: stdw        counter=7, r1",
              }));

    const std::vector<uint8_t> v6_data = HexToBytes("750000");
    EXPECT_TRUE(apf_program_is_v6(v6_data.data(), static_cast<uint32_t>(v6_data.size())));
    EXPECT_EQ(DisassembleProgram(v6_data.data(), v6_data.size(), true /* is_v6 */),
              (std::vector<std::string>{"0: data        0,"}));

    const std::vector<uint8_t> v4_lddw_stdw =
        HexToBytes("b0b204b3fcb380b4fffcb57fffb780000000"
                   "b8ba04bbfcbd8000be7fffffffbe80000000");
    EXPECT_FALSE(
        apf_program_is_v6(v4_lddw_stdw.data(), static_cast<uint32_t>(v4_lddw_stdw.size())));
    EXPECT_EQ(DisassembleProgram(v4_lddw_stdw.data(), v4_lddw_stdw.size(), false /* is_v6 */),
              (std::vector<std::string>{
                  "0: lddw        r0, [r1]",
                  "1: lddw        r0, [r1+4]",
                  "3: lddw        r1, [r0-4]",
                  "5: lddw        r1, [r0-128]",
                  "7: lddw        r0, [r1-4]",
                  "10: lddw        r1, [r0+32767]",
                  "13: lddw        r1, [r0-2147483648]",
                  "18: stdw        [r1], r0",
                  "19: stdw        [r1+4], r0",
                  "21: stdw        [r0-4], r1",
                  "23: stdw        [r0-32768], r1",
                  "26: stdw        [r1+2147483647], r0",
                  "31: stdw        [r1-2147483648], r0",
              }));
}

TEST(ApfGeneratorTest, testApfInstructions) {
    // Freshly allocated program auto-emits 3-byte empty jmpdata + 4-byte debugbuf prologue
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        size_t len = 999;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 7u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{"0: data        0,", "3: debugbuf    size=4065"}));
    }

    // Test pass opcode: opcode=0 (PASSDROP), imm_len=0, R=0 -> 0x00
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_pass(gen.get());
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 8u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4064",
                      "7: pass",
                  }));
    }

    // Test jumping to pass label (target offset = 0): opcode=14 (JMP), imm_len=0, R=0 -> 0x70
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_jmp(gen.get(), APF_LABEL_PASS);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 8u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4064",
                      "7: jmp         PASS",
                  }));
    }

    // Test jumping to drop label (target offset = 1): opcode=14 (JMP), imm_len=1, R=0, imm=1
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_jmp(gen.get(), APF_LABEL_DROP);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 9u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4063",
                      "7: jmp         DROP",
                  }));
    }

    // Test drop opcode: opcode=0 (PASSDROP), imm_len=0, R=1 -> 0x01
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_drop(gen.get());
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 8u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4064",
                      "7: drop",
                  }));
    }

    // Test jumping if equal to 0: opcode=15 (JEQ), imm_len=1, R=0, target=1, val=0
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_jeq(gen.get(), 0, APF_LABEL_DROP);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 10u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4062",
                      "7: jeq         r0, 0x0, DROP",
                  }));
    }

    // Test jumping if not equal to 0: opcode=16 (JNE), imm_len=1, R=0, target=1, val=0
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_jne(gen.get(), 0, APF_LABEL_DROP);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 10u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4062",
                      "7: jne         r0, 0x0, DROP",
                  }));
    }

    // Test R0 vs R1 branch comparisons (apf_gen_add_j*_r1 emits only target offset)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_jeq_r1(gen.get(), apf_gen_cnt_drop_label(7));
        apf_gen_add_jne_r1(gen.get(), APF_LABEL_PASS);
        apf_gen_add_jgt_r1(gen.get(), APF_LABEL_DROP);
        apf_gen_add_jlt_r1(gen.get(), APF_LABEL_PASS);
        apf_gen_add_jset_r1(gen.get(), APF_LABEL_DROP);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 17u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4051",
                      "7: jeq         r0, r1, cnt_and_drop[cnt=7]",
                      "9: jne         r0, r1, PASS",
                      "11: jgt         r0, r1, DROP",
                      "13: jlt         r0, r1, PASS",
                      "15: jset        r0, r1, DROP",
                  }));
    }
}

TEST(ApfGeneratorTest, testImmediateEncoding) {
    // 0-byte immediate: li R0, 0
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, 0);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 8u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4064",
                      "7: li          r0, 0",
                  }));
    }

    // 1-byte immediate: li R0, 42
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, 42);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 9u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4063",
                      "7: li          r0, 42",
                  }));
    }

    // 2-byte immediate: li R1, 0x1234
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R1, 0x1234);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 10u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4062",
                      "7: li          r1, 4660",
                  }));
    }

    // 4-byte immediate: li R0, 0x12345678
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, 0x12345678);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 12u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4060",
                      "7: li          r0, 305419896",
                  }));
    }
}

TEST(ApfGeneratorTest, testNegativeImmediateEncoding) {
    // 1-byte negative immediate: li R0, -42
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, -42);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 9u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4063",
                      "7: li          r0, -42",
                  }));
    }

    // 2-byte negative immediate: li R1, -0x1122
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R1, -0x1122);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 10u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4062",
                      "7: li          r1, -4386",
                  }));
    }

    // 4-byte negative immediate: li R0, -0x11223344
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, -0x11223344);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 12u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4060",
                      "7: li          r0, -287454020",
                  }));
    }
}

TEST(ApfGeneratorTest, testInstructionCountAndProgramLen) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 0u);
    EXPECT_EQ(apf_gen_get_program_len(gen.get()), 7u);

    apf_gen_add_ldb(gen.get(), APF_REG_R0, 5);
    EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 1u);
    EXPECT_EQ(apf_gen_get_program_len(gen.get()), 9u);

    apf_gen_add_jeq(gen.get(), 10, apf_gen_cnt_drop_label(9));
    EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 2u);
    EXPECT_EQ(apf_gen_get_program_len(gen.get()), 12u);

    apf_gen_add_pass(gen.get());
    EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 3u);
    EXPECT_EQ(apf_gen_get_program_len(gen.get()), 13u);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, 13u);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(DisassembleProgram(buf.get(), len),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: debugbuf    size=4047",
                  "7: ldb         r0, [5]",
                  "9: jeq         r0, 0xa, cnt_and_drop[cnt=9]",
                  "12: pass",
              }));
}

TEST(ApfGeneratorTest, testVersionGuards) {
    // Versions prior to APFv6.1 (APFv2, APFv3, APFv4, APFv6.0) MUST be rejected
    EXPECT_EQ(AllocGen(2), nullptr);
    EXPECT_EQ(AllocGen(3), nullptr);
    EXPECT_EQ(AllocGen(4), nullptr);
    EXPECT_EQ(AllocGen(6000), nullptr);

    // APFv6.1+ Generator should allocate successfully
    auto gen_v61 = AllocGen(APF_VERSION_61);
    ASSERT_NE(gen_v61, nullptr);
    apf_gen_add_ldb(gen_v61.get(), APF_REG_R0, 0);
    size_t len = 0;
    auto buf = GenerateProgram(gen_v61.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(DisassembleProgram(buf.get(), len),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: debugbuf    size=4064",
                  "7: ldb         r0, [0]",
              }));
}

TEST(ApfGeneratorTest, testArithmeticLoadsAndMemoryInstructions) {
    // 1. Test sign-extension protection on AND/ADD/SH (e.g., 0xFF must use 2 bytes 0x00, 0xFF)
    //    and APFv6 arithmetic immediates targeting R1 (R=1, len_field > 0)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_and(gen.get(), APF_REG_R0, 0xFF);
        apf_gen_add_add(gen.get(), APF_REG_R0, 200);
        apf_gen_add_sh(gen.get(), APF_REG_R0, -4);
        apf_gen_add_and(gen.get(), APF_REG_R0, 0);
        apf_gen_add_add(gen.get(), APF_REG_R1, 10);
        apf_gen_add_mul(gen.get(), APF_REG_R1, 20);
        apf_gen_add_div(gen.get(), APF_REG_R1, 30);
        apf_gen_add_and(gen.get(), APF_REG_R1, -4);
        apf_gen_add_or(gen.get(), APF_REG_R1, 0x80);
        apf_gen_add_sh(gen.get(), APF_REG_R1, 4);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 29u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4043",
                      "7: and         r0, 0xff",
                      "10: add         r0, 200",
                      "13: sh          r0, -4",
                      "15: and         r0, 0x0",
                      "17: add         r1, 10",
                      "19: mul         r1, 20",
                      "21: div         r1, 30",
                      "23: and         r1, 0xfffffffc",
                      "25: or          r1, 0x80",
                      "27: sh          r1, 4",
                  }));
    }

    // 2. Test register-to-register arithmetic (ADD, MUL, DIV, AND, OR, SH with 0-byte immediate)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_add_reg(gen.get(), APF_REG_R0);
        apf_gen_add_mul_reg(gen.get(), APF_REG_R0);
        apf_gen_add_div_reg(gen.get(), APF_REG_R0);
        apf_gen_add_and_reg(gen.get(), APF_REG_R1);
        apf_gen_add_or_reg(gen.get(), APF_REG_R0);
        apf_gen_add_sh_reg(gen.get(), APF_REG_R0);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 13u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4059",
                      "7: add         r0, r1",
                      "8: mul         r0, r1",
                      "9: div         r0, r1",
                      "10: and         r1, r0",
                      "11: or          r0, r1",
                      "12: sh          r0, r1",
                  }));
    }

    // 3. Test loads, branches, JBSNE/JBSEQ (including max 2047-byte length), LDDW/STDW counters,
    //    and EXT opcodes (LDM, STM, NOT, NEG, SWAP, MOV)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        const apf_label lbl1 = apf_gen_alloc_label(gen.get());
        const apf_label lbl2 = apf_gen_alloc_label(gen.get());
        const uint8_t oui[4] = {0x50, 0x6F, 0x9A, 0x13};
        const std::vector<uint8_t> max_jbs(2048, 0xAA);
        apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
        apf_gen_add_ldw(gen.get(), APF_REG_R1, 14);
        apf_gen_add_ldbx(gen.get(), APF_REG_R0, 1);
        apf_gen_add_ldhx(gen.get(), APF_REG_R0, 2);
        apf_gen_add_ldwx(gen.get(), APF_REG_R0, 4);
        apf_gen_add_jgt(gen.get(), 100, lbl1);
        apf_gen_add_jlt(gen.get(), 10, lbl1);
        apf_gen_add_jset(gen.get(), 0x01, lbl1);
        apf_gen_add_jbsne(gen.get(), lbl1, oui, sizeof(oui));
        apf_gen_add_jbseq(gen.get(), lbl1, oui, sizeof(oui));
        apf_gen_define_label(gen.get(), lbl1);
        apf_gen_add_jbsne(gen.get(), lbl2, max_jbs.data(), 2047);
        apf_gen_define_label(gen.get(), lbl2);
        apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE);
        apf_gen_add_stm(gen.get(), APF_REG_R0, 0);
        apf_gen_add_stm(gen.get(), APF_REG_R1, 15);
        apf_gen_add_not(gen.get(), APF_REG_R0);
        apf_gen_add_neg(gen.get(), APF_REG_R1);
        apf_gen_add_swap(gen.get());
        apf_gen_add_mov(gen.get(), APF_REG_R1);
        apf_gen_add_lddw(gen.get(), APF_REG_R0, 7);
        apf_gen_add_stdw(gen.get(), APF_REG_R0, 7);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));

        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=1958",
                      "7: ldh         r0, [12]",
                      "9: ldw         r1, [14]",
                      "11: ldbx        r0, [r1+1]",
                      "13: ldhx        r0, [r1+2]",
                      "15: ldwx        r0, [r1+4]",
                      "17: jgt         r0, 0x64, 40",
                      "20: jlt         r0, 0xa, 40",
                      "23: jset        r0, 0x1, 40",
                      "26: jbsne       r0, (4), 40, 506f9a13",
                      "33: jbseq       r0, (4), 40, 506f9a13",
                      "40: jbsne       r0, (2047), 2092, " + std::string(2047 * 2, 'a'),
                      "2092: ldm         r0, m[14]",
                      "2094: stm         m[0], r0",
                      "2096: stm         m[15], r1",
                      "2098: not         r0",
                      "2100: neg         r1",
                      "2102: swap",
                      "2104: mov         r1, r0",
                      "2106: lddw        r0, counter=7",
                      "2108: stdw        counter=7, r0",
                  }));

        // Verify stm also prints destination first in APFv4 mode (is_v6 = false).
        const std::vector<uint8_t> v4_stm = HexToBytes("aa10ab1f");
        EXPECT_EQ(DisassembleProgram(v4_stm.data(), v4_stm.size(), false /* is_v6 */),
                  (std::vector<std::string>{
                      "0: stm         m[0], r0",
                      "2: stm         m[15], r1",
                  }));

        // Verify invalid operand cases return -1 and latch sticky error state
        auto err_gen = AllocGen();
        ASSERT_NE(err_gen, nullptr);
        // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): intentional invalid register
        EXPECT_EQ(apf_gen_add_ldh(err_gen.get(), static_cast<enum apf_register>(2), 12), -1);
        EXPECT_EQ(apf_gen_add_jbsne(err_gen.get(), APF_LABEL_DROP, max_jbs.data(), 2048), -1);
        EXPECT_EQ(apf_gen_add_ldm(err_gen.get(), APF_REG_R1, 16), -1);
        EXPECT_EQ(apf_gen_add_stm(err_gen.get(), APF_REG_R1, 16), -1);
        EXPECT_EQ(apf_gen_add_lddw(err_gen.get(), APF_REG_R0, 0), -1);
        EXPECT_EQ(apf_gen_add_lddw(err_gen.get(), APF_REG_R0, 20000), -1);
        EXPECT_EQ(apf_gen_add_stdw(err_gen.get(), APF_REG_R0, 0), -1);
        EXPECT_EQ(apf_gen_add_stdw(err_gen.get(), APF_REG_R0, 6), -1);
        EXPECT_EQ(apf_gen_add_cnt_and_pass(err_gen.get(), 0), -1);
        EXPECT_EQ(apf_gen_add_cnt_and_pass(err_gen.get(), 6), -1);
        EXPECT_EQ(apf_gen_add_cnt_and_drop(err_gen.get(), 0), -1);
        EXPECT_EQ(apf_gen_add_cnt_and_drop(err_gen.get(), 6), -1);
        EXPECT_EQ(apf_gen_add_div(err_gen.get(), APF_REG_R0, 0), -1);
        EXPECT_EQ(apf_gen_add_sh(err_gen.get(), APF_REG_R0, 32), -1);
        EXPECT_EQ(apf_gen_add_sh(err_gen.get(), APF_REG_R0, -32), -1);
        size_t err_len = 0;
        EXPECT_EQ(GenerateProgram(err_gen.get(), &err_len), nullptr);
    }
}

TEST(ApfGeneratorTest, testPacketTransmitAndRegisterInstructions) {
    // 1. Test APFv6.1 ALLOC_XMIT (R=1): allocate(266) -> 1 byte,
    //    allocate(267) -> rounds up to 274, allocate(300) -> 2 bytes (306),
    //    allocate_r0, and allocate_ext(512)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_allocate(gen.get(), 266);
        apf_gen_add_allocate(gen.get(), 267);
        apf_gen_add_allocate(gen.get(), 300);
        apf_gen_add_allocate_r0(gen.get());
        apf_gen_add_allocate_ext(gen.get(), 512);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 18u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4054",
                      "7: allocate    (266)",
                      "8: allocate    (274)",
                      "10: allocate    (306)",
                      "12: allocate    r0",
                      "14: allocate    512",
                  }));
    }

    // 2. Test APFv6.1 transmit_without_csum() -> 1-byte ALLOC_XMIT (R=0, imm=0),
    //    transmit(14) -> 4-byte TRANSMIT_EXT_OPCODE (ip_ofs=14, csum_ofs=255),
    //    transmit_l4(14, 40, 26, 17, true) -> 2-byte ALLOC_XMIT (R=0),
    //    transmit_l4(14, 40, 26, 0, true) -> 2-byte ALLOC_XMIT with partial_csum=0x0,
    //    and transmit_l4(14, 40, 26, 0, false) -> extended TRANSMIT when is_udp mismatches
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_transmit_without_csum(gen.get());
        apf_gen_add_transmit(gen.get(), 14);
        apf_gen_add_transmit_l4(gen.get(), 14, 40, 26, 17, true);
        apf_gen_add_transmit_l4(gen.get(), 14, 40, 26, 0, true);
        apf_gen_add_transmit_l4(gen.get(), 14, 40, 26, 0, false);
        // Fallback to TRANSMIT_EXT_OPCODE when template does not match
        apf_gen_add_transmit_l4(gen.get(), 18, 44, 30, 0x1234, false);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 30u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4042",
                      "7: transmit",
                      "8: transmit    ip_ofs=14",
                      "12: transmitudp offload=ipv4/udp, partial_csum=0x11",
                      "14: transmitudp offload=ipv4/udp, partial_csum=0x0",
                      "16: transmit    ip_ofs=14, csum_ofs=40, csum_start=26, partial_csum=0x0000",
                      "23: transmit    ip_ofs=18, csum_ofs=44, csum_start=30, partial_csum=0x1234",
                  }));
    }

    // 2b. Test TCP checksum offload on APFv6.1 vs APFvNEXT:
    //     - APFv6.1 never emits ALLOC_XMIT types 1 or 5 (both fall back to extended TRANSMIT).
    //     - APFvNEXT (> APF_VERSION_61) emits ALLOC_XMIT types 1 and 5 for offsets 50 and 70.
    {
        // APFv6.1: TCP (csum_ofs 44/50 for IPv4, 64/70 for IPv6) falls back to extended TRANSMIT
        auto gen61 = AllocGen();
        ASSERT_NE(gen61, nullptr);
        apf_gen_add_transmit_l4(gen61.get(), 14, 50, 26, 0x11, false);
        apf_gen_add_transmit_l4(gen61.get(), 14, 44, 26, 0x11, false);
        // csum_ofs=64 with csum_start=22 matches type 7 (ether/ipv6/routeralert/icmp)
        apf_gen_add_transmit_l4(gen61.get(), 14, 64, 22, 0, false);
        size_t len61 = 0;
        auto buf61 = GenerateProgram(gen61.get(), &len61);
        ASSERT_NE(buf61, nullptr);
        EXPECT_EQ(DisassembleProgram(buf61.get(), len61),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4049",
                      "7: transmit    ip_ofs=14, csum_ofs=50, csum_start=26, partial_csum=0x0011",
                      "14: transmit    ip_ofs=14, csum_ofs=44, csum_start=26, partial_csum=0x0011",
                      "21: transmit    offload=ipv6/alert/icmp, partial_csum=0x0",
                  }));

        // APFvNEXT: TCP (csum_ofs 50/70) emits compact ALLOC_XMIT types 1 and 5
        auto gen_next = std::unique_ptr<apf_generator, void (*)(apf_generator*)>(
            apf_generator_alloc(APF_VERSION_61 + 1, 4096), apf_generator_free);
        ASSERT_NE(gen_next, nullptr);
        apf_gen_add_transmit_l4(gen_next.get(), 14, 50, 26, 0x11, false);
        apf_gen_add_transmit_l4(gen_next.get(), 14, 70, 22, 0x11, false);
        size_t len_next = 0;
        auto buf_next = GenerateProgram(gen_next.get(), &len_next);
        ASSERT_NE(buf_next, nullptr);
        EXPECT_EQ(DisassembleProgram(buf_next.get(), len_next),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4061",
                      "7: transmit    offload=ipv4/tcp, partial_csum=0x11",
                      "9: transmit    offload=ipv6/tcp, partial_csum=0x11",
                  }));
    }

    // 3. Test WRITE, EWRITE, PKTCOPY/DATACOPY, EPKTCOPY/EDATACOPY (including boundary lengths
    //    255, 256, and 511), and _R1 variants
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        const uint8_t init_data[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        apf_gen_set_data(gen.get(), init_data, sizeof(init_data));
        apf_gen_add_write_u8(gen.get(), 0xAA);
        apf_gen_add_write_u16(gen.get(), 0xBBCC);
        apf_gen_add_write_u32(gen.get(), 0x11223344);
        apf_gen_add_pktcopy(gen.get(), 0, 14);
        apf_gen_add_pktcopy(gen.get(), 0, 255);
        apf_gen_add_pktcopy(gen.get(), 0, 256);
        apf_gen_add_pktcopy(gen.get(), 0, 511);
        apf_gen_add_pktcopy(gen.get(), 10, 300);
        apf_gen_add_datacopy(gen.get(), 3, 4);
        apf_gen_add_epktcopy(gen.get(), 255);
        apf_gen_add_epktcopy(gen.get(), 256);
        apf_gen_add_epktcopy(gen.get(), 300);
        apf_gen_add_epktcopy(gen.get(), 511);
        apf_gen_add_edatacopy(gen.get(), 16);
        apf_gen_add_edatacopy(gen.get(), 255);
        apf_gen_add_edatacopy(gen.get(), 256);
        apf_gen_add_edatacopy(gen.get(), 511);
        apf_gen_add_epktcopy_r1(gen.get());
        apf_gen_add_edatacopy_r1(gen.get());
        apf_gen_add_ewrite1(gen.get(), APF_REG_R0);
        apf_gen_add_ewrite2(gen.get(), APF_REG_R0);
        apf_gen_add_ewrite4(gen.get(), APF_REG_R1);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        4, deadbeef",
                      "7: debugbuf    size=3995",
                      "11: write       0xaa",
                      "13: write       0xbbcc",
                      "16: write       0x11223344",
                      "21: pktcopy     src=0, len=14",
                      "23: pktcopy     src=0, len=255",
                      "25: pktcopy     src=0, len=256",
                      "28: pktcopy     src=0, len=511",
                      "31: pktcopy     src=10, len=300",
                      "35: datacopy    src=3, (4)deadbeef",
                      "38: epktcopy    src=r0, len=255",
                      "41: epktcopy    src=r0, len=256",
                      "45: epktcopy    src=r0, len=300",
                      "49: epktcopy    src=r0, len=511",
                      "53: edatacopy   src=r0, len=16",
                      "56: edatacopy   src=r0, len=255",
                      "59: edatacopy   src=r0, len=256",
                      "63: edatacopy   src=r0, len=511",
                      "67: epktcopy    src=r0, len=r1",
                      "69: edatacopy   src=r0, len=r1",
                      "71: ewrite1     r0",
                      "73: ewrite2     r0",
                      "75: ewrite4     r1",
                  }));

        auto err_gen = AllocGen();
        ASSERT_NE(err_gen, nullptr);
        EXPECT_EQ(apf_gen_add_allocate(err_gen.get(), 0), -1);
        EXPECT_EQ(apf_gen_add_allocate_ext(err_gen.get(), 0), -1);
        EXPECT_EQ(apf_gen_add_transmit(err_gen.get(), 255), -1);
        EXPECT_EQ(apf_gen_add_transmit_l4(err_gen.get(), 255, 40, 26, 0, true), -1);
        EXPECT_EQ(apf_gen_add_transmit_l4(err_gen.get(), 14, 255, 26, 0, true), -1);
        EXPECT_EQ(apf_gen_add_pktcopy(err_gen.get(), 0, 0), -1);
        EXPECT_EQ(apf_gen_add_pktcopy(err_gen.get(), 0, 512), -1);
        EXPECT_EQ(apf_gen_add_pktcopy(err_gen.get(), 0x80000000u, 14), -1);
        EXPECT_EQ(apf_gen_add_datacopy(err_gen.get(), 0, 0), -1);
        EXPECT_EQ(apf_gen_add_datacopy(err_gen.get(), 2, 1), -1);
        EXPECT_EQ(apf_gen_add_datacopy(err_gen.get(), 3, 1), -1);
        EXPECT_EQ(apf_gen_add_epktcopy(err_gen.get(), 0), -1);
        EXPECT_EQ(apf_gen_add_edatacopy(err_gen.get(), 512), -1);
        size_t err_len = 0;
        EXPECT_EQ(GenerateProgram(err_gen.get(), &err_len), nullptr);
    }
}

TEST(ApfGeneratorTest, testJbsPtrMatchAndDataDeduplication) {
    const uint8_t target_mac[6] = {0x50, 0x6F, 0x9A, 0x01, 0x02, 0x03};

    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    apf_label lbl_drop = apf_gen_alloc_label(gen.get());
    ASSERT_EQ(lbl_drop.id, -2);
    // Match target_mac at destination MAC (offset 0) AND source MAC (offset 6).
    // Both calls reference the same 6-byte MAC; find_or_append_data_bytes
    // deduplicates it to 1 copy in JMPDATA.
    apf_gen_add_jbseq_at_offset(gen.get(), 0, lbl_drop, target_mac, sizeof(target_mac));
    apf_gen_add_jbsne_at_offset(gen.get(), 6, lbl_drop, target_mac, sizeof(target_mac));
    apf_gen_add_pass(gen.get());
    apf_gen_define_label(gen.get(), lbl_drop);
    apf_gen_add_drop(gen.get());

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    ASSERT_EQ(len, 25u);
    EXPECT_EQ(DisassembleProgram(buf.get(), len),
              (std::vector<std::string>{
                  "0: data        6, 506f9a010203",
                  "9: debugbuf    size=4047",
                  "13: jbsptreq    pktofs=0, (6), 24, @0[506f9a010203]",
                  "18: jbsptrne    pktofs=6, (6), 24, @0[506f9a010203]",
                  "23: pass",
                  "24: drop",
              }));

    // When JMPDATA already exceeds 510 bytes, JBSPTRMATCH gracefully falls back
    // to LI + JBSMATCH without latching APF_GEN_ERR_DATA_OVERFLOW.
    auto fallback_gen = AllocGen();
    ASSERT_NE(fallback_gen, nullptr);
    const std::vector<uint8_t> init_pool(512, 0xAA);
    ASSERT_EQ(apf_gen_set_data(fallback_gen.get(), init_pool.data(), init_pool.size()), 0);
    EXPECT_EQ(apf_gen_add_jbseq_at_offset(fallback_gen.get(), 0, APF_LABEL_DROP, target_mac,
                                          sizeof(target_mac)),
              0);
    EXPECT_EQ(apf_gen_get_error(fallback_gen.get(), nullptr), APF_GEN_OK);
    EXPECT_EQ(apf_gen_get_insn_count(fallback_gen.get()), 2u);
    size_t fb_len = 0;
    auto fb_buf = GenerateProgram(fallback_gen.get(), &fb_len);
    ASSERT_NE(fb_buf, nullptr);

    // Fallback to LI + JBSMATCH when pkt_offset > 255 (256), len > 16 (17), or cnt > 16 (17)
    {
        auto fb_bounds_gen = AllocGen();
        ASSERT_NE(fb_bounds_gen, nullptr);
        const std::vector<uint8_t> pat17(17, 0x11);
        uint8_t cnt17_bytes[17];
        for (uint8_t i = 0; i < 17; i++) cnt17_bytes[i] = i;
        EXPECT_EQ(apf_gen_add_jbseq_at_offset(fb_bounds_gen.get(), 256, APF_LABEL_DROP, target_mac,
                                              sizeof(target_mac)),
                  0);
        EXPECT_EQ(apf_gen_add_jbsne_at_offset(fb_bounds_gen.get(), 0, APF_LABEL_DROP, pat17.data(),
                                              17),
                  0);
        EXPECT_EQ(apf_gen_add_jbseq_at_offset_multi(fb_bounds_gen.get(), 10, APF_LABEL_PASS,
                                                    cnt17_bytes, 17, 1),
                  0);
        size_t b_len = 0;
        auto b_buf = GenerateProgram(fb_bounds_gen.get(), &b_len);
        ASSERT_NE(b_buf, nullptr);
        EXPECT_EQ(
            DisassembleProgram(b_buf.get(), b_len),
            (std::vector<std::string>{
                "0: data        0,",
                "3: debugbuf    size=4008",
                "7: li          r0, 256",
                "10: jbseq       r0, (6), DROP, 506f9a010203",
                "19: li          r0, 0",
                "20: jbsne       r0, (17), DROP, 1111111111111111111111111111111111",
                "40: li          r0, 10",
                ("42: jbseq       r0, (1), PASS, "
                 "{ 00, 01, 02, 03, 04, 05, 06, 07, 08, 09, 0a, 0b, 0c, 0d, 0e, 0f, 10 }[17]"),
            }));
    }

    // Odd-length JMPDATA pads 1 zero byte so JBSPTRMATCH pattern lands at even offset (@6)
    {
        auto odd_gen = AllocGen();
        ASSERT_NE(odd_gen, nullptr);
        const uint8_t odd5[5] = {0x01, 0x02, 0x03, 0x04, 0x05};
        ASSERT_EQ(apf_gen_set_data(odd_gen.get(), odd5, sizeof(odd5)), 0);
        ASSERT_EQ(apf_gen_add_jbseq_at_offset(odd_gen.get(), 0, APF_LABEL_DROP, target_mac,
                                              sizeof(target_mac)),
                  0);
        size_t odd_len = 0;
        auto odd_buf = GenerateProgram(odd_gen.get(), &odd_len);
        ASSERT_NE(odd_buf, nullptr);
        EXPECT_EQ(DisassembleProgram(odd_buf.get(), odd_len),
                  (std::vector<std::string>{
                      "0: data        12, 010203040500506f9a010203",
                      "15: debugbuf    size=4048",
                      "19: jbsptreq    pktofs=0, (6), DROP, @6[506f9a010203]",
                  }));
    }

    // Pattern placed at exact max even offset 510 still uses JBSPTRMATCH (@510)
    {
        auto gen510 = AllocGen();
        ASSERT_NE(gen510, nullptr);
        const std::vector<uint8_t> pool510(510, 0xAA);
        ASSERT_EQ(apf_gen_set_data(gen510.get(), pool510.data(), pool510.size()), 0);
        ASSERT_EQ(apf_gen_add_jbseq_at_offset(gen510.get(), 0, APF_LABEL_DROP, target_mac,
                                              sizeof(target_mac)),
                  0);
        size_t len510 = 0;
        auto buf510 = GenerateProgram(gen510.get(), &len510);
        ASSERT_NE(buf510, nullptr);
        std::vector<std::string> disas510 = DisassembleProgram(buf510.get(), len510);
        ASSERT_EQ(disas510.size(), 3u);
        EXPECT_EQ(disas510[2], "523: jbsptreq    pktofs=0, (6), DROP, @510[506f9a010203]");
    }

    // Multi-pattern call where 1st pattern fits at 508 but 2nd lands at 512 falls back
    // entirely to LI + JBSMATCH and restores JMPDATA length to 508
    {
        auto gen508 = AllocGen();
        ASSERT_NE(gen508, nullptr);
        const std::vector<uint8_t> pool508(508, 0xAA);
        ASSERT_EQ(apf_gen_set_data(gen508.get(), pool508.data(), pool508.size()), 0);
        const uint8_t two_pats[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        ASSERT_EQ(apf_gen_add_jbsne_at_offset_multi(gen508.get(), 0, APF_LABEL_DROP, two_pats, 2,
                                                    4),
                  0);
        size_t len508 = 0;
        auto buf508 = GenerateProgram(gen508.get(), &len508);
        ASSERT_NE(buf508, nullptr);
        std::vector<std::string> disas508 = DisassembleProgram(buf508.get(), len508);
        ASSERT_EQ(disas508.size(), 4u);
        EXPECT_EQ(disas508[0], "0: data        508, " + std::string(508 * 2, 'a'));
        EXPECT_EQ(disas508[2], "515: li          r0, 0");
        EXPECT_EQ(disas508[3], "516: jbsne       r0, (4), DROP, { 11223344, 55667788 }[2]");
    }

    // Invalid cnt/len or duplicate patterns fail upfront without emitting a dangling LI R0
    auto err_gen = AllocGen();
    ASSERT_NE(err_gen, nullptr);
    const std::vector<uint8_t> oversize_pattern(2048, 0x11);
    EXPECT_EQ(apf_gen_add_jbsne_at_offset(err_gen.get(), 300, APF_LABEL_DROP,
                                          oversize_pattern.data(), 2048),
              -1);
    EXPECT_EQ(apf_gen_get_insn_count(err_gen.get()), 0u);
    const uint8_t dup_macs[12] = {
        0x50, 0x6F, 0x9A, 0x01, 0x02, 0x03,
        0x50, 0x6F, 0x9A, 0x01, 0x02, 0x03,
    };
    EXPECT_EQ(apf_gen_add_jbsne_at_offset_multi(err_gen.get(), 0, APF_LABEL_DROP, dup_macs, 2, 6),
              -1);
    EXPECT_EQ(apf_gen_add_jbsne_at_offset(err_gen.get(), 0x80000000u, APF_LABEL_DROP, target_mac,
                                          sizeof(target_mac)),
              -1);
    EXPECT_EQ(apf_gen_get_insn_count(err_gen.get()), 0u);
}

TEST(ApfGeneratorTest, testApfV6AndV61ExtendedInstructions) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);

    // 1. JNSET / JNSET_R1 and multi-match JBSMATCH
    const uint8_t multi_seqs[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    apf_gen_add_jnset(gen.get(), 0x04, APF_LABEL_DROP);
    apf_gen_add_jnset_r1(gen.get(), APF_LABEL_PASS);
    apf_gen_add_jbsne_multi(gen.get(), APF_LABEL_DROP, multi_seqs, 2, 4);
    apf_gen_add_jbseq_multi(gen.get(), APF_LABEL_PASS, multi_seqs, 2, 4);

    // 2. JONEOF / JNONEOF (cnt=3, 2-byte elements: 0x0800, 0x0806, 0x86DD)
    const uint32_t ethertypes[3] = {0x0800, 0x0806, 0x86DD};
    apf_gen_add_joneof(gen.get(), APF_REG_R0, APF_LABEL_DROP, ethertypes, 3);
    apf_gen_add_jnoneof(gen.get(), APF_REG_R1, APF_LABEL_PASS, ethertypes, 3);

    // 3. JDNSQMATCH, JDNSAMATCH, JDNSQMATCH1, JDNSQMATCH2 (ne/eq & normal/safe)
    const uint8_t dns_qname[] = {
        0x02, 'a', 'a', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00, 0x00,
    };
    apf_gen_add_jdnsqne(gen.get(), APF_LABEL_DROP, 12, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeq(gen.get(), APF_LABEL_PASS, 12, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqnesafe(gen.get(), APF_LABEL_DROP, 12, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeqsafe(gen.get(), APF_LABEL_PASS, 12, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsane(gen.get(), APF_LABEL_DROP, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsaeq(gen.get(), APF_LABEL_PASS, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsanesafe(gen.get(), APF_LABEL_DROP, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsaeqsafe(gen.get(), APF_LABEL_PASS, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqne1(gen.get(), APF_LABEL_DROP, 0x00FF, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeq1(gen.get(), APF_LABEL_PASS, 0x00FF, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqnesafe1(gen.get(), APF_LABEL_DROP, 0x00FF, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeqsafe1(gen.get(), APF_LABEL_PASS, 0x00FF, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqne2(gen.get(), APF_LABEL_DROP, 1, 28, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeq2(gen.get(), APF_LABEL_PASS, 1, 28, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqnesafe2(gen.get(), APF_LABEL_DROP, 1, 28, dns_qname, sizeof(dns_qname));
    apf_gen_add_jdnsqeqsafe2(gen.get(), APF_LABEL_PASS, 1, 28, dns_qname, sizeof(dns_qname));

    // 4. Counter PASS/DROP
    apf_gen_add_cnt_and_pass(gen.get(), 7);
    apf_gen_add_cnt_and_drop(gen.get(), 300);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(DisassembleProgram(buf.get(), len),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: debugbuf    size=2584",
                  "7: jnset       r0, 0x4, DROP",
                  "12: jnset       r0, r1, PASS",
                  "15: jbsne       r0, (4), DROP, { 11223344, 55667788 }[2]",
                  "28: jbseq       r0, (4), PASS, { 11223344, 55667788 }[2]",
                  "41: joneof      r0, DROP, { 2048, 2054, 34525 }",
                  "53: jnoneof     r1, PASS, { 2048, 2054, 34525 }",
                  "63: jdnsqne     r0, DROP, PTR, (2)AA(5)LOCAL(0)(0)",
                  "78: jdnsqeq     r0, PASS, PTR, (2)AA(5)LOCAL(0)(0)",
                  "93: jdnsqnesafe r0, DROP, PTR, (2)AA(5)LOCAL(0)(0)",
                  "108: jdnsqeqsafe r0, PASS, PTR, (2)AA(5)LOCAL(0)(0)",
                  "123: jdnsane     r0, DROP, (2)AA(5)LOCAL(0)(0)",
                  "137: jdnsaeq     r0, PASS, (2)AA(5)LOCAL(0)(0)",
                  "151: jdnsanesafe r0, DROP, (2)AA(5)LOCAL(0)(0)",
                  "165: jdnsaeqsafe r0, PASS, (2)AA(5)LOCAL(0)(0)",
                  "179: jdnsqne1    r0, DROP, 255, (2)AA(5)LOCAL(0)(0)",
                  "195: jdnsqeq1    r0, PASS, 255, (2)AA(5)LOCAL(0)(0)",
                  "211: jdnsqnesafe1r0, DROP, 255, (2)AA(5)LOCAL(0)(0)",
                  "227: jdnsqeqsafe1r0, PASS, 255, (2)AA(5)LOCAL(0)(0)",
                  "243: jdnsqne2    r0, DROP, A, AAAA, (2)AA(5)LOCAL(0)(0)",
                  "259: jdnsqeq2    r0, PASS, A, AAAA, (2)AA(5)LOCAL(0)(0)",
                  "275: jdnsqnesafe2r0, DROP, A, AAAA, (2)AA(5)LOCAL(0)(0)",
                  "291: jdnsqeqsafe2r0, PASS, A, AAAA, (2)AA(5)LOCAL(0)(0)",
                  "307: pass        counter=7",
                  "309: drop        counter=300",
              }));

    // Calling builders with invalid arguments after generate() preserves ALREADY_GENERATED
    EXPECT_EQ(apf_gen_add_joneof(gen.get(), APF_REG_R0, APF_LABEL_DROP, ethertypes, 1), -1);
    EXPECT_EQ(apf_gen_get_error(gen.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);

    // 5. Boundary coverage for JONEOF (1-, 3-, 4-byte elements; cnt=2 and cnt=33),
    //    JBSMATCH multi (cnt=32), and DNS name lists with 0xFF wildcard and multiple names
    {
        auto b_gen = AllocGen();
        ASSERT_NE(b_gen, nullptr);
        const uint32_t u8_set[2] = {6, 17};
        const uint32_t u24_set[2] = {1, 0x010203};
        const uint32_t u32_set[2] = {1, 0x01020304};
        uint32_t max_set[33];
        for (uint8_t i = 0; i < 33; i++) max_set[i] = i;
        uint8_t seq32[32];
        for (uint8_t i = 0; i < 32; i++) seq32[i] = i;
        const uint8_t wildcard_multi_qnames[] = {
            0xFF, 0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
            0x01, 'b',  0x05, 'l', 'o', 'c', 'a', 'l', 0x00, 0x00,
        };
        EXPECT_EQ(apf_gen_add_joneof(b_gen.get(), APF_REG_R0, APF_LABEL_DROP, u8_set, 2), 0);
        EXPECT_EQ(apf_gen_add_joneof(b_gen.get(), APF_REG_R0, APF_LABEL_DROP, u24_set, 2), 0);
        EXPECT_EQ(apf_gen_add_jnoneof(b_gen.get(), APF_REG_R1, APF_LABEL_PASS, u32_set, 2), 0);
        EXPECT_EQ(apf_gen_add_joneof(b_gen.get(), APF_REG_R0, APF_LABEL_DROP, max_set, 33), 0);
        EXPECT_EQ(apf_gen_add_jbsne_multi(b_gen.get(), APF_LABEL_DROP, seq32, 32, 1), 0);
        EXPECT_EQ(apf_gen_add_jbseq_multi(b_gen.get(), APF_LABEL_PASS, seq32, 32, 1), 0);
        EXPECT_EQ(apf_gen_add_jdnsqne(b_gen.get(), APF_LABEL_DROP, 12, wildcard_multi_qnames,
                                      sizeof(wildcard_multi_qnames)),
                  0);
        size_t b_len = 0;
        auto b_buf = GenerateProgram(b_gen.get(), &b_len);
        ASSERT_NE(b_buf, nullptr);
        EXPECT_EQ(
            DisassembleProgram(b_buf.get(), b_len),
            (std::vector<std::string>{
                "0: data        0,",
                "3: debugbuf    size=3904",
                "7: joneof      r0, DROP, { 6, 17 }",
                "13: joneof      r0, DROP, { 1, 66051 }",
                "23: jnoneof     r1, PASS, { 1, 16909060 }",
                ("35: joneof      r0, DROP, { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, "
                 "15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 }"),
                ("72: jbsne       r0, (1), DROP, { 00, 01, 02, 03, 04, 05, 06, 07, 08, 09, 0a, 0b, "
                 "0c, 0d, 0e, 0f, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 1a, 1b, 1c, 1d, 1e, 1f "
                 "}[32]"),
                ("109: jbseq       r0, (1), PASS, { 00, 01, 02, 03, 04, 05, 06, 07, 08, 09, 0a, "
                 "0b, 0c, 0d, 0e, 0f, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 1a, 1b, 1c, 1d, 1e, "
                 "1f }[32]"),
                "146: jdnsqne     r0, DROP, PTR, (*)(5)LOCAL(0)(1)B(5)LOCAL(0)(0)",
            }));
    }

    auto err_gen = AllocGen();
    ASSERT_NE(err_gen, nullptr);
    EXPECT_EQ(apf_gen_add_jset(err_gen.get(), 0, APF_LABEL_DROP), -1);
    EXPECT_EQ(apf_gen_add_jnset(err_gen.get(), 0, APF_LABEL_DROP), -1);
    EXPECT_EQ(apf_gen_add_jdnsqne2(err_gen.get(), APF_LABEL_DROP, 1, 1, dns_qname,
                                   sizeof(dns_qname)),
              -1);
    EXPECT_EQ(apf_gen_add_joneof(err_gen.get(), APF_REG_R0, APF_LABEL_DROP, ethertypes, 1), -1);
    EXPECT_EQ(apf_gen_add_jnoneof(err_gen.get(), APF_REG_R0, APF_LABEL_DROP, ethertypes, 34), -1);
    uint8_t seq33[33] = {};
    EXPECT_EQ(apf_gen_add_jbsne_multi(err_gen.get(), APF_LABEL_DROP, seq33, 33, 1), -1);
    EXPECT_EQ(apf_gen_add_jbseq_multi(err_gen.get(), APF_LABEL_PASS, seq33, 33, 1), -1);
    // Duplicate elements in JONEOF must be rejected (interpreter uses XOR toggle)
    const uint32_t dup_values[2] = {0x0800, 0x0800};
    EXPECT_EQ(apf_gen_add_joneof(err_gen.get(), APF_REG_R0, APF_LABEL_DROP, dup_values, 2), -1);
    // Duplicate patterns in multi-sequence JBSMATCH must be rejected
    const uint8_t dup_seqs[8] = {0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44};
    EXPECT_EQ(apf_gen_add_jbsne_multi(err_gen.get(), APF_LABEL_DROP, dup_seqs, 2, 4), -1);
    // Malformed DNS name encodings must be rejected
    const uint8_t bad_qname_short[] = {0x02, 'a', 'a', 0x00};
    const uint8_t bad_qname_early_double_nul[] = {
        0x01, 'a', 0x00, 0x00, 0x01, 'b', 0x00, 0x00,
    };
    const uint8_t bad_qname_truncated_label[] = {0x05, 'a', 'b', 0x00, 0x00};
    const uint8_t bad_qname_nul_in_label[] = {0x02, 'a', 0x00, 0x00, 0x00};
    const uint8_t bad_qname_trailing_wildcard[] = {0x01, 'a', 0x00, 0xFF, 0x00};
    EXPECT_EQ(apf_gen_add_jdnsqne(err_gen.get(), APF_LABEL_DROP, 12, bad_qname_short,
                                  sizeof(bad_qname_short)),
              -1);
    EXPECT_EQ(apf_gen_add_jdnsqne(err_gen.get(), APF_LABEL_DROP, 12, bad_qname_early_double_nul,
                                  sizeof(bad_qname_early_double_nul)),
              -1);
    EXPECT_EQ(apf_gen_add_jdnsqne(err_gen.get(), APF_LABEL_DROP, 12, bad_qname_truncated_label,
                                  sizeof(bad_qname_truncated_label)),
              -1);
    EXPECT_EQ(apf_gen_add_jdnsqne(err_gen.get(), APF_LABEL_DROP, 12, bad_qname_nul_in_label,
                                  sizeof(bad_qname_nul_in_label)),
              -1);
    EXPECT_EQ(apf_gen_add_jdnsqne(err_gen.get(), APF_LABEL_DROP, 12, bad_qname_trailing_wildcard,
                                  sizeof(bad_qname_trailing_wildcard)),
              -1);
    EXPECT_EQ(apf_gen_add_cnt_and_pass(err_gen.get(), 0), -1);
    EXPECT_EQ(apf_gen_add_cnt_and_drop(err_gen.get(), 0), -1);
    size_t err_len = 0;
    EXPECT_EQ(GenerateProgram(err_gen.get(), &err_len), nullptr);
}

TEST(ApfGeneratorTest, testDataCopyAndDeduplication) {
    // 1. Pre-populating initial JMPDATA at the start of the program works, and
    //    calling apf_gen_set_data a second time or after another instruction fails
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        const uint8_t hdr[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
        EXPECT_EQ(apf_gen_set_data(gen.get(), hdr, sizeof(hdr)), 0);
        EXPECT_EQ(apf_gen_set_data(gen.get(), hdr, sizeof(hdr)), -1);

        auto gen2 = AllocGen();
        ASSERT_NE(gen2, nullptr);
        apf_gen_add_pass(gen2.get());
        EXPECT_EQ(apf_gen_set_data(gen2.get(), hdr, sizeof(hdr)), -1);
    }

    // 2. Deduplicate overlapping/repeated slices (including against apf_gen_set_data bytes)
    //    and emit DATACOPY with 3 + rel_ofs and boundary lengths (255, 256, 511)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        const uint8_t hdr[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
        ASSERT_EQ(apf_gen_set_data(gen.get(), hdr, sizeof(hdr)), 0);
        // Full slice matches pre-populated set_data bytes at JMPDATA offset 0 -> program offset 3
        apf_gen_add_data_copy(gen.get(), hdr, sizeof(hdr));
        // Sub-slice {0xBB, 0xCC, 0xDD} matches at unaligned JMPDATA offset 1 -> program offset 4
        EXPECT_EQ(apf_gen_find_or_append_data(gen.get(), hdr + 1, 3), 4);
        apf_gen_add_data_copy(gen.get(), hdr + 1, 3);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 19u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        6, aabbccddeeff",
                      "9: debugbuf    size=4053",
                      "13: datacopy    src=3, (6)aabbccddeeff",
                      "16: datacopy    src=4, (3)bbccdd",
                  }));

        auto dcopy_gen = AllocGen();
        ASSERT_NE(dcopy_gen, nullptr);
        const std::vector<uint8_t> pool511(511, 0x11);
        ASSERT_EQ(apf_gen_set_data(dcopy_gen.get(), pool511.data(), pool511.size()), 0);
        EXPECT_EQ(apf_gen_add_datacopy(dcopy_gen.get(), 3, 255), 0);
        EXPECT_EQ(apf_gen_add_datacopy(dcopy_gen.get(), 3, 256), 0);
        EXPECT_EQ(apf_gen_add_datacopy(dcopy_gen.get(), 3, 511), 0);
        size_t dc_len = 0;
        auto dc_buf = GenerateProgram(dcopy_gen.get(), &dc_len);
        ASSERT_NE(dc_buf, nullptr);
        std::vector<std::string> dc_disas = DisassembleProgram(dc_buf.get(), dc_len);
        ASSERT_EQ(dc_disas.size(), 5u);
        EXPECT_EQ(dc_disas[2], "518: datacopy    src=3, (255)" + std::string(255 * 2, '1'));
        EXPECT_EQ(dc_disas[3], "521: datacopy    src=3, (256)" + std::string(256 * 2, '1'));
        EXPECT_EQ(dc_disas[4], "525: datacopy    src=3, (511)" + std::string(511 * 2, '1'));
    }

    // 3. Multi-chunk splitting boundary: 511 bytes (1 instruction) vs 512 bytes (511 + 1),
    //    and 600 bytes (511 + 89)
    {
        auto gen511 = AllocGen();
        ASSERT_NE(gen511, nullptr);
        const std::vector<uint8_t> p511(511, 0x42);
        EXPECT_EQ(apf_gen_add_data_copy(gen511.get(), p511.data(), p511.size()), 0);
        EXPECT_EQ(apf_gen_get_insn_count(gen511.get()), 1u);

        auto gen512 = AllocGen();
        ASSERT_NE(gen512, nullptr);
        std::vector<uint8_t> p512(512, 0x44);
        p512[511] = 0x99;
        EXPECT_EQ(apf_gen_add_data_copy(gen512.get(), p512.data(), p512.size()), 0);
        EXPECT_EQ(apf_gen_get_insn_count(gen512.get()), 2u);
        size_t len512 = 0;
        auto buf512 = GenerateProgram(gen512.get(), &len512);
        ASSERT_NE(buf512, nullptr);
        std::vector<std::string> disas512 = DisassembleProgram(buf512.get(), len512);
        ASSERT_EQ(disas512.size(), 4u);
        EXPECT_EQ(disas512[2], "519: datacopy    src=3, (511)" + std::string(511 * 2, '4'));
        EXPECT_EQ(disas512[3], "523: datacopy    src=514, (1)99");

        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        uint8_t large_payload[600];
        for (size_t i = 0; i < sizeof(large_payload); i++) {
            large_payload[i] = (i < 511) ? static_cast<uint8_t>(i & 0x7f) : 0xAA;
        }
        apf_gen_add_data_copy(gen.get(), large_payload, sizeof(large_payload));
        EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 2u);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 615u);
        std::vector<std::string> disas = DisassembleProgram(buf.get(), len);
        ASSERT_EQ(disas.size(), 4u);
        EXPECT_EQ(disas[1], "603: debugbuf    size=3457");
        EXPECT_EQ(disas[3], "611: datacopy    src=514, (89)" + std::string(89 * 2, 'a'));
    }

    // 4. Multi-chunk rollback on JMPDATA overflow preserves insn count and err_insn_index,
    //    and calling apf_gen_set_data() after a failed 70000-byte data_copy does not leak memory
    {
        auto gen = AllocGen(APF_VERSION_61, 131072);
        ASSERT_NE(gen, nullptr);
        const std::vector<uint8_t> init_pool(65000, 0x11);
        ASSERT_EQ(apf_gen_set_data(gen.get(), init_pool.data(), init_pool.size()), 0);
        ASSERT_EQ(apf_gen_add_pass(gen.get()), 0);
        // Chunk 1 (511 bytes of 0x22) fits in 65511 <= 65535, but chunk 2 (89 bytes of 0x33)
        // overflows 65535; both JMPDATA and the emitted chunk-1 instruction must roll back.
        std::vector<uint8_t> overflow_payload(600, 0x22);
        for (size_t i = 511; i < overflow_payload.size(); i++) {
            overflow_payload[i] = 0x33;
        }
        EXPECT_EQ(apf_gen_add_data_copy(gen.get(), overflow_payload.data(),
                                        overflow_payload.size()),
                  -1);
        EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 1u);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(gen.get(), &err_idx), APF_GEN_ERR_DATA_OVERFLOW);
        EXPECT_EQ(err_idx, 1u);

        auto leak_gen = AllocGen(APF_VERSION_61, 131072);
        ASSERT_NE(leak_gen, nullptr);
        std::vector<uint8_t> huge_payload(70000);
        for (size_t i = 0; i < huge_payload.size(); i++) {
            huge_payload[i] = static_cast<uint8_t>((i / 511) + 1);
        }
        EXPECT_EQ(apf_gen_add_data_copy(leak_gen.get(), huge_payload.data(), huge_payload.size()),
                  -1);
        EXPECT_EQ(apf_gen_get_error(leak_gen.get(), nullptr), APF_GEN_ERR_DATA_OVERFLOW);
        const uint8_t small_data[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        EXPECT_EQ(apf_gen_set_data(leak_gen.get(), small_data, sizeof(small_data)), 0);
    }
}

TEST(ApfGeneratorTest, testBranchLabelsAndTerminalTargets) {
    // 1. User-defined allocated labels + iterative branch shrinking
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_label lbl_ipv4 = apf_gen_alloc_label(gen.get());
        apf_label lbl_drop = apf_gen_alloc_label(gen.get());
        ASSERT_EQ(lbl_ipv4.id, -2);
        ASSERT_EQ(lbl_drop.id, -3);

        apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
        apf_gen_add_jeq(gen.get(), 0x0800, lbl_ipv4);
        apf_gen_add_cnt_and_drop(gen.get(), 7);
        apf_gen_define_label(gen.get(), lbl_ipv4);
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
        apf_gen_add_jne(gen.get(), 17, lbl_drop);
        apf_gen_add_pass(gen.get());
        apf_gen_define_label(gen.get(), lbl_drop);
        apf_gen_add_drop(gen.get());

        EXPECT_EQ(apf_gen_get_insn_count(gen.get()), 7u);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 23u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4045",
                      "7: ldh         r0, [12]",
                      "9: jeq         r0, 0x800, 16",
                      "14: drop        counter=7",
                      "16: ldb         r0, [23]",
                      "18: jne         r0, 0x11, 22",
                      "21: pass",
                      "22: drop",
                  }));
    }

    // 2. Terminal verdict targets: APF_LABEL_PASS, APF_LABEL_DROP,
    //    apf_gen_cnt_pass_label, apf_gen_cnt_drop_label
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 1);
        apf_gen_add_jeq(gen.get(), 1, APF_LABEL_PASS);
        apf_gen_add_jeq(gen.get(), 2, APF_LABEL_DROP);
        apf_gen_add_jeq(gen.get(), 3, apf_gen_cnt_pass_label(7));
        apf_gen_add_jeq(gen.get(), 4, apf_gen_cnt_drop_label(8));
        apf_gen_add_pass(gen.get());

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 22u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4042",
                      "7: ldb         r0, [1]",
                      "9: jeq         r0, 0x1, PASS",
                      "12: jeq         r0, 0x2, DROP",
                      "15: jeq         r0, 0x3, cnt_and_pass[cnt=7]",
                      "18: jeq         r0, 0x4, cnt_and_drop[cnt=8]",
                      "21: pass",
                  }));
    }

    // 3. Error cases: duplicate labels, undefined labels, and invalid counter labels
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_cnt_pass_label(0).id, APF_LABEL_INVALID.id);
        EXPECT_EQ(apf_gen_cnt_pass_label(6).id, APF_LABEL_INVALID.id);
        EXPECT_EQ(apf_gen_cnt_drop_label(6).id, APF_LABEL_INVALID.id);
        EXPECT_EQ(apf_gen_cnt_drop_label(20000).id, APF_LABEL_INVALID.id);
        EXPECT_EQ(apf_gen_add_jeq(gen.get(), 1, apf_gen_cnt_pass_label(6)), -1);
        EXPECT_EQ(apf_gen_add_jeq(gen.get(), 1, apf_gen_cnt_drop_label(20000)), -1);
        // Terminal labels cannot be defined as intra-program branch anchors
        EXPECT_EQ(apf_gen_define_label(gen.get(), APF_LABEL_PASS), -1);
        apf_label lbl1 = apf_gen_alloc_label(gen.get());
        apf_label lbl_undef = apf_gen_alloc_label(gen.get());
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl1), 0);
        // Duplicate label definition must fail
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl1), -1);
        // Referencing an undefined allocated label causes apf_gen_generate() to fail
        auto undef_gen = AllocGen();
        ASSERT_NE(undef_gen, nullptr);
        apf_label unanchored = apf_gen_alloc_label(undef_gen.get());
        EXPECT_NE(unanchored.id, lbl_undef.id);
        apf_gen_add_jmp(undef_gen.get(), unanchored);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(undef_gen.get(), &len), nullptr);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(undef_gen.get(), &err_idx), APF_GEN_ERR_UNDEFINED_LABEL);
        EXPECT_EQ(err_idx, 0u);
    }
}

/*
 * The following four full-program tests are APFv6.1 re-encodings of the
 * real-world APFv4 filter programs from ApfTest.java:
 *   - testFullApfV4ProgramGenerationIPV6
 *   - testFullApfV4ProgramGenerationIPV4
 *   - testFullApfV4ProgramGenerationNatTKeepAliveV4
 *   - testInfiniteLifetimeFullApfV4ProgramGeneration
 * Because libapfgenerator targets APFv6.1+, each program begins with the
 * auto-emitted 7-byte prologue ("0: data 0," + "3: debugbuf size=...") and
 * shifts user counter indices to start at APF_COUNTER_MIN_USER (7).
 */
TEST(ApfGeneratorTest, testFullApfV4ProgramGenerationIPV6) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_102 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_116 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_159 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_207 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_231 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_249 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_283 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_496 = apf_gen_alloc_label(gen.get());
    apf_gen_add_lddw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_add(gen.get(), APF_REG_R0, 1);
    apf_gen_add_stdw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jlt(gen.get(), 0x600, apf_gen_cnt_drop_label(33));
    apf_gen_add_jeq(gen.get(), 0x88a2, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88a4, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88b8, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88cd, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e1, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e3, apf_gen_cnt_drop_label(34));
    apf_gen_add_jne(gen.get(), 0x806, lbl_116);
    apf_gen_add_li(gen.get(), APF_REG_R0, 14);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(15), "000108000604");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x1, lbl_102);
    apf_gen_add_jne(gen.get(), 0x2, apf_gen_cnt_pass_label(16));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 28);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_drop_label(35));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(17), "ffffffffffff");

    apf_gen_define_label(gen.get(), lbl_102);
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 38);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_drop_label(22));
    apf_gen_add_cnt_and_pass(gen.get(), 8);

    apf_gen_define_label(gen.get(), lbl_116);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jne(gen.get(), 0x800, lbl_207);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x11, lbl_159);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jset(gen.get(), 0x1fff, lbl_159);
    apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16);
    apf_gen_add_jne(gen.get(), 0x44, lbl_159);
    apf_gen_add_li(gen.get(), APF_REG_R0, 50);
    apf_gen_add_add_reg(gen.get(), APF_REG_R0);
    AddJbsneHex(gen.get(), lbl_159, "e212507c6345");
    apf_gen_add_cnt_and_pass(gen.get(), 9);

    apf_gen_define_label(gen.get(), lbl_159);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 30);
    apf_gen_add_and(gen.get(), APF_REG_R0, 240);
    apf_gen_add_jeq(gen.get(), 0xe0, apf_gen_cnt_drop_label(27));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 30);
    apf_gen_add_jeq(gen.get(), 0xffffffffu, apf_gen_cnt_drop_label(25));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(12), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 24);
    apf_gen_add_cnt_and_pass(gen.get(), 10);

    apf_gen_define_label(gen.get(), lbl_207);
    apf_gen_add_jeq(gen.get(), 0x86dd, lbl_231);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(18), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 20);

    apf_gen_define_label(gen.get(), lbl_231);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x3a, lbl_249);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 38);
    apf_gen_add_jeq(gen.get(), 0xff, apf_gen_cnt_drop_label(32));
    apf_gen_add_cnt_and_pass(gen.get(), 14);

    apf_gen_define_label(gen.get(), lbl_249);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 54);
    apf_gen_add_jeq(gen.get(), 0x85, apf_gen_cnt_drop_label(28));
    apf_gen_add_jne(gen.get(), 0x88, lbl_283);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), lbl_283, "ff0200000000000000000000000000");
    apf_gen_add_cnt_and_drop(gen.get(), 29);

    apf_gen_define_label(gen.get(), lbl_283);
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE);
    apf_gen_add_jne(gen.get(), 0xa6, lbl_496);
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_FILTER_AGE);
    apf_gen_add_jgt(gen.get(), 0x254, lbl_496);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), lbl_496, "e212507c6345648788fd6df086dd68");
    apf_gen_add_li(gen.get(), APF_REG_R0, 18);
    AddJbsneHex(
        gen.get(), lbl_496,
        "00703afffe800000000000002a0079e10abc1539fe80000000000000e01250fffe7c63458600");
    apf_gen_add_li(gen.get(), APF_REG_R0, 58);
    AddJbsneHex(gen.get(), lbl_496, "4000");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 60);
    apf_gen_add_jlt(gen.get(), 0x254, lbl_496);
    apf_gen_add_li(gen.get(), APF_REG_R0, 62);
    AddJbsneHex(gen.get(), lbl_496, "0000000000000000");
    apf_gen_add_li(gen.get(), APF_REG_R0, 78);
    AddJbsneHex(gen.get(), lbl_496, "19050000");
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 82);
    apf_gen_add_jlt(gen.get(), 0x254, lbl_496);
    apf_gen_add_li(gen.get(), APF_REG_R0, 86);
    AddJbsneHex(gen.get(), lbl_496,
                "2001486048600000000000000000646420014860486000000000000000000064");
    apf_gen_add_li(gen.get(), APF_REG_R0, 118);
    AddJbsneHex(gen.get(), lbl_496, "030440c0");
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 122);
    apf_gen_add_jlt(gen.get(), 0x254, lbl_496);
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 126);
    apf_gen_add_jlt(gen.get(), 0x254, lbl_496);
    apf_gen_add_li(gen.get(), APF_REG_R0, 130);
    AddJbsneHex(gen.get(), lbl_496, "00000000");
    apf_gen_add_li(gen.get(), APF_REG_R0, 134);
    AddJbsneHex(gen.get(), lbl_496, "2a0079e10abc15390000000000000000");
    apf_gen_add_cnt_and_drop(gen.get(), 21);

    apf_gen_define_label(gen.get(), lbl_496);
    apf_gen_add_cnt_and_pass(gen.get(), 13);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(
        DisassembleProgram(buf.get(), len),
        (std::vector<std::string>{
            "0: data        0,",
            "3: debugbuf    size=3495",
            "7: lddw        r0, counter=7",
            "9: add         r0, 1",
            "11: stdw        counter=7, r0",
            "13: ldh         r0, [12]",
            "15: jlt         r0, 0x600, cnt_and_drop[cnt=33]",
            "20: jeq         r0, 0x88a2, cnt_and_drop[cnt=34]",
            "25: jeq         r0, 0x88a4, cnt_and_drop[cnt=34]",
            "30: jeq         r0, 0x88b8, cnt_and_drop[cnt=34]",
            "35: jeq         r0, 0x88cd, cnt_and_drop[cnt=34]",
            "40: jeq         r0, 0x88e1, cnt_and_drop[cnt=34]",
            "45: jeq         r0, 0x88e3, cnt_and_drop[cnt=34]",
            "50: jne         r0, 0x806, 106",
            "55: li          r0, 14",
            "57: jbsne       r0, (6), cnt_and_pass[cnt=15], 000108000604",
            "68: ldh         r0, [20]",
            "70: jeq         r0, 0x1, 97",
            "73: jne         r0, 0x2, cnt_and_pass[cnt=16]",
            "78: ldw         r0, [28]",
            "80: jeq         r0, 0x0, cnt_and_drop[cnt=35]",
            "85: li          r0, 0",
            "86: jbsne       r0, (6), cnt_and_pass[cnt=17], ffffffffffff",
            "97: ldw         r0, [38]",
            "99: jeq         r0, 0x0, cnt_and_drop[cnt=22]",
            "104: pass        counter=8",
            "106: ldh         r0, [12]",
            "108: jne         r0, 0x800, 183",
            "113: ldb         r0, [23]",
            "115: jne         r0, 0x11, 146",
            "118: ldh         r0, [20]",
            "120: jset        r0, 0x1fff, 146",
            "125: ldm         r1, m[13]",
            "127: ldhx        r0, [r1+16]",
            "129: jne         r0, 0x44, 146",
            "132: li          r0, 50",
            "134: add         r0, r1",
            "135: jbsne       r0, (6), 146, e212507c6345",
            "144: pass        counter=9",
            "146: ldb         r0, [30]",
            "148: and         r0, 0xf0",
            "151: jeq         r0, 0xe0, cnt_and_drop[cnt=27]",
            "156: ldw         r0, [30]",
            "158: jeq         r0, 0xffffffff, cnt_and_drop[cnt=25]",
            "167: li          r0, 0",
            "168: jbsne       r0, (6), cnt_and_pass[cnt=12], ffffffffffff",
            "179: drop        counter=24",
            "181: pass        counter=10",
            "183: jeq         r0, 0x86dd, 202",
            "188: li          r0, 0",
            "189: jbsne       r0, (6), cnt_and_pass[cnt=18], ffffffffffff",
            "200: drop        counter=20",
            "202: ldb         r0, [20]",
            "204: jeq         r0, 0x3a, 216",
            "207: ldb         r0, [38]",
            "209: jeq         r0, 0xff, cnt_and_drop[cnt=32]",
            "214: pass        counter=14",
            "216: ldb         r0, [54]",
            "218: jeq         r0, 0x85, cnt_and_drop[cnt=28]",
            "223: jne         r0, 0x88, 248",
            "226: li          r0, 38",
            "228: jbsne       r0, (15), 248, ff0200000000000000000000000000",
            "246: drop        counter=29",
            "248: ldm         r0, m[14]",
            "250: jne         r0, 0xa6, 459",
            "253: ldm         r0, m[15]",
            "255: jgt         r0, 0x254, 459",
            "260: li          r0, 0",
            "261: jbsne       r0, (15), 459, e212507c6345648788fd6df086dd68",
            "279: li          r0, 18",
            ("281: jbsne       r0, (38), 459, "
             "00703afffe800000000000002a0079e10abc1539fe80000000000000e01250fffe7c63458600"),
            "322: li          r0, 58",
            "324: jbsne       r0, (2), 459, 4000",
            "329: ldh         r0, [60]",
            "331: jlt         r0, 0x254, 459",
            "336: li          r0, 62",
            "338: jbsne       r0, (8), 459, 0000000000000000",
            "349: li          r0, 78",
            "351: jbsne       r0, (4), 459, 19050000",
            "358: ldw         r0, [82]",
            "360: jlt         r0, 0x254, 459",
            "365: li          r0, 86",
            ("367: jbsne       r0, (32), 459, "
             "2001486048600000000000000000646420014860486000000000000000000064"),
            "402: li          r0, 118",
            "404: jbsne       r0, (4), 459, 030440c0",
            "411: ldw         r0, [122]",
            "413: jlt         r0, 0x254, 459",
            "418: ldw         r0, [126]",
            "420: jlt         r0, 0x254, 459",
            "425: li          r0, 130",
            "428: jbsne       r0, (4), 459, 00000000",
            "435: li          r0, 134",
            "438: jbsne       r0, (16), 459, 2a0079e10abc15390000000000000000",
            "457: drop        counter=21",
            "459: pass        counter=13",
        }));
}

TEST(ApfGeneratorTest, testFullApfV4ProgramGenerationIPV4) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_94 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_109 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_151 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_204 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_225 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_241 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_275 = apf_gen_alloc_label(gen.get());
    apf_gen_add_lddw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_add(gen.get(), APF_REG_R0, 1);
    apf_gen_add_stdw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jlt(gen.get(), 0x600, apf_gen_cnt_drop_label(33));
    apf_gen_add_jeq(gen.get(), 0x88a2, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88a4, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88b8, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88cd, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e1, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e3, apf_gen_cnt_drop_label(34));
    apf_gen_add_jne(gen.get(), 0x806, lbl_109);
    apf_gen_add_li(gen.get(), APF_REG_R0, 14);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(15), "000108000604");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x1, lbl_94);
    apf_gen_add_jne(gen.get(), 0x2, apf_gen_cnt_pass_label(16));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 28);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_drop_label(35));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(17), "ffffffffffff");

    apf_gen_define_label(gen.get(), lbl_94);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), apf_gen_cnt_drop_label(23), "c0a801b3");
    apf_gen_add_cnt_and_pass(gen.get(), 8);

    apf_gen_define_label(gen.get(), lbl_109);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jne(gen.get(), 0x800, lbl_204);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x11, lbl_151);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jset(gen.get(), 0x1fff, lbl_151);
    apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16);
    apf_gen_add_jne(gen.get(), 0x44, lbl_151);
    apf_gen_add_li(gen.get(), APF_REG_R0, 50);
    apf_gen_add_add_reg(gen.get(), APF_REG_R0);
    AddJbsneHex(gen.get(), lbl_151, "f683d58f832b");
    apf_gen_add_cnt_and_pass(gen.get(), 9);

    apf_gen_define_label(gen.get(), lbl_151);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 30);
    apf_gen_add_and(gen.get(), APF_REG_R0, 240);
    apf_gen_add_jeq(gen.get(), 0xe0, apf_gen_cnt_drop_label(27));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 30);
    apf_gen_add_jeq(gen.get(), 0xffffffffu, apf_gen_cnt_drop_label(25));
    apf_gen_add_jeq(gen.get(), 0xc0a801ffu, apf_gen_cnt_drop_label(26));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(12), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 24);
    apf_gen_add_cnt_and_pass(gen.get(), 10);

    apf_gen_define_label(gen.get(), lbl_204);
    apf_gen_add_jeq(gen.get(), 0x86dd, lbl_225);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(18), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 20);

    apf_gen_define_label(gen.get(), lbl_225);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x3a, lbl_241);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 38);
    apf_gen_add_jeq(gen.get(), 0xff, apf_gen_cnt_drop_label(32));
    apf_gen_add_cnt_and_pass(gen.get(), 14);

    apf_gen_define_label(gen.get(), lbl_241);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 54);
    apf_gen_add_jeq(gen.get(), 0x85, apf_gen_cnt_drop_label(28));
    apf_gen_add_jne(gen.get(), 0x88, lbl_275);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), lbl_275, "ff0200000000000000000000000000");
    apf_gen_add_cnt_and_drop(gen.get(), 29);

    apf_gen_define_label(gen.get(), lbl_275);
    apf_gen_add_cnt_and_pass(gen.get(), 13);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(
        DisassembleProgram(buf.get(), len),
        (std::vector<std::string>{
            "0: data        0,",
            "3: debugbuf    size=3713",
            "7: lddw        r0, counter=7",
            "9: add         r0, 1",
            "11: stdw        counter=7, r0",
            "13: ldh         r0, [12]",
            "15: jlt         r0, 0x600, cnt_and_drop[cnt=33]",
            "20: jeq         r0, 0x88a2, cnt_and_drop[cnt=34]",
            "25: jeq         r0, 0x88a4, cnt_and_drop[cnt=34]",
            "30: jeq         r0, 0x88b8, cnt_and_drop[cnt=34]",
            "35: jeq         r0, 0x88cd, cnt_and_drop[cnt=34]",
            "40: jeq         r0, 0x88e1, cnt_and_drop[cnt=34]",
            "45: jeq         r0, 0x88e3, cnt_and_drop[cnt=34]",
            "50: jne         r0, 0x806, 100",
            "55: li          r0, 14",
            "57: jbsne       r0, (6), cnt_and_pass[cnt=15], 000108000604",
            "66: ldh         r0, [20]",
            "68: jeq         r0, 0x1, 89",
            "71: jne         r0, 0x2, cnt_and_pass[cnt=16]",
            "74: ldw         r0, [28]",
            "76: jeq         r0, 0x0, cnt_and_drop[cnt=35]",
            "79: li          r0, 0",
            "80: jbsne       r0, (6), cnt_and_pass[cnt=17], ffffffffffff",
            "89: li          r0, 38",
            "91: jbsne       r0, (4), cnt_and_drop[cnt=23], c0a801b3",
            "98: pass        counter=8",
            "100: ldh         r0, [12]",
            "102: jne         r0, 0x800, 182",
            "107: ldb         r0, [23]",
            "109: jne         r0, 0x11, 140",
            "112: ldh         r0, [20]",
            "114: jset        r0, 0x1fff, 140",
            "119: ldm         r1, m[13]",
            "121: ldhx        r0, [r1+16]",
            "123: jne         r0, 0x44, 140",
            "126: li          r0, 50",
            "128: add         r0, r1",
            "129: jbsne       r0, (6), 140, f683d58f832b",
            "138: pass        counter=9",
            "140: ldb         r0, [30]",
            "142: and         r0, 0xf0",
            "145: jeq         r0, 0xe0, cnt_and_drop[cnt=27]",
            "148: ldw         r0, [30]",
            "150: jeq         r0, 0xffffffff, cnt_and_drop[cnt=25]",
            "159: jeq         r0, 0xc0a801ff, cnt_and_drop[cnt=26]",
            "168: li          r0, 0",
            "169: jbsne       r0, (6), cnt_and_pass[cnt=12], ffffffffffff",
            "178: drop        counter=24",
            "180: pass        counter=10",
            "182: jeq         r0, 0x86dd, 199",
            "187: li          r0, 0",
            "188: jbsne       r0, (6), cnt_and_pass[cnt=18], ffffffffffff",
            "197: drop        counter=20",
            "199: ldb         r0, [20]",
            "201: jeq         r0, 0x3a, 211",
            "204: ldb         r0, [38]",
            "206: jeq         r0, 0xff, cnt_and_drop[cnt=32]",
            "209: pass        counter=14",
            "211: ldb         r0, [54]",
            "213: jeq         r0, 0x85, cnt_and_drop[cnt=28]",
            "216: jne         r0, 0x88, 241",
            "219: li          r0, 38",
            "221: jbsne       r0, (15), 241, ff0200000000000000000000000000",
            "239: drop        counter=29",
            "241: pass        counter=13",
        }));
}

TEST(ApfGeneratorTest, testFullApfV4ProgramGenerationNatTKeepAliveV4) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_100 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_115 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_157 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_243 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_263 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_284 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_303 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_337 = apf_gen_alloc_label(gen.get());
    apf_gen_add_lddw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_add(gen.get(), APF_REG_R0, 1);
    apf_gen_add_stdw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jlt(gen.get(), 0x600, apf_gen_cnt_drop_label(33));
    apf_gen_add_jeq(gen.get(), 0x88a2, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88a4, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88b8, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88cd, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e1, apf_gen_cnt_drop_label(34));
    apf_gen_add_jeq(gen.get(), 0x88e3, apf_gen_cnt_drop_label(34));
    apf_gen_add_jne(gen.get(), 0x806, lbl_115);
    apf_gen_add_li(gen.get(), APF_REG_R0, 14);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(15), "000108000604");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x1, lbl_100);
    apf_gen_add_jne(gen.get(), 0x2, apf_gen_cnt_pass_label(16));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 28);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_drop_label(35));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(17), "ffffffffffff");

    apf_gen_define_label(gen.get(), lbl_100);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), apf_gen_cnt_drop_label(23), "c0a801be");
    apf_gen_add_cnt_and_pass(gen.get(), 8);

    apf_gen_define_label(gen.get(), lbl_115);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jne(gen.get(), 0x800, lbl_263);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x11, lbl_157);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jset(gen.get(), 0x1fff, lbl_157);
    apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16);
    apf_gen_add_jne(gen.get(), 0x44, lbl_157);
    apf_gen_add_li(gen.get(), APF_REG_R0, 50);
    apf_gen_add_add_reg(gen.get(), APF_REG_R0);
    AddJbsneHex(gen.get(), lbl_157, "ea42226789c0");
    apf_gen_add_cnt_and_pass(gen.get(), 9);

    apf_gen_define_label(gen.get(), lbl_157);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 30);
    apf_gen_add_and(gen.get(), APF_REG_R0, 240);
    apf_gen_add_jeq(gen.get(), 0xe0, apf_gen_cnt_drop_label(27));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 30);
    apf_gen_add_jeq(gen.get(), 0xffffffffu, apf_gen_cnt_drop_label(25));
    apf_gen_add_jeq(gen.get(), 0xc0a801ffu, apf_gen_cnt_drop_label(26));
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x11, lbl_243);
    apf_gen_add_li(gen.get(), APF_REG_R0, 26);
    AddJbsneHex(gen.get(), lbl_243, "6b7a1f1fc0a801be");
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_add(gen.get(), APF_REG_R0, 8);
    apf_gen_add_swap(gen.get());
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 16);
    apf_gen_add_neg(gen.get(), APF_REG_R1);
    apf_gen_add_add_reg(gen.get(), APF_REG_R0);
    apf_gen_add_jne(gen.get(), 0x1, lbl_243);
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_add(gen.get(), APF_REG_R0, 14);
    AddJbsneHex(gen.get(), lbl_243, "1194ceca");
    apf_gen_add_add(gen.get(), APF_REG_R0, 8);
    AddJbsneHex(gen.get(), lbl_243, "ff");
    apf_gen_add_cnt_and_drop(gen.get(), 38);

    apf_gen_define_label(gen.get(), lbl_243);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(12), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 24);
    apf_gen_add_cnt_and_pass(gen.get(), 10);

    apf_gen_define_label(gen.get(), lbl_263);
    apf_gen_add_jeq(gen.get(), 0x86dd, lbl_284);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(18), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 20);

    apf_gen_define_label(gen.get(), lbl_284);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_pass_label(12));
    apf_gen_add_jeq(gen.get(), 0x3a, lbl_303);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 38);
    apf_gen_add_jeq(gen.get(), 0xff, apf_gen_cnt_drop_label(32));
    apf_gen_add_cnt_and_pass(gen.get(), 14);

    apf_gen_define_label(gen.get(), lbl_303);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 54);
    apf_gen_add_jeq(gen.get(), 0x85, apf_gen_cnt_drop_label(28));
    apf_gen_add_jne(gen.get(), 0x88, lbl_337);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), lbl_337, "ff0200000000000000000000000000");
    apf_gen_add_cnt_and_drop(gen.get(), 29);

    apf_gen_define_label(gen.get(), lbl_337);
    apf_gen_add_cnt_and_pass(gen.get(), 13);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(
        DisassembleProgram(buf.get(), len),
        (std::vector<std::string>{
            "0: data        0,",
            "3: debugbuf    size=3641",
            "7: lddw        r0, counter=7",
            "9: add         r0, 1",
            "11: stdw        counter=7, r0",
            "13: ldh         r0, [12]",
            "15: jlt         r0, 0x600, cnt_and_drop[cnt=33]",
            "20: jeq         r0, 0x88a2, cnt_and_drop[cnt=34]",
            "25: jeq         r0, 0x88a4, cnt_and_drop[cnt=34]",
            "30: jeq         r0, 0x88b8, cnt_and_drop[cnt=34]",
            "35: jeq         r0, 0x88cd, cnt_and_drop[cnt=34]",
            "40: jeq         r0, 0x88e1, cnt_and_drop[cnt=34]",
            "45: jeq         r0, 0x88e3, cnt_and_drop[cnt=34]",
            "50: jne         r0, 0x806, 106",
            "55: li          r0, 14",
            "57: jbsne       r0, (6), cnt_and_pass[cnt=15], 000108000604",
            "68: ldh         r0, [20]",
            "70: jeq         r0, 0x1, 95",
            "73: jne         r0, 0x2, cnt_and_pass[cnt=16]",
            "78: ldw         r0, [28]",
            "80: jeq         r0, 0x0, cnt_and_drop[cnt=35]",
            "85: li          r0, 0",
            "86: jbsne       r0, (6), cnt_and_pass[cnt=17], ffffffffffff",
            "95: li          r0, 38",
            "97: jbsne       r0, (4), cnt_and_drop[cnt=23], c0a801be",
            "104: pass        counter=8",
            "106: ldh         r0, [12]",
            "108: jne         r0, 0x800, 239",
            "113: ldb         r0, [23]",
            "115: jne         r0, 0x11, 146",
            "118: ldh         r0, [20]",
            "120: jset        r0, 0x1fff, 146",
            "125: ldm         r1, m[13]",
            "127: ldhx        r0, [r1+16]",
            "129: jne         r0, 0x44, 146",
            "132: li          r0, 50",
            "134: add         r0, r1",
            "135: jbsne       r0, (6), 146, ea42226789c0",
            "144: pass        counter=9",
            "146: ldb         r0, [30]",
            "148: and         r0, 0xf0",
            "151: jeq         r0, 0xe0, cnt_and_drop[cnt=27]",
            "154: ldw         r0, [30]",
            "156: jeq         r0, 0xffffffff, cnt_and_drop[cnt=25]",
            "165: jeq         r0, 0xc0a801ff, cnt_and_drop[cnt=26]",
            "174: ldb         r0, [23]",
            "176: jne         r0, 0x11, 225",
            "179: li          r0, 26",
            "181: jbsne       r0, (8), 225, 6b7a1f1fc0a801be",
            "192: ldm         r0, m[13]",
            "194: add         r0, 8",
            "196: swap",
            "198: ldh         r0, [16]",
            "200: neg         r1",
            "202: add         r0, r1",
            "203: jne         r0, 0x1, 225",
            "206: ldm         r0, m[13]",
            "208: add         r0, 14",
            "210: jbsne       r0, (4), 225, 1194ceca",
            "217: add         r0, 8",
            "219: jbsne       r0, (1), 225, ff",
            "223: drop        counter=38",
            "225: li          r0, 0",
            "226: jbsne       r0, (6), cnt_and_pass[cnt=12], ffffffffffff",
            "235: drop        counter=24",
            "237: pass        counter=10",
            "239: jeq         r0, 0x86dd, 256",
            "244: li          r0, 0",
            "245: jbsne       r0, (6), cnt_and_pass[cnt=18], ffffffffffff",
            "254: drop        counter=20",
            "256: ldb         r0, [20]",
            "258: jeq         r0, 0x0, cnt_and_pass[cnt=12]",
            "261: jeq         r0, 0x3a, 271",
            "264: ldb         r0, [38]",
            "266: jeq         r0, 0xff, cnt_and_drop[cnt=32]",
            "269: pass        counter=14",
            "271: ldb         r0, [54]",
            "273: jeq         r0, 0x85, cnt_and_drop[cnt=28]",
            "276: jne         r0, 0x88, 301",
            "279: li          r0, 38",
            "281: jbsne       r0, (15), 301, ff0200000000000000000000000000",
            "299: drop        counter=29",
            "301: pass        counter=13",
        }));
}

TEST(ApfGeneratorTest, testInfiniteLifetimeFullApfV4ProgramGeneration) {
    auto gen = AllocGen();
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_104 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_122 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_165 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_225 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_249 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_273 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_297 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_333 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_421 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_480 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_547 = apf_gen_alloc_label(gen.get());
    const apf_label lbl_574 = apf_gen_alloc_label(gen.get());
    apf_gen_add_lddw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_add(gen.get(), APF_REG_R0, 1);
    apf_gen_add_stdw(gen.get(), APF_REG_R0, 7);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jlt(gen.get(), 0x600, apf_gen_cnt_drop_label(35));
    apf_gen_add_jeq(gen.get(), 0x88a2, apf_gen_cnt_drop_label(36));
    apf_gen_add_jeq(gen.get(), 0x88a4, apf_gen_cnt_drop_label(36));
    apf_gen_add_jeq(gen.get(), 0x88b8, apf_gen_cnt_drop_label(36));
    apf_gen_add_jeq(gen.get(), 0x88cd, apf_gen_cnt_drop_label(36));
    apf_gen_add_jeq(gen.get(), 0x88e1, apf_gen_cnt_drop_label(36));
    apf_gen_add_jeq(gen.get(), 0x88e3, apf_gen_cnt_drop_label(36));
    apf_gen_add_jne(gen.get(), 0x806, lbl_122);
    apf_gen_add_li(gen.get(), APF_REG_R0, 14);
    AddJbsneHex(gen.get(), apf_gen_cnt_drop_label(43), "000108000604");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x1, lbl_104);
    apf_gen_add_jne(gen.get(), 0x2, apf_gen_cnt_drop_label(44));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 28);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_drop_label(37));
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(19), "ffffffffffff");

    apf_gen_define_label(gen.get(), lbl_104);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), apf_gen_cnt_drop_label(25), "c0a801ec");
    apf_gen_add_cnt_and_pass(gen.get(), 10);

    apf_gen_define_label(gen.get(), lbl_122);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 12);
    apf_gen_add_jne(gen.get(), 0x800, lbl_249);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x11, lbl_165);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jset(gen.get(), 0x1fff, lbl_165);
    apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16);
    apf_gen_add_jne(gen.get(), 0x44, lbl_165);
    apf_gen_add_li(gen.get(), APF_REG_R0, 50);
    apf_gen_add_add_reg(gen.get(), APF_REG_R0);
    AddJbsneHex(gen.get(), lbl_165, "7e9046bc7008");
    apf_gen_add_cnt_and_pass(gen.get(), 11);

    apf_gen_define_label(gen.get(), lbl_165);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 30);
    apf_gen_add_and(gen.get(), APF_REG_R0, 240);
    apf_gen_add_jeq(gen.get(), 0xe0, apf_gen_cnt_drop_label(29));
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 30);
    apf_gen_add_jeq(gen.get(), 0xffffffffu, apf_gen_cnt_drop_label(27));
    apf_gen_add_jeq(gen.get(), 0xc0a801ffu, apf_gen_cnt_drop_label(28));
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 23);
    apf_gen_add_jne(gen.get(), 0x6, lbl_225);
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jset(gen.get(), 0x1fff, lbl_225);
    apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE);
    apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16);
    apf_gen_add_jne(gen.get(), 0x7, lbl_225);
    apf_gen_add_cnt_and_drop(gen.get(), 42);

    apf_gen_define_label(gen.get(), lbl_225);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(14), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 26);
    apf_gen_add_cnt_and_pass(gen.get(), 12);

    apf_gen_define_label(gen.get(), lbl_249);
    apf_gen_add_jeq(gen.get(), 0x86dd, lbl_273);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), apf_gen_cnt_pass_label(20), "ffffffffffff");
    apf_gen_add_cnt_and_drop(gen.get(), 22);

    apf_gen_define_label(gen.get(), lbl_273);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 20);
    apf_gen_add_jeq(gen.get(), 0x0, apf_gen_cnt_pass_label(14));
    apf_gen_add_jeq(gen.get(), 0x3a, lbl_297);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 38);
    apf_gen_add_jeq(gen.get(), 0xff, apf_gen_cnt_drop_label(34));
    apf_gen_add_cnt_and_pass(gen.get(), 16);

    apf_gen_define_label(gen.get(), lbl_297);
    apf_gen_add_ldb(gen.get(), APF_REG_R0, 54);
    apf_gen_add_jeq(gen.get(), 0x85, apf_gen_cnt_drop_label(30));
    apf_gen_add_jne(gen.get(), 0x88, lbl_333);
    apf_gen_add_li(gen.get(), APF_REG_R0, 38);
    AddJbsneHex(gen.get(), lbl_333, "ff0200000000000000000000000000");
    apf_gen_add_cnt_and_drop(gen.get(), 31);

    apf_gen_define_label(gen.get(), lbl_333);
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE);
    apf_gen_add_jne(gen.get(), 0x96, lbl_574);
    apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_FILTER_AGE);
    apf_gen_add_jgt(gen.get(), 0x48e, lbl_574);
    apf_gen_add_li(gen.get(), APF_REG_R0, 0);
    AddJbsneHex(gen.get(), lbl_574, "7e9046bc700828c68e23672c86dd60");
    apf_gen_add_li(gen.get(), APF_REG_R0, 18);
    AddJbsneHex(gen.get(), lbl_574, "00603afffe800000000000002ac68efffe23672c");
    apf_gen_add_li(gen.get(), APF_REG_R0, 54);
    AddJbsneHex(gen.get(), lbl_574, "8600");
    apf_gen_add_li(gen.get(), APF_REG_R0, 58);
    AddJbsneHex(gen.get(), lbl_574, "40c0");
    apf_gen_add_ldh(gen.get(), APF_REG_R0, 60);
    apf_gen_add_jeq(gen.get(), 0x0, lbl_574);
    apf_gen_add_jlt(gen.get(), 0xb4, lbl_421);
    apf_gen_add_jlt(gen.get(), 0x91e, lbl_574);
    apf_gen_add_jgt(gen.get(), 0x1b58, lbl_574);

    apf_gen_define_label(gen.get(), lbl_421);
    apf_gen_add_li(gen.get(), APF_REG_R0, 62);
    AddJbsneHex(gen.get(), lbl_574,
                "0000000000000000010128c68e23672c05010000000005dc030440c0");
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 90);
    apf_gen_add_jeq(gen.get(), 0x0, lbl_574);
    apf_gen_add_jlt(gen.get(), 0xb4, lbl_480);
    apf_gen_add_jlt(gen.get(), 0x55555555u, lbl_574);
    apf_gen_add_jgt(gen.get(), 0xffffffffu, lbl_574);

    apf_gen_define_label(gen.get(), lbl_480);
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 94);
    apf_gen_add_jlt(gen.get(), 0x55555555u, lbl_574);
    apf_gen_add_jgt(gen.get(), 0xffffffffu, lbl_574);
    apf_gen_add_li(gen.get(), APF_REG_R0, 98);
    AddJbsneHex(gen.get(), lbl_574, "000000002401fa000480f000000000000000000019030000");
    apf_gen_add_ldw(gen.get(), APF_REG_R0, 122);
    apf_gen_add_jeq(gen.get(), 0x0, lbl_574);
    apf_gen_add_jlt(gen.get(), 0x78, lbl_547);
    apf_gen_add_jlt(gen.get(), 0x91e, lbl_574);
    apf_gen_add_jgt(gen.get(), 0x1b58, lbl_574);

    apf_gen_define_label(gen.get(), lbl_547);
    apf_gen_add_li(gen.get(), APF_REG_R0, 126);
    AddJbsneHex(gen.get(), lbl_574, "2401fa000480f00000000000000000010701");
    apf_gen_add_cnt_and_drop(gen.get(), 23);

    apf_gen_define_label(gen.get(), lbl_574);
    apf_gen_add_cnt_and_pass(gen.get(), 15);

    size_t len = 0;
    auto buf = GenerateProgram(gen.get(), &len);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    EXPECT_EQ(
        DisassembleProgram(buf.get(), len),
        (std::vector<std::string>{
            "0: data        0,",
            "3: debugbuf    size=3392",
            "7: lddw        r0, counter=7",
            "9: add         r0, 1",
            "11: stdw        counter=7, r0",
            "13: ldh         r0, [12]",
            "15: jlt         r0, 0x600, cnt_and_drop[cnt=35]",
            "20: jeq         r0, 0x88a2, cnt_and_drop[cnt=36]",
            "25: jeq         r0, 0x88a4, cnt_and_drop[cnt=36]",
            "30: jeq         r0, 0x88b8, cnt_and_drop[cnt=36]",
            "35: jeq         r0, 0x88cd, cnt_and_drop[cnt=36]",
            "40: jeq         r0, 0x88e1, cnt_and_drop[cnt=36]",
            "45: jeq         r0, 0x88e3, cnt_and_drop[cnt=36]",
            "50: jne         r0, 0x806, 110",
            "55: li          r0, 14",
            "57: jbsne       r0, (6), cnt_and_drop[cnt=43], 000108000604",
            "68: ldh         r0, [20]",
            "70: jeq         r0, 0x1, 97",
            "73: jne         r0, 0x2, cnt_and_drop[cnt=44]",
            "78: ldw         r0, [28]",
            "80: jeq         r0, 0x0, cnt_and_drop[cnt=37]",
            "85: li          r0, 0",
            "86: jbsne       r0, (6), cnt_and_pass[cnt=19], ffffffffffff",
            "97: li          r0, 38",
            "99: jbsne       r0, (4), cnt_and_drop[cnt=25], c0a801ec",
            "108: pass        counter=10",
            "110: ldh         r0, [12]",
            "112: jne         r0, 0x800, 217",
            "117: ldb         r0, [23]",
            "119: jne         r0, 0x11, 150",
            "122: ldh         r0, [20]",
            "124: jset        r0, 0x1fff, 150",
            "129: ldm         r1, m[13]",
            "131: ldhx        r0, [r1+16]",
            "133: jne         r0, 0x44, 150",
            "136: li          r0, 50",
            "138: add         r0, r1",
            "139: jbsne       r0, (6), 150, 7e9046bc7008",
            "148: pass        counter=11",
            "150: ldb         r0, [30]",
            "152: and         r0, 0xf0",
            "155: jeq         r0, 0xe0, cnt_and_drop[cnt=29]",
            "160: ldw         r0, [30]",
            "162: jeq         r0, 0xffffffff, cnt_and_drop[cnt=27]",
            "171: jeq         r0, 0xc0a801ff, cnt_and_drop[cnt=28]",
            "180: ldb         r0, [23]",
            "182: jne         r0, 0x6, 201",
            "185: ldh         r0, [20]",
            "187: jset        r0, 0x1fff, 201",
            "192: ldm         r1, m[13]",
            "194: ldhx        r0, [r1+16]",
            "196: jne         r0, 0x7, 201",
            "199: drop        counter=42",
            "201: li          r0, 0",
            "202: jbsne       r0, (6), cnt_and_pass[cnt=14], ffffffffffff",
            "213: drop        counter=26",
            "215: pass        counter=12",
            "217: jeq         r0, 0x86dd, 236",
            "222: li          r0, 0",
            "223: jbsne       r0, (6), cnt_and_pass[cnt=20], ffffffffffff",
            "234: drop        counter=22",
            "236: ldb         r0, [20]",
            "238: jeq         r0, 0x0, cnt_and_pass[cnt=14]",
            "243: jeq         r0, 0x3a, 255",
            "246: ldb         r0, [38]",
            "248: jeq         r0, 0xff, cnt_and_drop[cnt=34]",
            "253: pass        counter=16",
            "255: ldb         r0, [54]",
            "257: jeq         r0, 0x85, cnt_and_drop[cnt=30]",
            "262: jne         r0, 0x88, 287",
            "265: li          r0, 38",
            "267: jbsne       r0, (15), 287, ff0200000000000000000000000000",
            "285: drop        counter=31",
            "287: ldm         r0, m[14]",
            "289: jne         r0, 0x96, 526",
            "292: ldm         r0, m[15]",
            "294: jgt         r0, 0x48e, 526",
            "299: li          r0, 0",
            "300: jbsne       r0, (15), 526, 7e9046bc700828c68e23672c86dd60",
            "318: li          r0, 18",
            "320: jbsne       r0, (20), 526, 00603afffe800000000000002ac68efffe23672c",
            "343: li          r0, 54",
            "345: jbsne       r0, (2), 526, 8600",
            "350: li          r0, 58",
            "352: jbsne       r0, (2), 526, 40c0",
            "357: ldh         r0, [60]",
            "359: jeq         r0, 0x0, 526",
            "362: jlt         r0, 0xb4, 375",
            "365: jlt         r0, 0x91e, 526",
            "370: jgt         r0, 0x1b58, 526",
            "375: li          r0, 62",
            ("377: jbsne       r0, (28), 526, "
             "0000000000000000010128c68e23672c05010000000005dc030440c0"),
            "408: ldw         r0, [90]",
            "410: jeq         r0, 0x0, 526",
            "413: jlt         r0, 0xb4, 434",
            "416: jlt         r0, 0x55555555, 526",
            "425: jgt         r0, 0xffffffff, 526",
            "434: ldw         r0, [94]",
            "436: jlt         r0, 0x55555555, 526",
            "445: jgt         r0, 0xffffffff, 526",
            "454: li          r0, 98",
            "456: jbsne       r0, (24), 526, 000000002401fa000480f000000000000000000019030000",
            "483: ldw         r0, [122]",
            "485: jeq         r0, 0x0, 526",
            "488: jlt         r0, 0x78, 501",
            "491: jlt         r0, 0x91e, 526",
            "496: jgt         r0, 0x1b58, 526",
            "501: li          r0, 126",
            "503: jbsne       r0, (18), 526, 2401fa000480f00000000000000000010701",
            "524: drop        counter=23",
            "526: pass        counter=15",
        }));
}

TEST(ApfGeneratorTest, testBoundaryWidthsAndStickyErrorLatching) {
    // 1. Signed vs. unsigned boundary immediate widths and shared branch field width
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_gen_add_li(gen.get(), APF_REG_R0, -128);    // 1-byte signed (2 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, -129);    // 2-byte signed (3 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, 127);     // 1-byte signed (2 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, 128);     // 2-byte signed (3 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, -32768);  // 2-byte signed (3 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, -32769);  // 4-byte signed (5 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, 32767);   // 2-byte signed (3 bytes total)
        apf_gen_add_li(gen.get(), APF_REG_R0, 32768);   // 4-byte signed (5 bytes total)
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 255);    // 1-byte unsigned (2 bytes total)
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 256);    // 2-byte unsigned (3 bytes total)
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 65535);  // 2-byte unsigned (3 bytes total)
        apf_gen_add_ldb(gen.get(), APF_REG_R0, 65536);  // 4-byte unsigned (5 bytes total)
        apf_gen_add_mul(gen.get(), APF_REG_R0, 0);      // 1-byte non-zero-imm (2 bytes total)
        apf_gen_add_div(gen.get(), APF_REG_R0, 2);      // 1-byte non-zero-imm (2 bytes total)
        apf_gen_add_or(gen.get(), APF_REG_R0, 0x100);   // 2-byte unsigned (3 bytes total)
        // Shared branch width: target=cnt_pass(128) (2 bytes), imm=1 -> field_len=2 (5 bytes)
        apf_gen_add_jeq(gen.get(), 1, apf_gen_cnt_pass_label(128));
        // Shared branch width: target=DROP (1 byte), imm=0x12345678 -> field_len=4 (9 bytes)
        apf_gen_add_jne(gen.get(), 0x12345678, APF_LABEL_DROP);
        // 2-byte unconditional jump target
        apf_gen_add_jmp(gen.get(), apf_gen_cnt_pass_label(1000));

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        EXPECT_EQ(len, 70u);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
        EXPECT_EQ(
            DisassembleProgram(buf.get(), len),
            (std::vector<std::string>{
                "0: data        0,",
                "3: debugbuf    size=26",
                "7: li          r0, -128",
                "9: li          r0, -129",
                "12: li          r0, 127",
                "14: li          r0, 128",
                "17: li          r0, -32768",
                "20: li          r0, -32769",
                "25: li          r0, 32767",
                "28: li          r0, 32768",
                "33: ldb         r0, [255]",
                "35: ldb         r0, [256]",
                "38: ldb         r0, [65535]",
                "41: ldb         r0, [65536]",
                "46: mul         r0, 0",
                "48: div         r0, 2",
                "50: or          r0, 0x100",
                "53: jeq         r0, 0x1, cnt_and_pass[cnt=128]",
                "58: jne         r0, 0x12345678, DROP",
                "67: jmp         cnt_and_pass[cnt=1000]",
            }));
    }

    // 2. 4-byte branch target (> 65535 bytes forward jump)
    {
        auto gen = AllocGen(APF_VERSION_61, 131072);
        ASSERT_NE(gen, nullptr);
        const std::vector<uint8_t> chunk(2047, 0x11);
        apf_gen_add_jmp(gen.get(), APF_LABEL_PASS);
        for (int i = 0; i < 33; i++) {
            apf_gen_add_jbsne(gen.get(), APF_LABEL_DROP, chunk.data(), 2047);
        }
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        // Leading jmp (at offset 7 after prologue) must use 4-byte target encoding (size_field = 3)
        EXPECT_EQ(buf.get()[7], (14u << 3) | (3u << 1) | 0u);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));
    }

    // 3. Sticky error latching and NULL pointer argument guards
    {
        size_t len = 123;
        EXPECT_EQ(apf_gen_generate(nullptr, nullptr, 0, &len), -1);
        EXPECT_EQ(len, 0u);
        EXPECT_EQ(apf_gen_add_pass(nullptr), -1);
        EXPECT_EQ(apf_gen_get_insn_count(nullptr), 0u);
        EXPECT_EQ(apf_gen_get_program_len(nullptr), 0u);
        size_t err_idx = 42;
        EXPECT_EQ(apf_gen_get_error(nullptr, &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 0u);

        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_get_error(gen.get(), &err_idx), APF_GEN_OK);
        EXPECT_EQ(apf_gen_add_pass(gen.get()), 0);
        // Trigger a single invalid instruction call (divide by zero) at user instruction index 1
        EXPECT_EQ(apf_gen_add_div(gen.get(), APF_REG_R0, 0), -1);
        // Subsequent valid instruction calls still succeed, but apf_gen_generate() fails
        // because the generator's error state is sticky.
        EXPECT_EQ(apf_gen_add_pass(gen.get()), 0);
        EXPECT_EQ(GenerateProgram(gen.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_get_error(gen.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 1u);
    }

    // 4. 4-byte backward jump encoding (32-bit unsigned wraparound)
    {
        auto gen = AllocGen();
        ASSERT_NE(gen, nullptr);
        apf_label lbl = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl.id, APF_LABEL_INVALID.id);
        apf_gen_define_label(gen.get(), lbl);
        apf_gen_add_pass(gen.get());
        apf_gen_add_jmp(gen.get(), lbl);
        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 13u);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4059",
                      "7: pass",
                      "8: jmp         7",
                  }));
    }
}

TEST(ApfGeneratorTest, testRamModelErrorReportingAndCallerBuffer) {
    // 1. RAM size validation at allocation: ram_len >= 1024, ram_len % 4 == 0, ram_len < 2 GiB
    EXPECT_EQ(AllocGen(APF_VERSION_61, 0), nullptr);
    EXPECT_EQ(AllocGen(APF_VERSION_61, 512), nullptr);
    EXPECT_EQ(AllocGen(APF_VERSION_61, 1020), nullptr);
    EXPECT_EQ(AllocGen(APF_VERSION_61, 1025), nullptr);
    EXPECT_EQ(AllocGen(APF_VERSION_61, 1026), nullptr);
    EXPECT_EQ(AllocGen(APF_VERSION_61, 0x80000000u), nullptr);

    // 2. Counter beyond RAM (4 * 300 = 1200 > 1024)
    {
        auto gen = AllocGen(APF_VERSION_61, 1024);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_jmp(gen.get(), apf_gen_cnt_drop_label(300)), 0);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(gen.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_get_error(gen.get(), nullptr), APF_GEN_ERR_RAM_OVERFLOW);
    }

    // 3. Counter inside program (710-byte program + 4 * 100 = 1110 > 1024)
    {
        auto gen = AllocGen(APF_VERSION_61, 1024);
        ASSERT_NE(gen, nullptr);
        const std::vector<uint8_t> payload(696, 0xAA);
        EXPECT_EQ(apf_gen_add_jbsne(gen.get(), APF_LABEL_PASS, payload.data(),
                                    static_cast<uint16_t>(payload.size())),
                  0);
        EXPECT_EQ(apf_gen_add_cnt_and_drop(gen.get(), 100), 0);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(gen.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_get_error(gen.get(), nullptr), APF_GEN_ERR_RAM_OVERFLOW);
    }

    // 4. Program colliding with 6 system counters (program_len + 24 > 1024)
    {
        auto gen = AllocGen(APF_VERSION_61, 1024);
        ASSERT_NE(gen, nullptr);
        const std::vector<uint8_t> payload(995, 0xBB);
        EXPECT_EQ(apf_gen_add_jbsne(gen.get(), APF_LABEL_PASS, payload.data(),
                                    static_cast<uint16_t>(payload.size())),
                  0);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(gen.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_get_error(gen.get(), nullptr), APF_GEN_ERR_RAM_OVERFLOW);
    }

    // 5. Caller buffer too small (recoverable retry) and forbidding mutations after generate()
    {
        auto gen = AllocGen(APF_VERSION_61, 1024);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_pass(gen.get()), 0);
        size_t out_len = 0;
        EXPECT_EQ(apf_gen_generate(gen.get(), nullptr, 0, &out_len), 0);
        EXPECT_EQ(out_len, 8u);
        uint8_t out_buf[8];
        EXPECT_EQ(apf_gen_generate(gen.get(), out_buf, sizeof(out_buf), &out_len), 0);
        EXPECT_EQ(out_len, 8u);

        // Adding instructions or labels after the program has been written is forbidden
        EXPECT_EQ(apf_gen_add_div(gen.get(), APF_REG_R0, 0), -1);
        EXPECT_EQ(apf_gen_add_drop(gen.get()), -1);
        EXPECT_EQ(apf_gen_alloc_label(gen.get()).id, APF_LABEL_INVALID.id);
        EXPECT_EQ(apf_gen_get_error(gen.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);

        auto gen2 = AllocGen(APF_VERSION_61, 1024);
        ASSERT_NE(gen2, nullptr);
        const uint8_t data[4] = {0x11, 0x22, 0x33, 0x44};
        EXPECT_EQ(apf_gen_set_data(gen2.get(), data, sizeof(data)), 0);
        EXPECT_EQ(apf_gen_add_pass(gen2.get()), 0);
        uint8_t small_buf[4];
        size_t len2 = 0;
        EXPECT_EQ(apf_gen_generate(gen2.get(), small_buf, sizeof(small_buf), &len2), -1);
        EXPECT_EQ(len2, 12u);
        EXPECT_EQ(apf_gen_get_error(gen2.get(), nullptr), APF_GEN_OK);

        std::vector<uint8_t> retry_buf(len2);
        EXPECT_EQ(apf_gen_generate(gen2.get(), retry_buf.data(), retry_buf.size(), &len2), 0);
        EXPECT_EQ(len2, 12u);
        EXPECT_EQ(DisassembleProgram(retry_buf.data(), len2),
                  (std::vector<std::string>{
                      "0: data        4, 11223344",
                      "7: debugbuf    size=988",
                      "11: pass",
                  }));
    }
}

TEST(ApfGeneratorTest, testJtlvMatch) {
    constexpr uint8_t kCfgNan = APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE;
    constexpr uint8_t kCfgIcmpv6Nd =
        APF_TLV_CONFIG_INCLUDES_HDR | (3u << APF_TLV_CONFIG_UNIT_SHIFT_POS);
    constexpr uint8_t kCfgAllValid = APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE |
                                     (APF_TLV_CONFIG_UNIT_SHIFT_MASK
                                      << APF_TLV_CONFIG_UNIT_SHIFT_POS) |
                                     APF_TLV_CONFIG_INCLUDES_HDR;
    static_assert(kCfgNan == 0x06u);
    static_assert(kCfgIcmpv6Nd == 0x38u);
    static_assert(kCfgAllValid == 0x3Eu);

    // 1. jtlvne/jtlveq with common configs, boundary types, special targets, and forward label
    {
        auto gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_found = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_found.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_add_jtlvne(gen.get(), APF_LABEL_DROP, 0x00, 0xdd), 0);
        EXPECT_EQ(apf_gen_add_jtlveq(gen.get(), lbl_found, kCfgNan, 0x03), 0);
        EXPECT_EQ(apf_gen_add_jtlvne(gen.get(), APF_LABEL_PASS, kCfgIcmpv6Nd, 0x19), 0);
        EXPECT_EQ(apf_gen_add_jtlveq(gen.get(), apf_gen_cnt_pass_label(7), APF_TLV_CONFIG_LEN_2B,
                                     0x00),
                  0);
        EXPECT_EQ(apf_gen_add_jtlvne(gen.get(), apf_gen_cnt_drop_label(8), kCfgAllValid, 0xff), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_found), 0);
        EXPECT_EQ(apf_gen_add_pass(gen.get()), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 33u);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));

        // Verify exact raw 5-byte encoding of first jtlvne (at offset 7) and jtlveq (at offset 12)
        // offset 7: [EXT(21)<<3 | lf(1)<<1 | R=0]=0xAA, ext=61(0x3D), jump_offs=22(34-12), 0x00, 0xdd
        EXPECT_EQ(buf.get()[7], 0xAAu);
        EXPECT_EQ(buf.get()[8], 0x3Du);
        EXPECT_EQ(buf.get()[9], 22u);
        EXPECT_EQ(buf.get()[10], 0x00u);
        EXPECT_EQ(buf.get()[11], 0xDDu);
        // offset 12: [EXT(21)<<3 | lf(1)<<1 | R=1]=0xAB, ext=61(0x3D), jump_offs=15(32-17), 0x06, 0x03
        EXPECT_EQ(buf.get()[12], 0xABu);
        EXPECT_EQ(buf.get()[13], 0x3Du);
        EXPECT_EQ(buf.get()[14], 15u);
        EXPECT_EQ(buf.get()[15], 0x06u);
        EXPECT_EQ(buf.get()[16], 0x03u);

        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4031",
                      "7: jtlvne      r0, r1, DROP, config=0x00, type=0xdd",
                      "12: jtlveq      r0, r1, 32, config=0x06, type=0x03",
                      "17: jtlvne      r0, r1, PASS, config=0x38, type=0x19",
                      "22: jtlveq      r0, r1, cnt_and_pass[cnt=7], config=0x02, type=0x00",
                      "27: jtlvne      r0, r1, cnt_and_drop[cnt=8], config=0x3e, type=0xff",
                      "32: pass",
                  }));
    }

    // 2. TLV walk loop with 1-byte forward exit and 4-byte backward jump
    {
        auto gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_loop = apf_gen_alloc_label(gen.get());
        const apf_label lbl_done = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_loop.id, APF_LABEL_INVALID.id);
        ASSERT_NE(lbl_done.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 30), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_loop), 0);
        EXPECT_EQ(apf_gen_add_jtlvne(gen.get(), lbl_done, kCfgNan, 0x03), 0);
        EXPECT_EQ(apf_gen_add_add_reg(gen.get(), APF_REG_R0), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        EXPECT_EQ(apf_gen_add_jtlveq(gen.get(), lbl_loop, kCfgNan, 0x03), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_done), 0);
        EXPECT_EQ(apf_gen_add_drop(gen.get()), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 31u);
        // Backward jtlveq at offset 19 must be 11 bytes (4B ext + 4B target):
        // header = (21<<3)|(3<<1)|1 = 0xAF, target = 11 - 30 = -19 = 0xFFFFFFED
        EXPECT_EQ(buf.get()[19], 0xAFu);
        EXPECT_EQ(buf.get()[20], 0x00u);
        EXPECT_EQ(buf.get()[21], 0x00u);
        EXPECT_EQ(buf.get()[22], 0x00u);
        EXPECT_EQ(buf.get()[23], 0x3Du);
        EXPECT_EQ(buf.get()[24], 0xFFu);
        EXPECT_EQ(buf.get()[25], 0xFFu);
        EXPECT_EQ(buf.get()[26], 0xFFu);
        EXPECT_EQ(buf.get()[27], 0xEDu);
        EXPECT_EQ(buf.get()[28], 0x06u);
        EXPECT_EQ(buf.get()[29], 0x03u);

        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4041",
                      "7: li          r0, 30",
                      "9: ldm         r1, m[14]",
                      "11: jtlvne      r0, r1, 30, config=0x06, type=0x03",
                      "16: add         r0, r1",
                      "17: ldm         r1, m[14]",
                      "19: jtlveq      r0, r1, 11, config=0x06, type=0x03",
                      "30: drop",
                  }));
    }

    // 3. 0-distance jump (keeps len_field=1), 2-byte forward jump (7B), and 4-byte forward jump (11B)
    {
        // 0-distance jump to PASS must keep len_field = 1 (EXT_OPCODE cannot shrink to len_field = 0)
        auto gen0 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen0, nullptr);
        EXPECT_EQ(apf_gen_add_jtlvne(gen0.get(), APF_LABEL_PASS, kCfgNan, 0x03), 0);
        size_t len0 = 0;
        auto buf0 = GenerateProgram(gen0.get(), &len0);
        ASSERT_NE(buf0, nullptr);
        ASSERT_EQ(len0, 12u);
        const uint8_t expected0[] = {0xAA, 0x3D, 0x00, kCfgNan, 0x03};
        EXPECT_EQ(memcmp(buf0.get() + 7, expected0, sizeof(expected0)), 0);
        EXPECT_EQ(DisassembleProgram(buf0.get(), len0),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4060",
                      "7: jtlvne      r0, r1, PASS, config=0x06, type=0x03",
                  }));

        auto gen2 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen2, nullptr);
        const std::vector<uint8_t> pad300(300, 0x22);
        EXPECT_EQ(apf_gen_add_jtlvne(gen2.get(), APF_LABEL_PASS, kCfgNan, 0x03), 0);
        EXPECT_EQ(apf_gen_add_jbsne(gen2.get(), APF_LABEL_DROP, pad300.data(),
                                    static_cast<uint16_t>(pad300.size())),
                  0);
        size_t len2 = 0;
        auto buf2 = GenerateProgram(gen2.get(), &len2);
        ASSERT_NE(buf2, nullptr);
        ASSERT_GE(len2, 14u);
        // Leading jtlvne at offset 7 uses len_field=2 (0xAC), 2B ext (00 3d), 2B target
        EXPECT_EQ(buf2.get()[7], 0xACu);
        EXPECT_EQ(buf2.get()[8], 0x00u);
        EXPECT_EQ(buf2.get()[9], 0x3Du);
        EXPECT_EQ(buf2.get()[12], 0x06u);
        EXPECT_EQ(buf2.get()[13], 0x03u);
        const std::vector<std::string> disas2 = DisassembleProgram(buf2.get(), len2);
        ASSERT_GE(disas2.size(), 3u);
        EXPECT_EQ(disas2[2], "7: jtlvne      r0, r1, PASS, config=0x06, type=0x03");

        auto gen4 = AllocGen(kApfVersionNextNan, 131072);
        ASSERT_NE(gen4, nullptr);
        const std::vector<uint8_t> chunk(2047, 0x11);
        EXPECT_EQ(apf_gen_add_jtlveq(gen4.get(), APF_LABEL_PASS, kCfgNan, 0x03), 0);
        for (int i = 0; i < 33; i++) {
            EXPECT_EQ(apf_gen_add_jbsne(gen4.get(), APF_LABEL_DROP, chunk.data(), 2047), 0);
        }
        size_t len4 = 0;
        auto buf4 = GenerateProgram(gen4.get(), &len4);
        ASSERT_NE(buf4, nullptr);
        ASSERT_GE(len4, 18u);
        // Leading jtlveq at offset 7 uses len_field=3 (0xAF), 4B ext (00 00 00 3d), 4B target
        EXPECT_EQ(buf4.get()[7], 0xAFu);
        EXPECT_EQ(buf4.get()[8], 0x00u);
        EXPECT_EQ(buf4.get()[9], 0x00u);
        EXPECT_EQ(buf4.get()[10], 0x00u);
        EXPECT_EQ(buf4.get()[11], 0x3Du);
        EXPECT_EQ(buf4.get()[16], 0x06u);
        EXPECT_EQ(buf4.get()[17], 0x03u);
        const std::vector<std::string> disas4 = DisassembleProgram(buf4.get(), len4);
        ASSERT_GE(disas4.size(), 3u);
        EXPECT_EQ(disas4[2], "7: jtlveq      r0, r1, PASS, config=0x06, type=0x03");
    }

    // 4. Version guard: APFv6.1 (6100) must reject jtlvne and jtlveq
    {
        auto gen_v61 = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_v61, nullptr);
        EXPECT_EQ(apf_gen_add_pass(gen_v61.get()), 0);
        EXPECT_EQ(apf_gen_add_jtlvne(gen_v61.get(), APF_LABEL_DROP, kCfgNan, 0x03), -1);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(gen_v61.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 1u);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(gen_v61.get(), &len), nullptr);

        auto gen_v61_eq = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_v61_eq, nullptr);
        EXPECT_EQ(apf_gen_add_jtlveq(gen_v61_eq.get(), APF_LABEL_PASS, 0x00, 0xdd), -1);
        EXPECT_EQ(apf_gen_get_error(gen_v61_eq.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 0u);
    }

    // 5. Invalid config bits, LE without L2B, invalid labels, NULL gen, sticky error latching
    {
        EXPECT_EQ(apf_gen_add_jtlvne(nullptr, APF_LABEL_DROP, kCfgNan, 0x03), -1);
        EXPECT_EQ(apf_gen_add_jtlveq(nullptr, APF_LABEL_PASS, kCfgNan, 0x03), -1);

        const uint8_t bad_configs[] = {
            0x01,  // reserved bit 0
            0x40,  // reserved bit 6
            0x80,  // reserved bit 7
            0xC1,  // all reserved bits
            0x46,  // reserved bit 6 with valid L2B|LE
            0x04,  // LE without L2B
            0x0C,  // LE without L2B + unit shift
            0x24,  // LE without L2B + includes hdr
            0x3C,  // LE without L2B + includes hdr + max unit shift
            0xFF,  // all bits set
        };
        for (const uint8_t cfg : bad_configs) {
            auto g = AllocGen(kApfVersionNextNan);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_jtlvne(g.get(), APF_LABEL_DROP, cfg, 0x03), -1)
                << "config=0x" << std::hex << static_cast<unsigned>(cfg);
            EXPECT_EQ(apf_gen_add_jtlveq(g.get(), APF_LABEL_PASS, cfg, 0x03), -1)
                << "config=0x" << std::hex << static_cast<unsigned>(cfg);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 0u);
        }

        // Invalid labels (including raw out-of-range counter/user IDs) & sticky error latching
        auto g = AllocGen(kApfVersionNextNan);
        ASSERT_NE(g, nullptr);
        EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
        EXPECT_EQ(apf_gen_add_jtlveq(g.get(), APF_LABEL_INVALID, kCfgNan, 0x03), -1);
        EXPECT_EQ(apf_gen_add_jtlvne(g.get(), apf_label{12}, kCfgNan, 0x03), -1);
        EXPECT_EQ(apf_gen_add_jtlvne(g.get(), apf_label{-100}, kCfgNan, 0x03), -1);
        EXPECT_EQ(apf_gen_add_jtlveq(g.get(), APF_LABEL_PASS, kCfgNan, 0x03), 0);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 1u);
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(g.get(), &len), nullptr);
    }

    // 6. ALREADY_GENERATED takes precedence over invalid config or unsupported version
    {
        auto g = AllocGen(APF_VERSION_61);
        ASSERT_NE(g, nullptr);
        EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
        size_t len = 0;
        ASSERT_NE(GenerateProgram(g.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_add_jtlvne(g.get(), APF_LABEL_DROP, 0xFF, 0x03), -1);
        EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
    }
}

TEST(ApfGeneratorTest, testJnansdaMatch) {
    const uint8_t kSrv1[6] = {0x68, 0x53, 0x1C, 0x27, 0x7D, 0xCF};
    const uint8_t kSrv2[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    const uint8_t kNmi1[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t kNmi2[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const uint8_t kUnusedNmi[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};

    static_assert(APF_SDA_CONFIG_ROLE_PUBLISH == 0x00u);
    static_assert(APF_SDA_CONFIG_ROLE_SUBSCRIBE == 0x01u);
    static_assert(APF_SDA_CONFIG_SOLICITED == 0x04u);
    static_assert(APF_SDA_CONFIG_SRF_ENABLE == 0x08u);

    // 1. jnansdaeq/jnansdane role/solicited/SRF combos, NMI dedup, SRF-off ignores local_nmi
    {
        auto gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_pass = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_pass.id, APF_LABEL_INVALID.id);

        // Subscriber + SRF (0x09): places kNmi1 at @0
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen.get(), lbl_pass,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 7, kNmi1),
                  0);
        // Solicited publisher + SRF (0x0C) with same kNmi1: deduplicates to @0
        EXPECT_EQ(apf_gen_add_jnansdane(gen.get(), APF_LABEL_DROP,
                                        APF_SDA_CONFIG_ROLE_PUBLISH | APF_SDA_CONFIG_SOLICITED |
                                            APF_SDA_CONFIG_SRF_ENABLE,
                                        kSrv2, 0, kNmi1),
                  0);
        // Unsolicited publisher + SRF (0x08) with distinct kNmi2: places at @6 (nmi_ptr=3)
        EXPECT_EQ(apf_gen_add_jnansdaeq(gen.get(), apf_gen_cnt_pass_label(7),
                                        APF_SDA_CONFIG_ROLE_PUBLISH | APF_SDA_CONFIG_SRF_ENABLE,
                                        kSrv1, 255, kNmi2),
                  0);
        // SRF disabled with NULL local_nmi: emits nmi_ptr=0 without modifying JMPDATA
        EXPECT_EQ(apf_gen_add_jnansdane(gen.get(), apf_gen_cnt_drop_label(8),
                                        APF_SDA_CONFIG_ROLE_SUBSCRIBE, kSrv1, 1, nullptr),
                  0);
        // SRF disabled with non-NULL local_nmi: ignores kUnusedNmi, emits nmi_ptr=0, no JMPDATA
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_PUBLISH | APF_SDA_CONFIG_SOLICITED, kSrv2, 0,
                      kUnusedNmi),
                  0);
        // Subscriber + SOLICITED bit (0x05, ignored by interpreter per apf_sda.h)
        EXPECT_EQ(apf_gen_add_jnansdane(
                      gen.get(), lbl_pass,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SOLICITED, kSrv1, 0, nullptr),
                  0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_pass), 0);
        EXPECT_EQ(apf_gen_add_pass(gen.get()), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        // 3B JMPDATA header + 12B data (kNmi1+kNmi2) + 4B debugbuf + 6*12B jnansda + 1B pass = 92B
        ASSERT_EQ(len, 92u);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));

        // Verify exact raw 12-byte encoding of first jnansdaeq at offset 19 (target 91 -> offs 60)
        EXPECT_EQ(buf.get()[19], 0xABu);
        EXPECT_EQ(buf.get()[20], 0x3Eu);
        EXPECT_EQ(buf.get()[21], 60u);
        EXPECT_EQ(buf.get()[22], 0x09u);
        EXPECT_EQ(memcmp(buf.get() + 23, kSrv1, 6), 0);
        EXPECT_EQ(buf.get()[29], 7u);
        EXPECT_EQ(buf.get()[30], 0u);  // nmi_ptr=0 -> @0

        EXPECT_EQ(
            DisassembleProgram(buf.get(), len),
            (std::vector<std::string>{
                "0: data        12, 02112233445502aabbccddee",
                "15: debugbuf    size=3972",
                ("19: jnansdaeq   r0, r1, 91, config=0x09, srv_id=68531c277dcf, "
                 "inst=7, nmi=@0[021122334455]"),
                ("31: jnansdane   r0, r1, DROP, config=0x0c, srv_id=aabbccddeeff, "
                 "inst=0, nmi=@0[021122334455]"),
                ("43: jnansdaeq   r0, r1, cnt_and_pass[cnt=7], config=0x08, srv_id=68531c277dcf, "
                 "inst=255, nmi=@6[02aabbccddee]"),
                ("55: jnansdane   r0, r1, cnt_and_drop[cnt=8], config=0x01, srv_id=68531c277dcf, "
                 "inst=1, nmi=@0"),
                ("67: jnansdaeq   r0, r1, PASS, config=0x04, srv_id=aabbccddeeff, "
                 "inst=0, nmi=@0"),
                ("79: jnansdane   r0, r1, 91, config=0x05, srv_id=68531c277dcf, "
                 "inst=0, nmi=@0"),
                "91: pass",
            }));
    }

    // 2. Odd-offset JMPDATA padding, exact offset 510 boundary, and DATA_OVERFLOW past 510
    {
        // Odd 5-byte initial data -> 1 zero pad byte -> kNmi1 lands at @6 (nmi_ptr=3)
        auto odd_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(odd_gen, nullptr);
        const uint8_t odd5[5] = {0x01, 0x02, 0x03, 0x04, 0x05};
        ASSERT_EQ(apf_gen_set_data(odd_gen.get(), odd5, sizeof(odd5)), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      odd_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 1, kNmi1),
                  0);
        size_t odd_len = 0;
        auto odd_buf = GenerateProgram(odd_gen.get(), &odd_len);
        ASSERT_NE(odd_buf, nullptr);
        EXPECT_EQ(
            DisassembleProgram(odd_buf.get(), odd_len),
            (std::vector<std::string>{
                "0: data        12, 010203040500021122334455",
                "15: debugbuf    size=4041",
                ("19: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                 "inst=1, nmi=@6[021122334455]"),
            }));

        // Exact max even offset 510 succeeds (nmi_ptr = 255 -> RAM [513..519))
        auto gen510 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen510, nullptr);
        const std::vector<uint8_t> pool510(510, 0xAA);
        ASSERT_EQ(apf_gen_set_data(gen510.get(), pool510.data(), pool510.size()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen510.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 2, kNmi1),
                  0);
        size_t len510 = 0;
        auto buf510 = GenerateProgram(gen510.get(), &len510);
        ASSERT_NE(buf510, nullptr);
        const std::vector<std::string> disas510 = DisassembleProgram(buf510.get(), len510);
        ASSERT_EQ(disas510.size(), 3u);
        EXPECT_EQ(disas510[2],
                  ("523: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                   "inst=2, nmi=@510[021122334455]"));

        // 511-byte pool (next even offset 512 > 510): SRF enabled fails with DATA_OVERFLOW
        auto gen511 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen511, nullptr);
        const std::vector<uint8_t> pool511(511, 0xAA);
        ASSERT_EQ(apf_gen_set_data(gen511.get(), pool511.data(), pool511.size()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen511.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 2, kNmi1),
                  -1);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(gen511.get(), &err_idx), APF_GEN_ERR_DATA_OVERFLOW);
        EXPECT_EQ(err_idx, 0u);
        EXPECT_EQ(apf_gen_get_insn_count(gen511.get()), 0u);
        EXPECT_EQ(apf_gen_get_program_len(gen511.get()), 3u + 511u + 4u);

        // 512-byte pool containing kNmi1 at even offset 2 deduplicates cleanly; SRF disabled works
        auto gen512 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen512, nullptr);
        std::vector<uint8_t> pool512(512, 0xAA);
        memcpy(pool512.data() + 2, kNmi1, sizeof(kNmi1));
        ASSERT_EQ(apf_gen_set_data(gen512.get(), pool512.data(), pool512.size()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen512.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 3, kNmi1),
                  0);
        EXPECT_EQ(apf_gen_add_jnansdane(gen512.get(), APF_LABEL_DROP,
                                        APF_SDA_CONFIG_ROLE_PUBLISH, kSrv2, 0, kNmi2),
                  0);
        size_t len512 = 0;
        auto buf512 = GenerateProgram(gen512.get(), &len512);
        ASSERT_NE(buf512, nullptr);
        const std::vector<std::string> disas512 = DisassembleProgram(buf512.get(), len512);
        ASSERT_EQ(disas512.size(), 4u);
        EXPECT_EQ(disas512[2],
                  ("519: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                   "inst=3, nmi=@2[021122334455]"));
        EXPECT_EQ(disas512[3],
                  ("531: jnansdane   r0, r1, DROP, config=0x00, srv_id=aabbccddeeff, "
                   "inst=0, nmi=@0"));

        // Odd-offset NMI at @1 must NOT deduplicate: appends 1 pad byte and lands at @8
        auto odd_nmi_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(odd_nmi_gen, nullptr);
        std::vector<uint8_t> odd_pool(7, 0xAA);
        memcpy(odd_pool.data() + 1, kNmi1, sizeof(kNmi1));
        ASSERT_EQ(apf_gen_set_data(odd_nmi_gen.get(), odd_pool.data(), odd_pool.size()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      odd_nmi_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 4, kNmi1),
                  0);
        size_t odd_nmi_len = 0;
        auto odd_nmi_buf = GenerateProgram(odd_nmi_gen.get(), &odd_nmi_len);
        ASSERT_NE(odd_nmi_buf, nullptr);
        const auto odd_nmi_disas = DisassembleProgram(odd_nmi_buf.get(), odd_nmi_len);
        ASSERT_EQ(odd_nmi_disas.size(), 3u);
        EXPECT_EQ(odd_nmi_disas[0], "0: data        14, aa02112233445500021122334455");
        EXPECT_EQ(odd_nmi_disas[2],
                  ("21: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                   "inst=4, nmi=@8[021122334455]"));

        // 511-byte pool with NMI only at odd offset @1 must NOT deduplicate -> DATA_OVERFLOW
        auto odd511_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(odd511_gen, nullptr);
        std::vector<uint8_t> odd511_pool(511, 0xAA);
        memcpy(odd511_pool.data() + 1, kNmi1, sizeof(kNmi1));
        ASSERT_EQ(apf_gen_set_data(odd511_gen.get(), odd511_pool.data(), odd511_pool.size()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      odd511_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 4, kNmi1),
                  -1);
        EXPECT_EQ(apf_gen_get_error(odd511_gen.get(), nullptr), APF_GEN_ERR_DATA_OVERFLOW);
        EXPECT_EQ(apf_gen_get_program_len(odd511_gen.get()), 3u + 511u + 4u);

        // Dedup hit at exact max even offset @510 (516B pool) succeeds without growing pool
        auto dedup510_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(dedup510_gen, nullptr);
        std::vector<uint8_t> dedup510_pool(516, 0xAA);
        memcpy(dedup510_pool.data() + 510, kNmi1, sizeof(kNmi1));
        ASSERT_EQ(apf_gen_set_data(dedup510_gen.get(), dedup510_pool.data(), dedup510_pool.size()),
                  0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      dedup510_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 5, kNmi1),
                  0);
        size_t dedup510_len = 0;
        auto dedup510_buf = GenerateProgram(dedup510_gen.get(), &dedup510_len);
        ASSERT_NE(dedup510_buf, nullptr);
        const auto dedup510_disas = DisassembleProgram(dedup510_buf.get(), dedup510_len);
        ASSERT_EQ(dedup510_disas.size(), 3u);
        EXPECT_EQ(dedup510_disas[2],
                  ("523: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                   "inst=5, nmi=@510[021122334455]"));

        // Existing NMI at @512 (518B pool) is beyond max addressable offset 510 -> DATA_OVERFLOW
        auto dedup512_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(dedup512_gen, nullptr);
        std::vector<uint8_t> dedup512_pool(518, 0xAA);
        memcpy(dedup512_pool.data() + 512, kNmi1, sizeof(kNmi1));
        ASSERT_EQ(apf_gen_set_data(dedup512_gen.get(), dedup512_pool.data(), dedup512_pool.size()),
                  0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      dedup512_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 5, kNmi1),
                  -1);
        EXPECT_EQ(apf_gen_get_error(dedup512_gen.get(), nullptr), APF_GEN_ERR_DATA_OVERFLOW);
        EXPECT_EQ(apf_gen_get_program_len(dedup512_gen.get()), 3u + 518u + 4u);
    }

    // 3. Jump widths: 4B backward loop jump, 2B forward (14B), 4B forward (18B)
    {
        auto loop_gen = AllocGen(kApfVersionNextNan);
        ASSERT_NE(loop_gen, nullptr);
        const apf_label lbl_loop = apf_gen_alloc_label(loop_gen.get());
        const apf_label lbl_drop = apf_gen_alloc_label(loop_gen.get());
        ASSERT_NE(lbl_loop.id, APF_LABEL_INVALID.id);
        ASSERT_NE(lbl_drop.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_add_li(loop_gen.get(), APF_REG_R0, 30), 0);
        EXPECT_EQ(apf_gen_add_ldm(loop_gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        EXPECT_EQ(apf_gen_define_label(loop_gen.get(), lbl_loop), 0);
        EXPECT_EQ(apf_gen_add_jtlvne(loop_gen.get(), lbl_drop,
                                     APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE, 0x03),
                  0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      loop_gen.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 7, kNmi1),
                  0);
        EXPECT_EQ(apf_gen_add_add_reg(loop_gen.get(), APF_REG_R0), 0);
        EXPECT_EQ(apf_gen_add_ldm(loop_gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        EXPECT_EQ(apf_gen_add_jnansdane(
                      loop_gen.get(), lbl_loop,
                      APF_SDA_CONFIG_ROLE_PUBLISH | APF_SDA_CONFIG_SOLICITED, kSrv2, 0, nullptr),
                  0);
        EXPECT_EQ(apf_gen_define_label(loop_gen.get(), lbl_drop), 0);
        EXPECT_EQ(apf_gen_add_drop(loop_gen.get()), 0);

        size_t loop_len = 0;
        auto loop_buf = GenerateProgram(loop_gen.get(), &loop_len);
        ASSERT_NE(loop_buf, nullptr);
        // 9B data + 4B debugbuf + 2B li + 2B ldm + 5B jtlvne + 12B jnansdaeq + 1B add + 2B ldm
        // + 18B jnansdane + 1B drop = 56B
        ASSERT_EQ(loop_len, 56u);
        // Backward jnansdane at offset 37: header=0xAE, ext=0x0000003E, target=17-55=-38=0xFFFFFFDA
        EXPECT_EQ(loop_buf.get()[37], 0xAEu);
        EXPECT_EQ(loop_buf.get()[38], 0x00u);
        EXPECT_EQ(loop_buf.get()[39], 0x00u);
        EXPECT_EQ(loop_buf.get()[40], 0x00u);
        EXPECT_EQ(loop_buf.get()[41], 0x3Eu);
        EXPECT_EQ(loop_buf.get()[42], 0xFFu);
        EXPECT_EQ(loop_buf.get()[43], 0xFFu);
        EXPECT_EQ(loop_buf.get()[44], 0xFFu);
        EXPECT_EQ(loop_buf.get()[45], 0xDAu);
        EXPECT_EQ(
            DisassembleProgram(loop_buf.get(), loop_len),
            (std::vector<std::string>{
                "0: data        6, 021122334455",
                "9: debugbuf    size=4016",
                "13: li          r0, 30",
                "15: ldm         r1, m[14]",
                "17: jtlvne      r0, r1, 55, config=0x06, type=0x03",
                ("22: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                 "inst=7, nmi=@0[021122334455]"),
                "34: add         r0, r1",
                "35: ldm         r1, m[14]",
                ("37: jnansdane   r0, r1, 17, config=0x04, srv_id=aabbccddeeff, "
                 "inst=0, nmi=@0"),
                "55: drop",
            }));

        // 2-byte forward jump (14B instruction)
        auto gen2 = AllocGen(kApfVersionNextNan);
        ASSERT_NE(gen2, nullptr);
        const std::vector<uint8_t> pad300(300, 0x22);
        EXPECT_EQ(apf_gen_add_jnansdane(gen2.get(), APF_LABEL_PASS, APF_SDA_CONFIG_ROLE_SUBSCRIBE,
                                        kSrv1, 0, nullptr),
                  0);
        EXPECT_EQ(apf_gen_add_jbsne(gen2.get(), APF_LABEL_DROP, pad300.data(),
                                    static_cast<uint16_t>(pad300.size())),
                  0);
        size_t len2 = 0;
        auto buf2 = GenerateProgram(gen2.get(), &len2);
        ASSERT_NE(buf2, nullptr);
        ASSERT_GE(len2, 10u);
        EXPECT_EQ(buf2.get()[7], 0xACu);
        EXPECT_EQ(buf2.get()[8], 0x00u);
        EXPECT_EQ(buf2.get()[9], 0x3Eu);
        const std::vector<std::string> disas2 = DisassembleProgram(buf2.get(), len2);
        ASSERT_GE(disas2.size(), 3u);
        EXPECT_EQ(disas2[2],
                  "7: jnansdane   r0, r1, PASS, config=0x01, srv_id=68531c277dcf, inst=0, nmi=@0");

        // 4-byte forward jump (18B instruction)
        auto gen4 = AllocGen(kApfVersionNextNan, 131072);
        ASSERT_NE(gen4, nullptr);
        const std::vector<uint8_t> chunk(2047, 0x11);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen4.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 7, kNmi1),
                  0);
        for (int i = 0; i < 33; i++) {
            EXPECT_EQ(apf_gen_add_jbsne(gen4.get(), APF_LABEL_DROP, chunk.data(), 2047), 0);
        }
        size_t len4 = 0;
        auto buf4 = GenerateProgram(gen4.get(), &len4);
        ASSERT_NE(buf4, nullptr);
        ASSERT_GE(len4, 18u);
        // 9B data + 4B debugbuf -> jnansdaeq starts at offset 13 (header=0xAF, 4B ext, 4B target)
        EXPECT_EQ(buf4.get()[13], 0xAFu);
        EXPECT_EQ(buf4.get()[14], 0x00u);
        EXPECT_EQ(buf4.get()[15], 0x00u);
        EXPECT_EQ(buf4.get()[16], 0x00u);
        EXPECT_EQ(buf4.get()[17], 0x3Eu);
        const std::vector<std::string> disas4 = DisassembleProgram(buf4.get(), len4);
        ASSERT_GE(disas4.size(), 3u);
        EXPECT_EQ(disas4[2],
                  ("13: jnansdaeq   r0, r1, PASS, config=0x09, srv_id=68531c277dcf, "
                   "inst=7, nmi=@0[021122334455]"));
    }

    // 4. Version guard: APFv6.1 (6100) must reject jnansdane and jnansdaeq without mutating JMPDATA
    {
        auto gen_v61 = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_v61, nullptr);
        EXPECT_EQ(apf_gen_add_pass(gen_v61.get()), 0);
        EXPECT_EQ(apf_gen_add_jnansdaeq(
                      gen_v61.get(), APF_LABEL_PASS,
                      APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 7, kNmi1),
                  -1);
        size_t err_idx = 99;
        EXPECT_EQ(apf_gen_get_error(gen_v61.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 1u);
        EXPECT_EQ(apf_gen_get_program_len(gen_v61.get()), 8u);  // 7B prologue + 1B pass, 0 data
        size_t len = 0;
        EXPECT_EQ(GenerateProgram(gen_v61.get(), &len), nullptr);

        auto gen_v61_ne = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_v61_ne, nullptr);
        EXPECT_EQ(apf_gen_add_jnansdane(gen_v61_ne.get(), APF_LABEL_DROP,
                                        APF_SDA_CONFIG_ROLE_PUBLISH, kSrv1, 0, nullptr),
                  -1);
        EXPECT_EQ(apf_gen_get_error(gen_v61_ne.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
        EXPECT_EQ(err_idx, 0u);
    }

    // 5. Invalid config/roles/pointers/labels leave JMPDATA untouched + sticky error latching
    {
        EXPECT_EQ(apf_gen_add_jnansdane(nullptr, APF_LABEL_DROP, 0x00, kSrv1, 0, nullptr), -1);
        EXPECT_EQ(apf_gen_add_jnansdaeq(nullptr, APF_LABEL_PASS, 0x00, kSrv1, 0, nullptr), -1);

        const uint8_t bad_configs[] = {
            0x02,  // reserved role 2
            0x03,  // reserved role 3
            0x0A,  // reserved role 2 + SRF
            0x0F,  // reserved role 3 + solicited + SRF
            0x10,  // reserved bit 4
            0x20,  // reserved bit 5
            0x40,  // reserved bit 6
            0x80,  // reserved bit 7
            0xF0,  // all reserved upper bits
            0xFF,  // all bits set
        };
        for (const uint8_t cfg : bad_configs) {
            auto g = AllocGen(kApfVersionNextNan);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_jnansdaeq(g.get(), APF_LABEL_PASS, cfg, kSrv1, 0, kNmi1), -1)
                << "config=0x" << std::hex << static_cast<unsigned>(cfg);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 0u);
            EXPECT_EQ(apf_gen_get_program_len(g.get()), 7u);  // JMPDATA untouched
        }

        // NULL srv_id, NULL local_nmi with SRF_ENABLE, invalid label (all with zero JMPDATA mutation)
        {
            auto g = AllocGen(kApfVersionNextNan);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_jnansdaeq(
                          g.get(), APF_LABEL_PASS,
                          APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, nullptr, 0,
                          kNmi1),
                      -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_program_len(g.get()), 7u);
        }
        {
            auto g = AllocGen(kApfVersionNextNan);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_jnansdane(
                          g.get(), APF_LABEL_DROP,
                          APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 0,
                          nullptr),
                      -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_program_len(g.get()), 7u);
        }
        {
            auto g = AllocGen(kApfVersionNextNan);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            EXPECT_EQ(apf_gen_add_jnansdaeq(
                          g.get(), APF_LABEL_INVALID,
                          APF_SDA_CONFIG_ROLE_SUBSCRIBE | APF_SDA_CONFIG_SRF_ENABLE, kSrv1, 7,
                          kNmi1),
                      -1);
            EXPECT_EQ(apf_gen_get_program_len(g.get()), 8u);  // JMPDATA untouched
            EXPECT_EQ(apf_gen_add_jnansdane(g.get(), apf_label{12}, 0x00, kSrv1, 0, nullptr), -1);
            EXPECT_EQ(apf_gen_add_jnansdane(g.get(), apf_label{-100}, 0x00, kSrv1, 0, nullptr), -1);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            size_t err_idx = 99;
            EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(err_idx, 1u);
            size_t len = 0;
            EXPECT_EQ(GenerateProgram(g.get(), &len), nullptr);
        }
    }

    // 6. ALREADY_GENERATED takes precedence over invalid args or unsupported version
    {
        auto g = AllocGen(APF_VERSION_61);
        ASSERT_NE(g, nullptr);
        EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
        size_t len = 0;
        ASSERT_NE(GenerateProgram(g.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_add_jnansdaeq(g.get(), APF_LABEL_PASS, 0xFF, nullptr, 0, nullptr), -1);
        EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
    }
}

TEST(ApfGeneratorTest, testApfV8AllocateRxAndTimer) {
    static_assert(APF_MEM_CURRENT_TIME_16384THS == 6);
    static_assert(APF_INTERNAL_STATE_TIMER == 2);
    static_assert(APF_TICKS_PER_SECOND == 16384);
    static_assert(APF_TICKS_PER_MINUTE == 60u * 16384u);
    static_assert(APF_TICKS_PER_HOUR == 3600u * 16384u);
    static_assert(APF_TICKS_PER_DAY == 86400u * 16384u);

    // 1. allocate_rx, settimer_r0_r1, cleartimer, and convenience settimer(delay, precision)
    {
        auto gen = AllocGen(kApfVersionNext);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_allocate_rx_r0(gen.get()), 0);
        EXPECT_EQ(apf_gen_add_allocate_rx(gen.get(), 54), 0);
        EXPECT_EQ(apf_gen_add_allocate_rx(gen.get(), 65535), 0);
        EXPECT_EQ(apf_gen_add_settimer_r0_r1(gen.get()), 0);
        EXPECT_EQ(apf_gen_add_cleartimer(gen.get()), 0);
        EXPECT_EQ(apf_gen_add_settimer(gen.get(), APF_TICKS_PER_SECOND, 0), 0);
        EXPECT_EQ(apf_gen_add_settimer(gen.get(), APF_TICKS_PER_DAY, 6u * APF_TICKS_PER_HOUR), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_CURRENT_TIME_16384THS), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 41u);
        EXPECT_EQ(len, apf_gen_get_program_len(gen.get()));

        // Raw bytes after 7B prologue:
        // offset 7:  allocate_rx r0 -> 0xAA, 59(0x3B)
        // offset 9:  allocate_rx 54 -> 0xAB, 59(0x3B), 0x00, 0x36
        // offset 13: allocate_rx 65535 -> 0xAB, 59(0x3B), 0xFF, 0xFF
        // offset 17: settimer -> 0xAA, 60(0x3C)
        // offset 19: cleartimer -> 0xAB, 60(0x3C)
        const uint8_t expected_prefix[] = {
            0xAA, 0x3B, 0xAB, 0x3B, 0x00, 0x36, 0xAB, 0x3B, 0xFF, 0xFF, 0xAA, 0x3C, 0xAB, 0x3C,
        };
        ASSERT_GE(len, 7u + sizeof(expected_prefix));
        EXPECT_EQ(memcmp(buf.get() + 7, expected_prefix, sizeof(expected_prefix)), 0);

        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4031",
                      "7: allocate_rx r0",
                      "9: allocate_rx 54",
                      "13: allocate_rx 65535",
                      "17: settimer    delay=r0, precision=r1",
                      "19: cleartimer",
                      "21: li          r0, 16384",
                      "24: li          r1, 0",
                      "25: settimer    delay=r0, precision=r1",
                      "27: li          r0, 1415577600",
                      "32: li          r1, 353894400",
                      "37: settimer    delay=r0, precision=r1",
                      "39: ldm         r0, m[6]",
                  }));
    }

    // 2. Version 8000 accepted; APFv6.1 (6100) rejected for all 5 functions
    {
        auto gen8 = AllocGen(kApfVersionV8);
        ASSERT_NE(gen8, nullptr);
        EXPECT_EQ(apf_gen_add_allocate_rx_r0(gen8.get()), 0);
        EXPECT_EQ(apf_gen_add_allocate_rx(gen8.get(), 128), 0);
        EXPECT_EQ(apf_gen_add_settimer(gen8.get(), APF_TICKS_PER_MINUTE, APF_TICKS_PER_SECOND), 0);
        EXPECT_EQ(apf_gen_add_cleartimer(gen8.get()), 0);
        size_t len = 0;
        EXPECT_NE(GenerateProgram(gen8.get(), &len), nullptr);

        auto check_v61_rejected = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 0u);
        };
        check_v61_rejected([](struct apf_generator *g) { return apf_gen_add_allocate_rx_r0(g); });
        check_v61_rejected([](struct apf_generator *g) { return apf_gen_add_allocate_rx(g, 64); });
        check_v61_rejected([](struct apf_generator *g) { return apf_gen_add_settimer_r0_r1(g); });
        check_v61_rejected([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, APF_TICKS_PER_SECOND, 0);
        });
        check_v61_rejected([](struct apf_generator *g) { return apf_gen_add_cleartimer(g); });
    }

    // 3. Invalid arguments, NULL gen, timer range checks, and sticky error latching
    {
        EXPECT_EQ(apf_gen_add_allocate_rx_r0(nullptr), -1);
        EXPECT_EQ(apf_gen_add_allocate_rx(nullptr, 64), -1);
        EXPECT_EQ(apf_gen_add_settimer_r0_r1(nullptr), -1);
        EXPECT_EQ(apf_gen_add_settimer(nullptr, APF_TICKS_PER_SECOND, 0), -1);
        EXPECT_EQ(apf_gen_add_cleartimer(nullptr), -1);

        auto check_invalid = [&](auto fn) {
            auto g = AllocGen(kApfVersionNext);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            EXPECT_EQ(fn(g.get()), -1);
            size_t err_idx = 99;
            EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(err_idx, 1u);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 1u);
            size_t len = 0;
            EXPECT_EQ(GenerateProgram(g.get(), &len), nullptr);
        };
        check_invalid([](struct apf_generator *g) { return apf_gen_add_allocate_rx(g, 0); });
        check_invalid([](struct apf_generator *g) { return apf_gen_add_settimer(g, 0, 0); });
        check_invalid([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, APF_TICKS_PER_SECOND - 1, 0);
        });
        check_invalid([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, APF_TICKS_PER_DAY + 1, 0);
        });
        check_invalid([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, UINT32_MAX, 0);
        });
        check_invalid([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, APF_TICKS_PER_SECOND, 6u * APF_TICKS_PER_HOUR + 1);
        });
        check_invalid([](struct apf_generator *g) {
            return apf_gen_add_settimer(g, APF_TICKS_PER_SECOND, UINT32_MAX);
        });
    }

    // 4. ALREADY_GENERATED takes precedence over unsupported version or invalid args
    {
        auto check_already_gen = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            size_t len = 0;
            ASSERT_NE(GenerateProgram(g.get(), &len), nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
        };
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_allocate_rx_r0(g); });
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_allocate_rx(g, 0); });
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_settimer_r0_r1(g); });
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_settimer(g, 0, 0); });
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_cleartimer(g); });
    }
}

TEST(ApfGeneratorTest, testApfV8Jmbit) {
    // 1. Exact raw bytecode (including 0-byte jump offset to PASS) and disassembly
    {
        auto gen = AllocGen(kApfVersionNext);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_jmbit(gen.get(), APF_MEM_INTERNAL_STATE, 1, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jnmbit(gen.get(), 0, 31, APF_LABEL_PASS), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 12u);
        // jmbit m[7], 1, DROP: [(29<<3)|(1<<1)|1 = 0xEB, offs=3, sb=0xE1]
        // jnmbit m[0], 31, PASS: [(29<<3)|(0<<1)|0 = 0xE8, sb=0x1F] (len_field=0)
        const uint8_t expected[] = {0xEB, 0x03, 0xE1, 0xE8, 0x1F};
        EXPECT_EQ(memcmp(buf.get() + 7, expected, sizeof(expected)), 0);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4060",
                      "7: jmbit       m[7], 1, DROP",
                      "10: jnmbit      m[0], 31, PASS",
                  }));
    }

    // 2. All 8 slots (0..7), forward label, counter targets, and 4B backward jump
    {
        auto gen = AllocGen(kApfVersionV8);
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_loop = apf_gen_alloc_label(gen.get());
        const apf_label lbl_done = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_loop.id, APF_LABEL_INVALID.id);
        ASSERT_NE(lbl_done.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_loop), 0);
        EXPECT_EQ(apf_gen_add_jmbit(gen.get(), 0, 0, lbl_done), 0);
        EXPECT_EQ(apf_gen_add_jnmbit(gen.get(), APF_MEM_CURRENT_TIME_16384THS, 15,
                                     apf_gen_cnt_pass_label(7)),
                  0);
        EXPECT_EQ(apf_gen_add_jmbit(gen.get(), 3, 16, apf_gen_cnt_drop_label(8)), 0);
        EXPECT_EQ(apf_gen_add_jnmbit(gen.get(), 7, 31, lbl_loop), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_done), 0);
        EXPECT_EQ(apf_gen_add_drop(gen.get()), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        // 7B prologue + 3*3B near jumps + 6B backward jump + 1B drop = 23B
        ASSERT_EQ(len, 23u);
        // Backward jnmbit at offset 16: header=(29<<3)|(3<<1)|0=0xEE, target=7-22=-15=0xFFFFFFF1,
        // sb=(7<<5)|31=0xFF
        const uint8_t expected_back[] = {0xEE, 0xFF, 0xFF, 0xFF, 0xF1, 0xFF};
        EXPECT_EQ(memcmp(buf.get() + 16, expected_back, sizeof(expected_back)), 0);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4041",
                      "7: jmbit       m[0], 0, 22",
                      "10: jnmbit      m[6], 15, cnt_and_pass[cnt=7]",
                      "13: jmbit       m[3], 16, cnt_and_drop[cnt=8]",
                      "16: jnmbit      m[7], 31, 7",
                      "22: drop",
                  }));
    }

    // 3. 2-byte forward jump (4B insn) and 4-byte forward jump (6B insn)
    {
        auto gen2 = AllocGen(kApfVersionNext);
        ASSERT_NE(gen2, nullptr);
        const std::vector<uint8_t> pad300(300, 0x33);
        EXPECT_EQ(apf_gen_add_jmbit(gen2.get(), 5, 2, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jbsne(gen2.get(), APF_LABEL_DROP, pad300.data(),
                                    static_cast<uint16_t>(pad300.size())),
                  0);
        size_t len2 = 0;
        auto buf2 = GenerateProgram(gen2.get(), &len2);
        ASSERT_NE(buf2, nullptr);
        ASSERT_GE(len2, 11u);
        EXPECT_EQ(buf2.get()[7], (29u << 3) | (2u << 1) | 1u);  // len_field=2, R=1
        EXPECT_EQ(buf2.get()[10], (5u << 5) | 2u);
        const auto disas2 = DisassembleProgram(buf2.get(), len2);
        ASSERT_GE(disas2.size(), 3u);
        EXPECT_EQ(disas2[2], "7: jmbit       m[5], 2, PASS");

        auto gen4 = AllocGen(kApfVersionNext, 131072);
        ASSERT_NE(gen4, nullptr);
        const std::vector<uint8_t> chunk(2047, 0x44);
        EXPECT_EQ(apf_gen_add_jnmbit(gen4.get(), 4, 20, APF_LABEL_PASS), 0);
        for (int i = 0; i < 33; i++) {
            EXPECT_EQ(apf_gen_add_jbsne(gen4.get(), APF_LABEL_DROP, chunk.data(), 2047), 0);
        }
        size_t len4 = 0;
        auto buf4 = GenerateProgram(gen4.get(), &len4);
        ASSERT_NE(buf4, nullptr);
        ASSERT_GE(len4, 13u);
        EXPECT_EQ(buf4.get()[7], (29u << 3) | (3u << 1) | 0u);  // len_field=3, R=0
        EXPECT_EQ(buf4.get()[12], (4u << 5) | 20u);
        const auto disas4 = DisassembleProgram(buf4.get(), len4);
        ASSERT_GE(disas4.size(), 3u);
        EXPECT_EQ(disas4[2], "7: jnmbit      m[4], 20, PASS");
    }

    // 4. Version guard, argument checks, sticky errors, and ALREADY_GENERATED precedence
    {
        EXPECT_EQ(apf_gen_add_jmbit(nullptr, 0, 0, APF_LABEL_PASS), -1);
        EXPECT_EQ(apf_gen_add_jnmbit(nullptr, 0, 0, APF_LABEL_PASS), -1);

        auto gen_v61 = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_v61, nullptr);
        EXPECT_EQ(apf_gen_add_jmbit(gen_v61.get(), 0, 0, APF_LABEL_DROP), -1);
        EXPECT_EQ(apf_gen_get_error(gen_v61.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);

        auto check_bad = [&](auto fn) {
            auto g = AllocGen(kApfVersionNext);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            EXPECT_EQ(fn(g.get()), -1);
            size_t err_idx = 99;
            EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(err_idx, 1u);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 1u);
        };
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmbit(g, APF_MEM_APF_VERSION, 0, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jnmbit(g, APF_MEM_FILTER_AGE, 0, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmbit(g, 0, 32, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jnmbit(g, 0, 255, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmbit(g, 0, 0, APF_LABEL_INVALID);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jnmbit(g, 0, 0, apf_label{12});
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jnmbit(g, 0, 0, apf_label{-100});
        });

        auto gen_done = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen_done, nullptr);
        EXPECT_EQ(apf_gen_add_pass(gen_done.get()), 0);
        size_t len = 0;
        ASSERT_NE(GenerateProgram(gen_done.get(), &len), nullptr);
        EXPECT_EQ(apf_gen_add_jmbit(gen_done.get(), 15, 99, APF_LABEL_INVALID), -1);
        EXPECT_EQ(apf_gen_get_error(gen_done.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
    }
}

TEST(ApfGeneratorTest, testApfV8Jmem) {
    // 1. Exact raw bytecode matching ApfV8GeneratorTest.testJmemOpcodeEncoding
    {
        auto gen = AllocGen(kApfVersionNext);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_jmeq(gen.get(), 0, 0, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmne(gen.get(), 1, 42, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmgt(gen.get(), APF_MEM_FILTER_AGE, 1000, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmlt(gen.get(), APF_MEM_PACKET_SIZE, 256, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmge(gen.get(), APF_MEM_FILTER_AGE_16384THS, 0x10001u,
                                   APF_LABEL_DROP),
                  0);
        EXPECT_EQ(apf_gen_add_jmlt_r0(gen.get(), APF_MEM_PACKET_SIZE, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmge_r0(gen.get(), APF_MEM_PACKET_SIZE, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmany(gen.get(), APF_MEM_INTERNAL_STATE, 0x2u, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmnone(gen.get(), 2, 0xFF00u, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmall(gen.get(), 5, 0x80004400u, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmnall(gen.get(), APF_MEM_INTERNAL_STATE, 0x3u, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmne_r0(gen.get(), APF_MEM_APF_VERSION, APF_LABEL_PASS), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 59u);  // 7B prologue + 52B body
        const uint8_t expected[] = {
            0xF3, 49, 0x01, 0x00,
            0xF2, 44, 0x11, 42,
            0xF3, 40, 0xF6, 0x03, 0xE8,
            0xF2, 35, 0xE5, 0xFF,
            0xF3, 29, 0x97, 0x00, 0x01, 0x00, 0x00,
            0xF3, 25, 0xEC,
            0xF2, 23, 0xEC,
            0xF3, 19, 0x79, 0x02,
            0xF2, 13, 0x2A, 0xFF, 0x00,
            0xF3, 7,  0x5F, 0x80, 0x00, 0x44, 0x00,
            0xF2, 3,  0x7D, 0x03,
            0xF0, 0x80,  // len_field=0 (target offset 0 -> PASS)
        };
        EXPECT_EQ(memcmp(buf.get() + 7, expected, sizeof(expected)), 0);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4013",
                      "7: jmeq        m[0], 0, DROP",
                      "11: jmne        m[1], 42, PASS",
                      "15: jmgt        m[15], 1000, DROP",
                      "20: jmle        m[14], 255, PASS",
                      "24: jmgt        m[9], 65536, DROP",
                      "31: jmlt        m[14], r0, PASS",
                      "34: jmge        m[14], r0, DROP",
                      "37: jmany       m[7], 0x2, DROP",
                      "41: jmnone      m[2], 0xff00, PASS",
                      "46: jmall       m[5], 0x80004400, DROP",
                      "53: jmnall      m[7], 0x3, DROP",
                      "57: jmne        m[8], r0, PASS",
                  }));
    }

    // 2. Remaining R0 variants, u8/be16/be32 boundaries, jmlt/jmge lowering, and 4B backward jump
    {
        auto gen = AllocGen(kApfVersionV8);
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_loop = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_loop.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_loop), 0);
        EXPECT_EQ(apf_gen_add_jmeq_r0(gen.get(), 0, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmgt_r0(gen.get(), 1, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmle_r0(gen.get(), 2, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmany_r0(gen.get(), 3, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmnone_r0(gen.get(), 4, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmle(gen.get(), 5, 0xFFFFu, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmlt(gen.get(), 6, 1u, APF_LABEL_DROP), 0);
        EXPECT_EQ(apf_gen_add_jmge(gen.get(), 7, 0x10000u, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmlt(gen.get(), 8, UINT32_MAX, apf_gen_cnt_drop_label(9)), 0);
        EXPECT_EQ(apf_gen_add_jmany(gen.get(), 9, 0u, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jmall(gen.get(), 10, 0u, lbl_loop), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4006",
                      "7: jmeq        m[0], r0, DROP",
                      "10: jmgt        m[1], r0, PASS",
                      "13: jmle        m[2], r0, DROP",
                      "16: jmany       m[3], r0, PASS",
                      "19: jmnone      m[4], r0, DROP",
                      "22: jmle        m[5], 65535, PASS",
                      "27: jmle        m[6], 0, DROP",
                      "31: jmgt        m[7], 65535, PASS",
                      "36: jmle        m[8], 4294967294, cnt_and_drop[cnt=9]",
                      "43: jmany       m[9], 0x0, PASS",
                      "47: jmall       m[10], 0x0, 7",
                  }));
    }

    // 3. 0-byte jump offset for immediate JMEM, 2-byte forward jump, and 4-byte forward jump
    {
        // 0-byte jump offset (jump_lf = 0) with 4-byte immediate (val_lf = 3) -> 6 bytes
        auto gen0 = AllocGen(kApfVersionNext);
        ASSERT_NE(gen0, nullptr);
        EXPECT_EQ(apf_gen_add_jmeq(gen0.get(), 0, 0x12345678u, APF_LABEL_PASS), 0);
        size_t len0 = 0;
        auto buf0 = GenerateProgram(gen0.get(), &len0);
        ASSERT_NE(buf0, nullptr);
        ASSERT_EQ(len0, 13u);
        const uint8_t expected0[] = {0xF1, 0x03, 0x12, 0x34, 0x56, 0x78};
        EXPECT_EQ(memcmp(buf0.get() + 7, expected0, sizeof(expected0)), 0);
        EXPECT_EQ(DisassembleProgram(buf0.get(), len0),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4059",
                      "7: jmeq        m[0], 305419896, PASS",
                  }));

        auto gen2 = AllocGen(kApfVersionNext);
        ASSERT_NE(gen2, nullptr);
        const std::vector<uint8_t> pad300(300, 0x55);
        EXPECT_EQ(apf_gen_add_jmeq(gen2.get(), 12, 0x1234u, APF_LABEL_PASS), 0);
        EXPECT_EQ(apf_gen_add_jbsne(gen2.get(), APF_LABEL_DROP, pad300.data(),
                                    static_cast<uint16_t>(pad300.size())),
                  0);
        size_t len2 = 0;
        auto buf2 = GenerateProgram(gen2.get(), &len2);
        ASSERT_NE(buf2, nullptr);
        ASSERT_GE(len2, 13u);
        EXPECT_EQ(buf2.get()[7], (30u << 3) | (2u << 1) | 1u);  // len_field=2, R=1
        EXPECT_EQ(buf2.get()[10], (12u << 4) | (0u << 2) | 2u);
        EXPECT_EQ(buf2.get()[11], 0x12u);
        EXPECT_EQ(buf2.get()[12], 0x34u);
        const auto disas2 = DisassembleProgram(buf2.get(), len2);
        ASSERT_GE(disas2.size(), 3u);
        EXPECT_EQ(disas2[2], "7: jmeq        m[12], 4660, PASS");

        auto gen4 = AllocGen(kApfVersionNext, 131072);
        ASSERT_NE(gen4, nullptr);
        const std::vector<uint8_t> chunk(2047, 0x66);
        EXPECT_EQ(apf_gen_add_jmne_r0(gen4.get(), 15, APF_LABEL_PASS), 0);
        for (int i = 0; i < 33; i++) {
            EXPECT_EQ(apf_gen_add_jbsne(gen4.get(), APF_LABEL_DROP, chunk.data(), 2047), 0);
        }
        size_t len4 = 0;
        auto buf4 = GenerateProgram(gen4.get(), &len4);
        ASSERT_NE(buf4, nullptr);
        ASSERT_GE(len4, 13u);
        EXPECT_EQ(buf4.get()[7], (30u << 3) | (3u << 1) | 0u);  // len_field=3, R=0
        EXPECT_EQ(buf4.get()[12], (15u << 4) | (0u << 2) | 0u);
        const auto disas4 = DisassembleProgram(buf4.get(), len4);
        ASSERT_GE(disas4.size(), 3u);
        EXPECT_EQ(disas4[2], "7: jmne        m[15], r0, PASS");
    }

    // 4. Version guard, argument validation, sticky errors, and ALREADY_GENERATED precedence
    {
        EXPECT_EQ(apf_gen_add_jmeq(nullptr, 0, 0, APF_LABEL_PASS), -1);
        EXPECT_EQ(apf_gen_add_jmeq_r0(nullptr, 0, APF_LABEL_PASS), -1);
        EXPECT_EQ(apf_gen_add_jmlt(nullptr, 0, 1, APF_LABEL_PASS), -1);
        EXPECT_EQ(apf_gen_add_jmge(nullptr, 0, 1, APF_LABEL_PASS), -1);

        auto check_v61 = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 0u);
        };
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_jmeq(g, 0, 0, APF_LABEL_DROP);
        });
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_jmlt_r0(g, 0, APF_LABEL_DROP);
        });
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_jmlt(g, 0, 1, APF_LABEL_DROP);
        });
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_jmge(g, 0, 1, APF_LABEL_DROP);
        });

        auto check_bad = [&](auto fn) {
            auto g = AllocGen(kApfVersionNext);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            EXPECT_EQ(fn(g.get()), -1);
            size_t err_idx = 99;
            EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(err_idx, 1u);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 1u);
        };
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmeq(g, 16, 0, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmne_r0(g, 16, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmlt(g, 0, 0, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmge(g, 0, 0, APF_LABEL_DROP);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmall(g, 0, 1, APF_LABEL_INVALID);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmany_r0(g, 0, apf_label{12});
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_jmany_r0(g, 0, apf_label{-100});
        });

        auto check_already_gen = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            size_t len = 0;
            ASSERT_NE(GenerateProgram(g.get(), &len), nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
        };
        check_already_gen([](struct apf_generator *g) {
            return apf_gen_add_jmeq(g, 99, 0, APF_LABEL_INVALID);
        });
        check_already_gen([](struct apf_generator *g) {
            return apf_gen_add_jmeq_r0(g, 99, APF_LABEL_INVALID);
        });
        check_already_gen([](struct apf_generator *g) {
            return apf_gen_add_jmlt(g, 0, 0, APF_LABEL_DROP);
        });
        check_already_gen([](struct apf_generator *g) {
            return apf_gen_add_jmge(g, 0, 0, APF_LABEL_DROP);
        });
    }
}

TEST(ApfGeneratorTest, testApfV8MemAluAndMembit) {
    // 1. All 12 MEM_ALU ops matching ApfV8GeneratorTest.testMemAluOpcodeEncoding
    {
        auto gen = AllocGen(kApfVersionNext);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_add_from_mem(gen.get(), APF_REG_R0, APF_MEM_CURRENT_TIME_16384THS),
                  0);
        EXPECT_EQ(apf_gen_add_add_to_mem(gen.get(), APF_REG_R1, APF_MEM_TX_BUF_OFFSET), 0);
        EXPECT_EQ(apf_gen_add_sub_from_mem(gen.get(), APF_REG_R1, APF_MEM_CURRENT_TIME_16384THS),
                  0);
        EXPECT_EQ(apf_gen_add_sub_to_mem(gen.get(), APF_REG_R0, 0), 0);
        EXPECT_EQ(apf_gen_add_or_from_mem(gen.get(), APF_REG_R0, 1), 0);
        EXPECT_EQ(apf_gen_add_or_to_mem(gen.get(), APF_REG_R1, 2), 0);
        EXPECT_EQ(apf_gen_add_andnot_from_mem(gen.get(), APF_REG_R0, 3), 0);
        EXPECT_EQ(apf_gen_add_andnot_to_mem(gen.get(), APF_REG_R1, 4), 0);
        EXPECT_EQ(apf_gen_add_min_from_mem(gen.get(), APF_REG_R0, 0), 0);
        EXPECT_EQ(apf_gen_add_min_to_mem(gen.get(), APF_REG_R1, APF_MEM_FILTER_AGE), 0);
        EXPECT_EQ(apf_gen_add_max_from_mem(gen.get(), APF_REG_R1, 5), 0);
        EXPECT_EQ(apf_gen_add_max_to_mem(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 35u);  // 7B prologue + 8*2B + 4*3B = 35B
        const uint8_t expected[] = {
            0xAA, 128 + 6,
            0xAB, 144 + 10,
            0xAB, 160 + 6,
            0xAA, 176 + 0,
            0xAA, 192 + 1,
            0xAB, 208 + 2,
            0xAA, 224 + 3,
            0xAB, 240 + 4,
            0xAC, 0x01, 0x00,
            0xAD, 0x01, 272 + 15 - 256,
            0xAD, 0x01, 288 + 5 - 256,
            0xAC, 0x01, 304 + 14 - 256,
        };
        EXPECT_EQ(memcmp(buf.get() + 7, expected, sizeof(expected)), 0);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4037",
                      "7: add         r0, m[6]",
                      "9: add         m[10], r1",
                      "11: sub         r1, m[6]",
                      "13: sub         m[0], r0",
                      "15: or          r0, m[1]",
                      "17: or          m[2], r1",
                      "19: andnot      r0, m[3]",
                      "21: andnot      m[4], r1",
                      "23: min         r0, m[0]",
                      "26: min         m[15], r1",
                      "29: max         r1, m[5]",
                      "32: max         m[14], r0",
                  }));
    }

    // 2. MEMBIT (setbit/clrbit) matching ApfV8GeneratorTest.testMembitOpcodeEncoding
    {
        auto gen = AllocGen(kApfVersionV8);
        ASSERT_NE(gen, nullptr);
        EXPECT_EQ(apf_gen_add_setbit(gen.get(), 0, 0), 0);
        EXPECT_EQ(apf_gen_add_clrbit(gen.get(), APF_MEM_INTERNAL_STATE, 31), 0);
        EXPECT_EQ(apf_gen_add_setbit(gen.get(), 3, 17), 0);
        EXPECT_EQ(apf_gen_add_clrbit(gen.get(), APF_MEM_FILTER_AGE, 31), 0);

        size_t len = 0;
        auto buf = GenerateProgram(gen.get(), &len);
        ASSERT_NE(buf, nullptr);
        ASSERT_EQ(len, 19u);  // 7B prologue + 4*3B
        const uint8_t expected[] = {
            0xAC, 0x02, 0x00,
            0xAD, 0x02, 0xFF,
            0xAC, 0x02, 0x71,
            0xAD, 0x03, 0xFF,
        };
        EXPECT_EQ(memcmp(buf.get() + 7, expected, sizeof(expected)), 0);
        EXPECT_EQ(DisassembleProgram(buf.get(), len),
                  (std::vector<std::string>{
                      "0: data        0,",
                      "3: debugbuf    size=4053",
                      "7: setbit      m[0], 0",
                      "10: clrbit      m[7], 31",
                      "13: setbit      m[3], 17",
                      "16: clrbit      m[15], 31",
                  }));
    }

    // 3. Version guard, argument validation, sticky errors, and ALREADY_GENERATED precedence
    {
        EXPECT_EQ(apf_gen_add_add_from_mem(nullptr, APF_REG_R0, 0), -1);
        EXPECT_EQ(apf_gen_add_setbit(nullptr, 0, 0), -1);
        EXPECT_EQ(apf_gen_add_clrbit(nullptr, 0, 0), -1);

        auto check_v61 = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 0u);
        };
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_add_from_mem(g, APF_REG_R0, 0);
        });
        check_v61([](struct apf_generator *g) {
            return apf_gen_add_max_to_mem(g, APF_REG_R1, 0);
        });
        check_v61([](struct apf_generator *g) { return apf_gen_add_setbit(g, 0, 0); });
        check_v61([](struct apf_generator *g) { return apf_gen_add_clrbit(g, 0, 0); });

        auto check_bad = [&](auto fn) {
            auto g = AllocGen(kApfVersionNext);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            EXPECT_EQ(fn(g.get()), -1);
            size_t err_idx = 99;
            EXPECT_EQ(apf_gen_get_error(g.get(), &err_idx), APF_GEN_ERR_INVALID_ARGUMENT);
            EXPECT_EQ(err_idx, 1u);
            EXPECT_EQ(apf_gen_get_insn_count(g.get()), 1u);
        };
        check_bad([](struct apf_generator *g) {
            // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): intentional invalid register
            return apf_gen_add_add_from_mem(g, static_cast<enum apf_register>(2), 0);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_sub_to_mem(g, APF_REG_R0, 16);
        });
        check_bad([](struct apf_generator *g) {
            return apf_gen_add_min_from_mem(g, APF_REG_R1, 255);
        });
        check_bad([](struct apf_generator *g) { return apf_gen_add_setbit(g, 16, 0); });
        check_bad([](struct apf_generator *g) { return apf_gen_add_clrbit(g, 0, 32); });
        check_bad([](struct apf_generator *g) { return apf_gen_add_setbit(g, 15, 255); });

        auto check_already_gen = [](auto fn) {
            auto g = AllocGen(APF_VERSION_61);
            ASSERT_NE(g, nullptr);
            EXPECT_EQ(apf_gen_add_pass(g.get()), 0);
            size_t len = 0;
            ASSERT_NE(GenerateProgram(g.get(), &len), nullptr);
            EXPECT_EQ(fn(g.get()), -1);
            EXPECT_EQ(apf_gen_get_error(g.get(), nullptr), APF_GEN_ERR_ALREADY_GENERATED);
        };
        check_already_gen([](struct apf_generator *g) {
            // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): intentional invalid register
            return apf_gen_add_add_from_mem(g, static_cast<enum apf_register>(2), 99);
        });
        check_already_gen([](struct apf_generator *g) { return apf_gen_add_setbit(g, 99, 99); });
    }
}
