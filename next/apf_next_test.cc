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

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "apflib.h"
#include "disassembler.h"
#include "next/apf_defs.h"
#include "next/apf.h"

namespace {

constexpr uint32_t kApfNextVersion = 99999999u;
constexpr uint32_t kRamLen = 2048u;
constexpr int kDrop = 0;
constexpr int kPass = 1;

constexpr uint8_t kTestPacket[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
};

uint8_t MakeOpcode(uint32_t opcode, uint32_t len_field, uint32_t reg) {
    return static_cast<uint8_t>((opcode << 3) | (len_field << 1) | (reg & 1u));
}

void PushBe16(std::vector<uint8_t>& prog, uint16_t v) {
    prog.push_back(static_cast<uint8_t>(v >> 8));
    prog.push_back(static_cast<uint8_t>(v & 0xffu));
}

void PushBe32(std::vector<uint8_t>& prog, uint32_t v) {
    prog.push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
    prog.push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
    prog.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
    prog.push_back(static_cast<uint8_t>(v & 0xffu));
}

void EmitV6Prologue(std::vector<uint8_t>& prog) {
    // data 0 (triggers APFv6+ mode): [JMP|len=2|R=1] [0x00, 0x00]
    prog.push_back(MakeOpcode(JMP_OPCODE, 2, 1));
    PushBe16(prog, 0);
}

void EmitLi(std::vector<uint8_t>& prog, uint32_t reg, uint32_t val) {
    if (val == 0) {
        prog.push_back(MakeOpcode(LI_OPCODE, 0, reg));
    } else if (val <= 0x7fu) {
        prog.push_back(MakeOpcode(LI_OPCODE, 1, reg));
        prog.push_back(static_cast<uint8_t>(val));
    } else if (val <= 0x7fffu) {
        prog.push_back(MakeOpcode(LI_OPCODE, 2, reg));
        PushBe16(prog, static_cast<uint16_t>(val));
    } else {
        prog.push_back(MakeOpcode(LI_OPCODE, 3, reg));
        PushBe32(prog, val);
    }
}

void EmitLdm(std::vector<uint8_t>& prog, uint32_t reg, uint32_t slot) {
    if (slot == 0) {
        prog.push_back(MakeOpcode(EXT_OPCODE, 0, reg));
    } else {
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, reg));
        prog.push_back(static_cast<uint8_t>(LDM_EXT_OPCODE + slot));
    }
}

void EmitStm(std::vector<uint8_t>& prog, uint32_t slot, uint32_t reg) {
    prog.push_back(MakeOpcode(EXT_OPCODE, 1, reg));
    prog.push_back(static_cast<uint8_t>(STM_EXT_OPCODE + slot));
}

void EmitPass(std::vector<uint8_t>& prog, uint16_t cnt = 0) {
    if (cnt == 0) {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 0, 0));
    } else if (cnt <= 0xffu) {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 1, 0));
        prog.push_back(static_cast<uint8_t>(cnt));
    } else {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 2, 0));
        PushBe16(prog, cnt);
    }
}

void EmitDrop(std::vector<uint8_t>& prog, uint16_t cnt = 0) {
    if (cnt == 0) {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 0, 1));
    } else if (cnt <= 0xffu) {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 1, 1));
        prog.push_back(static_cast<uint8_t>(cnt));
    } else {
        prog.push_back(MakeOpcode(PASSDROP_OPCODE, 2, 1));
        PushBe16(prog, cnt);
    }
}

void EmitJneImm(std::vector<uint8_t>& prog, uint32_t jump_offs, uint32_t val) {
    if (jump_offs <= 0xffu && val <= 0xffu) {
        prog.push_back(MakeOpcode(JNE_OPCODE, 1, 0));
        prog.push_back(static_cast<uint8_t>(jump_offs));
        prog.push_back(static_cast<uint8_t>(val));
    } else {
        prog.push_back(MakeOpcode(JNE_OPCODE, 3, 0));
        PushBe32(prog, jump_offs);
        PushBe32(prog, val);
    }
}

// Appends checks verifying R0 == exp_r0 and R1 == exp_r1, followed by EmitDrop.
// Any mismatch jumps to the byte immediately after EmitDrop (where caller places EmitPass).
void EmitCheckR0R1AndDrop(std::vector<uint8_t>& prog, uint32_t exp_r0, uint32_t exp_r1) {
    std::vector<uint8_t> r1_tail;
    r1_tail.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
    r1_tail.push_back(MOV_EXT_OPCODE);  // mov r0, r1 (2 B)
    EmitJneImm(r1_tail, /*jump_offs=*/1, exp_r1);
    EmitDrop(r1_tail);                  // 1 B
    EmitJneImm(prog, static_cast<uint32_t>(r1_tail.size()), exp_r0);
    prog.insert(prog.end(), r1_tail.begin(), r1_tail.end());
}

void EmitJmbit(std::vector<uint8_t>& prog, bool jump_if_set, uint32_t jump_offs, uint32_t slot,
               uint32_t bit) {
    const uint8_t sb = static_cast<uint8_t>((slot << 5) | (bit & 31u));
    if (jump_offs == 0) {
        prog.push_back(MakeOpcode(JMBIT_OPCODE, 0, jump_if_set ? 1u : 0u));
    } else if (jump_offs <= 0xffu) {
        prog.push_back(MakeOpcode(JMBIT_OPCODE, 1, jump_if_set ? 1u : 0u));
        prog.push_back(static_cast<uint8_t>(jump_offs));
    } else if (jump_offs <= 0xffffu) {
        prog.push_back(MakeOpcode(JMBIT_OPCODE, 2, jump_if_set ? 1u : 0u));
        PushBe16(prog, static_cast<uint16_t>(jump_offs));
    } else {
        prog.push_back(MakeOpcode(JMBIT_OPCODE, 3, jump_if_set ? 1u : 0u));
        PushBe32(prog, jump_offs);
    }
    prog.push_back(sb);
}

void EmitJmemHeader(std::vector<uint8_t>& prog, bool jump_if_true, uint32_t jump_offs) {
    if (jump_offs == 0) {
        prog.push_back(MakeOpcode(JMEM_OPCODE, 0, jump_if_true ? 1u : 0u));
    } else if (jump_offs <= 0xffu) {
        prog.push_back(MakeOpcode(JMEM_OPCODE, 1, jump_if_true ? 1u : 0u));
        prog.push_back(static_cast<uint8_t>(jump_offs));
    } else if (jump_offs <= 0xffffu) {
        prog.push_back(MakeOpcode(JMEM_OPCODE, 2, jump_if_true ? 1u : 0u));
        PushBe16(prog, static_cast<uint16_t>(jump_offs));
    } else {
        prog.push_back(MakeOpcode(JMEM_OPCODE, 3, jump_if_true ? 1u : 0u));
        PushBe32(prog, jump_offs);
    }
}

void EmitJmem(std::vector<uint8_t>& prog, uint32_t op, bool jump_if_true, uint32_t jump_offs,
              uint32_t slot, uint32_t val, int force_val_lf = -1) {
    const uint32_t vlf = (force_val_lf >= 0) ? static_cast<uint32_t>(force_val_lf)
                         : (val <= 0xffu)    ? APF_JMEM_VAL_U8
                         : (val <= 0xffffu)  ? APF_JMEM_VAL_BE16
                                             : APF_JMEM_VAL_BE32;
    const uint8_t ctrl = static_cast<uint8_t>((slot << 4) | (op << 2) | vlf);
    EmitJmemHeader(prog, jump_if_true, jump_offs);
    prog.push_back(ctrl);
    if (vlf == APF_JMEM_VAL_U8) {
        prog.push_back(static_cast<uint8_t>(val));
    } else if (vlf == APF_JMEM_VAL_BE16) {
        PushBe16(prog, static_cast<uint16_t>(val));
    } else if (vlf == APF_JMEM_VAL_BE32) {
        PushBe32(prog, val);
    }
}

void EmitJmemR0(std::vector<uint8_t>& prog, uint32_t op, bool jump_if_true, uint32_t jump_offs,
                uint32_t slot) {
    const uint8_t ctrl = static_cast<uint8_t>((slot << 4) | (op << 2) | APF_JMEM_VAL_R0);
    EmitJmemHeader(prog, jump_if_true, jump_offs);
    prog.push_back(ctrl);
}

// Appends checks verifying R0 == exp_r0, R1 == exp_r1, and m[slot] == exp_slot, then EmitDrop.
// Any mismatch jumps to the byte immediately after EmitDrop (where caller places EmitPass).
void EmitCheckR0R1ThenSlotAndDrop(std::vector<uint8_t>& prog, uint32_t exp_r0, uint32_t exp_r1,
                                  uint32_t slot, uint32_t exp_slot) {
    std::vector<uint8_t> slot_tail;
    EmitJmem(slot_tail, APF_JMEM_EQ, /*jump_if_true=*/false, /*jump_offs=*/1, slot, exp_slot);
    EmitDrop(slot_tail);  // 1 B
    std::vector<uint8_t> r1_tail;
    r1_tail.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
    r1_tail.push_back(MOV_EXT_OPCODE);  // mov r0, r1 (2 B)
    EmitJneImm(r1_tail, static_cast<uint32_t>(slot_tail.size()), exp_r1);
    r1_tail.insert(r1_tail.end(), slot_tail.begin(), slot_tail.end());
    EmitJneImm(prog, static_cast<uint32_t>(r1_tail.size()), exp_r0);
    prog.insert(prog.end(), r1_tail.begin(), r1_tail.end());
}

void EmitMembit(std::vector<uint8_t>& prog, bool is_clear, uint32_t slot, uint32_t bit) {
    prog.push_back(MakeOpcode(EXT_OPCODE, 2, is_clear ? 1u : 0u));
    PushBe16(prog, static_cast<uint16_t>(MEMBIT_EXT_OPCODE_BASE + (slot << 5) + (bit & 31u)));
}

void EmitMemAlu(std::vector<uint8_t>& prog, uint32_t base_ext_op, uint32_t slot, uint32_t reg) {
    const uint32_t ext_op = base_ext_op + slot;
    if (ext_op <= 0xffu) {
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, reg));
        prog.push_back(static_cast<uint8_t>(ext_op));
    } else {
        prog.push_back(MakeOpcode(EXT_OPCODE, 2, reg));
        PushBe16(prog, static_cast<uint16_t>(ext_op));
    }
}

// Emits a JTLVMATCH_EXT_OPCODE instruction with the specified jump polarity,
// immediate length encoding (len_field: 1 = 1B, 2 = 2B, 3 = 4B), relative jump
// offset, config byte, and TLV type byte.
void EmitJtlvMatch(std::vector<uint8_t>& prog, bool jump_if_eq, uint32_t len_field,
                   uint32_t jump_offs, uint8_t config, uint8_t type) {
    prog.push_back(MakeOpcode(EXT_OPCODE, len_field, jump_if_eq ? 1u : 0u));
    if (len_field == 1) {
        prog.push_back(static_cast<uint8_t>(JTLVMATCH_EXT_OPCODE));
        prog.push_back(static_cast<uint8_t>(jump_offs));
    } else if (len_field == 2) {
        PushBe16(prog, static_cast<uint16_t>(JTLVMATCH_EXT_OPCODE));
        PushBe16(prog, static_cast<uint16_t>(jump_offs));
    } else if (len_field == 3) {
        PushBe32(prog, JTLVMATCH_EXT_OPCODE);
        PushBe32(prog, jump_offs);
    }
    prog.push_back(config);
    prog.push_back(type);
}

int RunProgram(const std::vector<uint8_t>& prog, std::vector<uint32_t>* ram_out = nullptr) {
    std::vector<uint32_t> ram(kRamLen / sizeof(uint32_t), 0);
    EXPECT_LE(prog.size(), kRamLen);
    if (!prog.empty()) {
        std::memcpy(ram.data(), prog.data(), prog.size());
    }
    const int ret = apf_run_generic(kApfNextVersion, ram.data(),
                                    static_cast<uint32_t>(prog.size()), kRamLen, kTestPacket,
                                    sizeof(kTestPacket), 0);
    if (ram_out) *ram_out = std::move(ram);
    return ret;
}

uint32_t ReadCounter(const std::vector<uint32_t>& ram, uint32_t counter_id) {
    return ram[ram.size() - counter_id];
}

void ExpectException(const std::vector<uint8_t>& prog) {
    struct apf_state* state =
        apf_session_create(nullptr, prog.data(), static_cast<uint32_t>(prog.size()), kRamLen);
    ASSERT_NE(state, nullptr);
    const uint32_t actual_ram_len = apf_session_get_ram_size(state);
    ASSERT_GE(actual_ram_len, kRamLen);
    EXPECT_EQ(apf_session_run_packet(state, kTestPacket, sizeof(kTestPacket), 0), kPass);
    // Reading all actual_ram_len bytes starts at offset 0 of state->ram on both 32- and 64-bit
    // ABIs (where apf_enable() may round actual_ram_len up to APF_MEMORY_ALLOCATION_GRANULARITY).
    std::vector<uint8_t> ram(actual_ram_len, 0);
    EXPECT_EQ(apf_session_read_data(state, ram.data(), actual_ram_len), 0);
    // EXCEPTIONBUFFER dumps apf_context at offset prog.size(), with v6 == 1 at +3.
    EXPECT_EQ(ram[prog.size() + 3], 1u);
    apf_session_destroy(state);
}

std::string Trim(const std::string& s) {
    const size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    const size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::vector<std::string> Disassemble(const std::vector<uint8_t>& prog) {
    std::vector<std::string> lines;
    const uint32_t len = static_cast<uint32_t>(prog.size());
    for (uint32_t pc = 0; pc < len;) {
        const disas_ret ret = apf_disassemble(prog.data(), len, &pc, true /* is_v6 */);
        lines.push_back(Trim(ret.content));
    }
    return lines;
}

TEST(ApfNextTest, JmbitAllSlotsAndBits) {
    for (uint32_t slot = 0; slot < 8; ++slot) {
        for (uint32_t bit = 0; bit < 32; ++bit) {
            // Set only `bit` in `slot`: jmbit must jump (DROP), jnmbit must not jump (DROP).
            std::vector<uint8_t> prog;
            EmitV6Prologue(prog);
            EmitLi(prog, 0, 1u << bit);
            EmitStm(prog, slot, 0);
            // Set R0/R1 to sentinels to verify JMBIT does not clobber either register.
            EmitLi(prog, 0, 0x13579bdfu);
            EmitLi(prog, 1, 0x2468ace0u);
            // Spurious branch skips the 3-byte second EmitJmbit and lands on EmitPass.
            EmitJmbit(prog, /*jump_if_set=*/false, /*jump_offs=*/3, slot, bit);
            EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/1, slot, bit);
            EmitPass(prog);
            // Verify R0 and R1 are preserved.
            EmitCheckR0R1AndDrop(prog, 0x13579bdfu, 0x2468ace0u);
            EmitPass(prog);
            EXPECT_EQ(RunProgram(prog), kDrop) << "set case failed slot=" << slot << " bit=" << bit;

            // Clear only `bit` in `slot` (~(1u << bit)): jnmbit must jump, jmbit must not.
            prog.clear();
            EmitV6Prologue(prog);
            EmitLi(prog, 0, ~(1u << bit));
            EmitStm(prog, slot, 0);
            // Spurious branch skips the 3-byte second EmitJmbit and lands on EmitPass.
            EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/3, slot, bit);
            EmitJmbit(prog, /*jump_if_set=*/false, /*jump_offs=*/1, slot, bit);
            EmitPass(prog);
            EmitDrop(prog);
            EXPECT_EQ(RunProgram(prog), kDrop)
                << "clear case failed slot=" << slot << " bit=" << bit;
        }
    }
}

TEST(ApfNextTest, JmbitZeroFarAndBackwardJumps) {
    // Zero-length jump offset (len_field = 0): falls through to next instruction (DROP).
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 1u << 5);
        EmitStm(prog, 2, 0);
        EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/0, 2, 5);
        EmitDrop(prog);
        EXPECT_EQ(RunProgram(prog), kDrop);
    }

    // Far jump (2-byte jump offset > 255) over NOP padding.
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 1u << 17);
        EmitStm(prog, 3, 0);
        EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/300, 3, 17);
        for (int i = 0; i < 300; ++i) EmitPass(prog);
        EmitDrop(prog);
        EXPECT_EQ(RunProgram(prog), kDrop);
    }

    // Backward jump (4-byte u32 negative offset): starts at m[0]=2, decrements to 1 (bit 0 set,
    // takes backward jump), then decrements to 0 (bit 0 clear, falls through) with r1 == 2.
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 2u);
        EmitStm(prog, 0, 0);              // m[0] = 2
        EmitLi(prog, 1, 0u);              // r1 = loop count
        const size_t loop_pc = prog.size();
        prog.push_back(MakeOpcode(ADD_OPCODE, 1, 1));
        prog.push_back(1);                // add r1, 1 (2 B)
        EmitLdm(prog, 0, 0);              // ldm r0, m[0] (1 B)
        prog.push_back(MakeOpcode(ADD_OPCODE, 1, 0));
        prog.push_back(0xffu);            // add r0, -1 (2 B)
        EmitStm(prog, 0, 0);              // stm m[0], r0 (2 B)
        // 4-byte backward jump offset = loop_pc - (end_of_jmbit).
        // End of jmbit (with len_field=3) is prog.size() + 6.
        const uint32_t back_offs = static_cast<uint32_t>(loop_pc - (prog.size() + 6));
        EmitJmbit(prog, /*jump_if_set=*/true, back_offs, 0, 0);  // if bit 0 still set, loop
        // After 2nd iteration m[0]==0 -> falls through; r1 should equal 2.
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
        prog.push_back(MOV_EXT_OPCODE);   // mov r0, r1
        EmitJneImm(prog, 1, 2);
        EmitDrop(prog);
        EmitPass(prog);
        EXPECT_EQ(RunProgram(prog), kDrop);
    }
}

TEST(ApfNextTest, JmbitSpecialTargetsAndTimerRun) {
    // Jump directly to cnt_and_drop[cnt=10]: target = prog_len + (10 << 1 | 1).
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 1u << 3);
        EmitStm(prog, 1, 0);
        // After jmbit (3 B), pc == prog_len - 1 (EmitPass is 1 B).
        // So jump_offs = 1 + (10 << 1 | 1) = 22 lands on cnt_and_drop[cnt=10].
        EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/1 + (10u << 1 | 1u), 1, 3);
        EmitPass(prog);
        std::vector<uint32_t> ram;
        EXPECT_EQ(RunProgram(prog, &ram), kDrop);
        EXPECT_EQ(ReadCounter(ram, 10), 1u);
    }

    // Timer run sets APF_INTERNAL_STATE_TIMER (bit 1 of m[7]).
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        // If m[7] bit 1 is set (timer run), jump over pass 8 to pass 9.
        EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/2, 7, 1);
        EmitPass(prog, 8);  // 2 bytes
        EmitPass(prog, 9);  // 2 bytes
        struct apf_state* state =
            apf_session_create(nullptr, prog.data(), static_cast<uint32_t>(prog.size()), kRamLen);
        ASSERT_NE(state, nullptr);
        EXPECT_EQ(apf_session_process_timer_events(0), 1);
        EXPECT_EQ(apf_session_run_packet(state, kTestPacket, sizeof(kTestPacket), 100), kPass);
        std::vector<uint32_t> ram(kRamLen / sizeof(uint32_t), 0);
        EXPECT_EQ(apf_session_read_data(state, reinterpret_cast<uint8_t*>(ram.data()), kRamLen),
                  0);
        EXPECT_EQ(ReadCounter(ram, 8), 1u);  // packet run
        EXPECT_EQ(ReadCounter(ram, 9), 1u);  // timer run
        apf_session_destroy(state);
    }
}

TEST(ApfNextTest, JmbitTruncatedReturnsException) {
    // Enable debugbuf (EXCEPTIONBUFFER) and verify a truncated JMBIT (missing sb byte) triggers
    // EXCEPTION (fail-open PASS and dumps apf_context with v6==1 at offset 3 past program_len).
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);
    prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
    prog.push_back(EXCEPTIONBUFFER_EXT_OPCODE);
    PushBe16(prog, 256);
    // jump_offs=1 would jump to DROP (program_len + 1) if execution didn't trap on truncation.
    prog.push_back(MakeOpcode(JMBIT_OPCODE, 1, 1));
    prog.push_back(1);  // jump_offs only, missing sb byte!
    ExpectException(prog);
}

TEST(ApfNextTest, JmbitDisassembly) {
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);
    EmitJmbit(prog, /*jump_if_set=*/true, /*jump_offs=*/2, 7, 1);    // 3..6 -> target 8
    EmitJmbit(prog, /*jump_if_set=*/false, /*jump_offs=*/0, 0, 31);  // 6..8 -> target 8
    EmitDrop(prog);                                                   // 8..9
    EXPECT_EQ(Disassemble(prog),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: jmbit       m[7], 1, 8",
                  "6: jnmbit      m[0], 31, 8",
                  "8: drop",
              }));
}

TEST(ApfNextTest, JmemAllOpsSlotsAndWidths) {
    struct Case {
        uint32_t v;
        uint32_t y;
    };
    const Case cases[] = {
        {0u, 0u},
        {1u, 0u},
        {0u, 1u},
        {1u, 1u},
        {0x55u, 0xaau},
        {0x55u, 0x55u},
        {0xffu, 0x0fu},
        {0x0fu, 0xffu},
        {0x00ffu, 0x0100u},
        {0x0100u, 0x0100u},
        {0x0101u, 0x0100u},
        {0xa55au, 0x0550u},
        {0x0000ffffu, 0x00010000u},
        {0x00010000u, 0x0000ffffu},
        {0x12345678u, 0x12345678u},
        {0x7fffffffu, 0x80000000u},
        {0x80000000u, 0x7fffffffu},
        {0x80000000u, 0x80000000u},
        {0xfffffffeu, 0xffffffffu},
        {0xffffffffu, 0xfffffffeu},
        {0xffffffffu, 0xffffffffu},
        {0xffffffffu, 0u},
        {0u, 0xffffffffu},
    };

    auto eval_imm = [](uint32_t op, uint32_t v, uint32_t y) -> bool {
        switch (op) {
            case APF_JMEM_EQ: return v == y;
            case APF_JMEM_GT: return v > y;
            case APF_JMEM_ANY: return (v & y) != 0;
            case APF_JMEM_LT_ALL: return (v & y) == y;
            default: return false;
        }
    };

    // Exercise every (op, polarity, u8/be16/be32 immediate case) across slots, plus verify
    // R0/R1 preservation.
    uint32_t slot_idx = 0;
    for (uint32_t op = 0; op < 4; ++op) {
        for (const auto& c : cases) {
            const uint32_t slot = (slot_idx++) & 15u;
            const bool cond = eval_imm(op, c.v, c.y);
            for (int r = 0; r < 2; ++r) {
                const bool jump_if_true = (r != 0);
                const bool expect_jump = (cond == jump_if_true);
                std::vector<uint8_t> prog;
                EmitV6Prologue(prog);
                EmitLi(prog, 0, c.v);
                EmitStm(prog, slot, 0);
                EmitLi(prog, 0, 0x11223344u);
                EmitLi(prog, 1, 0x55667788u);
                EmitJmem(prog, op, jump_if_true, /*jump_offs=*/1, slot, c.y);
                if (expect_jump) {
                    EmitPass(prog);
                    EmitCheckR0R1AndDrop(prog, 0x11223344u, 0x55667788u);
                    EmitPass(prog);
                } else {
                    EmitDrop(prog);
                    EmitPass(prog);
                }
                EXPECT_EQ(RunProgram(prog), kDrop)
                    << "imm op=" << op << " r=" << r << " slot=" << slot
                    << " v=0x" << std::hex << c.v << " y=0x" << c.y;
            }
        }
    }

    // Exercise every (op, polarity, R0 32-bit boundary case), including op==3 (LT/GE)
    // and full R0/R1 preservation.
    auto eval_reg = [](uint32_t op, uint32_t v, uint32_t y) -> bool {
        switch (op) {
            case APF_JMEM_EQ: return v == y;
            case APF_JMEM_GT: return v > y;
            case APF_JMEM_ANY: return (v & y) != 0;
            case APF_JMEM_LT_ALL: return v < y;
            default: return false;
        }
    };

    for (uint32_t op = 0; op < 4; ++op) {
        for (const auto& c : cases) {
            const uint32_t slot = (slot_idx++) & 15u;
            const bool cond = eval_reg(op, c.v, c.y);
            const uint32_t sentinel = 0x31415926u;
            for (int r = 0; r < 2; ++r) {
                const bool jump_if_true = (r != 0);
                const bool expect_jump = (cond == jump_if_true);
                std::vector<uint8_t> prog;
                EmitV6Prologue(prog);
                EmitLi(prog, 0, c.v);
                EmitStm(prog, slot, 0);
                EmitLi(prog, 0, c.y);
                EmitLi(prog, 1, sentinel);
                EmitJmemR0(prog, op, jump_if_true, /*jump_offs=*/1, slot);
                if (expect_jump) {
                    EmitPass(prog);
                    EmitCheckR0R1AndDrop(prog, c.y, sentinel);
                    EmitPass(prog);
                } else {
                    EmitDrop(prog);
                    EmitPass(prog);
                }
                EXPECT_EQ(RunProgram(prog), kDrop)
                    << "r0 op=" << op << " r=" << r << " slot=" << slot
                    << " v=0x" << std::hex << c.v << " y=0x" << c.y;
            }
        }
    }

    // Explicitly check all 16 slots m[0..15] across R0, u8, non-minimal be16, and non-minimal be32
    // for y=0x42.
    for (uint32_t slot = 0; slot < 16; ++slot) {
        for (int vlf = APF_JMEM_VAL_U8; vlf <= APF_JMEM_VAL_BE32; ++vlf) {
            std::vector<uint8_t> prog;
            EmitV6Prologue(prog);
            EmitLi(prog, 0, 0x42u);
            EmitStm(prog, slot, 0);
            EmitJmem(prog, APF_JMEM_EQ, /*jump_if_true=*/true, /*jump_offs=*/1, slot, 0x42u, vlf);
            EmitPass(prog);
            EmitDrop(prog);
            EXPECT_EQ(RunProgram(prog), kDrop) << "slot=" << slot << " vlf=" << vlf;
        }
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 0x42u);
        EmitStm(prog, slot, 0);
        EmitJmemR0(prog, APF_JMEM_EQ, /*jump_if_true=*/true, /*jump_offs=*/1, slot);
        EmitPass(prog);
        EmitDrop(prog);
        EXPECT_EQ(RunProgram(prog), kDrop) << "slot=" << slot << " r0";
    }
}

TEST(ApfNextTest, JmemNamedSlotsAndJumpVariants) {
    // Check pre-populated named slots m[8] (apf_version, direct be32 immediate), m[12] (ram_len),
    // m[14] (packet_size, immediate + R0 LT check), plus zero jump_offs, far jump (>255 B),
    // backward jump, and cnt_and_drop target.
    {
        const uint32_t* versions = apf_supported_versions();
        uint32_t latest_version = 0;
        for (size_t i = 0; versions[i] != 0; ++i) latest_version = versions[i];
        ASSERT_GT(latest_version, 6100u);

        // apf_enable() rounds sizeof(struct apf_state) + kRamLen up to a multiple of
        // APF_MEMORY_ALLOCATION_GRANULARITY (so m[12] is 2052 on 32-bit vs 2048 on 64-bit).
        std::vector<uint8_t> probe;
        EmitV6Prologue(probe);
        struct apf_state* probe_state = apf_session_create(
            nullptr, probe.data(), static_cast<uint32_t>(probe.size()), kRamLen);
        ASSERT_NE(probe_state, nullptr);
        const uint32_t actual_ram_len = apf_session_get_ram_size(probe_state);
        apf_session_destroy(probe_state);
        ASSERT_GE(actual_ram_len, kRamLen);

        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        // Build the post-check prefix so every failed check jumps directly to the PASS padding.
        std::vector<uint8_t> checks;
        EmitJmem(checks, APF_JMEM_EQ, /*jump_if_true=*/true, /*jump_offs=*/0, 14,
                 sizeof(kTestPacket));  // zero-length jump offset falls through
        EmitJmemR0(checks, APF_JMEM_LT_ALL, /*jump_if_true=*/true, /*jump_offs=*/300, 14);
        std::vector<uint8_t> check_pkt;
        EmitJmem(check_pkt, APF_JMEM_EQ, /*jump_if_true=*/false,
                 static_cast<uint32_t>(checks.size()), 14, sizeof(kTestPacket));
        std::vector<uint8_t> check_ram;
        EmitJmem(check_ram, APF_JMEM_EQ, /*jump_if_true=*/false,
                 static_cast<uint32_t>(check_pkt.size() + checks.size()), 12, actual_ram_len);
        EmitLi(prog, 0, sizeof(kTestPacket) + 1u);
        EmitJmem(prog, APF_JMEM_EQ, /*jump_if_true=*/false,
                 static_cast<uint32_t>(check_ram.size() + check_pkt.size() + checks.size()), 8,
                 latest_version);
        prog.insert(prog.end(), check_ram.begin(), check_ram.end());
        prog.insert(prog.end(), check_pkt.begin(), check_pkt.end());
        prog.insert(prog.end(), checks.begin(), checks.end());
        // Far jump (jmlt m[14], r0) skips all 300 PASS bytes to cnt_and_drop[cnt=12].
        for (int i = 0; i < 300; ++i) EmitPass(prog);
        // Jump directly to cnt_and_drop[cnt=12]: 1 byte left (EmitPass) + (12<<1 | 1).
        EmitJmem(prog, APF_JMEM_LT_ALL, /*jump_if_true=*/true, /*jump_offs=*/1 + (12u << 1 | 1u),
                 14, sizeof(kTestPacket));
        EmitPass(prog);
        std::vector<uint32_t> ram;
        EXPECT_EQ(RunProgram(prog, &ram), kDrop);
        EXPECT_EQ(ReadCounter(ram, 12), 1u);
    }

    // Backward jump loop counting m[0] down from 3 to 0.
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 3u);
        EmitStm(prog, 0, 0);
        EmitLi(prog, 1, 0u);
        const size_t loop_pc = prog.size();
        prog.push_back(MakeOpcode(ADD_OPCODE, 1, 1));
        prog.push_back(1);  // add r1, 1
        EmitLdm(prog, 0, 0);
        prog.push_back(MakeOpcode(ADD_OPCODE, 1, 0));
        prog.push_back(0xffu);  // add r0, -1
        EmitStm(prog, 0, 0);
        // len_field=3 (4 B jump_offs) + 1 B opcode + 1 B ctrl + 1 B u8 (val=0) = 7 B.
        const uint32_t back_offs = static_cast<uint32_t>(loop_pc - (prog.size() + 7));
        EmitJmem(prog, APF_JMEM_GT, /*jump_if_true=*/true, back_offs, 0, 0u);
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
        prog.push_back(MOV_EXT_OPCODE);  // mov r0, r1
        EmitJneImm(prog, 1, 3);
        EmitDrop(prog);
        EmitPass(prog);
        EXPECT_EQ(RunProgram(prog), kDrop);
    }
}

TEST(ApfNextTest, JmemTruncatedReturnsException) {
    auto expect_exception = [](const std::vector<uint8_t>& tail) {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
        prog.push_back(EXCEPTIONBUFFER_EXT_OPCODE);
        PushBe16(prog, 256);
        prog.insert(prog.end(), tail.begin(), tail.end());
        ExpectException(prog);
    };

    // Missing ctrl byte (jump_offs=1 would jump to DROP if not trapped).
    expect_exception({MakeOpcode(JMEM_OPCODE, 1, 1), 1});
    // val_lf=APF_JMEM_VAL_U8 (1) missing its 1 B immediate.
    expect_exception({MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_U8)});
    // val_lf=APF_JMEM_VAL_BE16 (2) missing 2 B / 1 B.
    expect_exception({MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE16)});
    expect_exception(
        {MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE16), 0x12});
    // val_lf=APF_JMEM_VAL_BE32 (3) missing 4 B / 3 B / 2 B / 1 B.
    expect_exception({MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE32)});
    expect_exception(
        {MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE32), 0x12});
    expect_exception(
        {MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE32), 0x12, 0x34});
    expect_exception({MakeOpcode(JMEM_OPCODE, 1, 1), 1, static_cast<uint8_t>(APF_JMEM_VAL_BE32),
                      0x12, 0x34, 0x56});
}

TEST(ApfNextTest, JmemDisassembly) {
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);                                                         // 0..3
    EmitJmem(prog, APF_JMEM_EQ, true, 0, 0, 0u);                                  // 3..6   -> 6
    EmitJmem(prog, APF_JMEM_EQ, false, 1, 1, 42u);                                // 6..10  -> 11
    EmitJmem(prog, APF_JMEM_GT, true, 1, 15, 1000u);                              // 10..15 -> 16
    EmitJmem(prog, APF_JMEM_GT, false, 1, 9, 0x12345678u);                        // 15..22 -> 23
    EmitJmemR0(prog, APF_JMEM_LT_ALL, true, 1, 14);                               // 22..25 -> 26
    EmitJmemR0(prog, APF_JMEM_LT_ALL, false, 0, 14);                              // 25..27 -> 27
    EmitJmem(prog, APF_JMEM_ANY, true, 0, 7, 2u);                                 // 27..30 -> 30
    EmitJmem(prog, APF_JMEM_ANY, false, 0, 2, 0xff00u);                           // 30..34 -> 34
    EmitJmem(prog, APF_JMEM_LT_ALL, true, 0, 5, 0x80004400u);                     // 34..40 -> 40
    EmitJmem(prog, APF_JMEM_LT_ALL, false, 0, 7, 3u);                             // 40..43 -> 43
    EmitJmemR0(prog, APF_JMEM_EQ, false, 0, 8);                                   // 43..45 -> 45
    EmitJmemR0(prog, APF_JMEM_ANY, true, 0, 1);                                   // 45..47 -> 47
    EmitDrop(prog);                                                               // 47..48
    EXPECT_EQ(Disassemble(prog),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: jmeq        m[0], 0, 6",
                  "6: jmne        m[1], 42, 11",
                  "10: jmgt        m[15], 1000, 16",
                  "15: jmle        m[9], 305419896, 23",
                  "22: jmlt        m[14], r0, 26",
                  "25: jmge        m[14], r0, 27",
                  "27: jmany       m[7], 0x2, 30",
                  "30: jmnone      m[2], 0xff00, 34",
                  "34: jmall       m[5], 0x80004400, 40",
                  "40: jmnall      m[7], 0x3, 43",
                  "43: jmne        m[8], r0, 45",
                  "45: jmany       m[1], r0, 47",
                  "47: drop",
              }));
}

TEST(ApfNextTest, MembitAllSlotsAndBits) {
    for (uint32_t slot = 0; slot < 16; ++slot) {
        for (uint32_t bit = 0; bit < 32; ++bit) {
            const uint32_t mask = 1u << bit;
            // Start from 0: setbit twice (idempotent), verify slot==mask and R0/R1 preserved.
            {
                std::vector<uint8_t> prog;
                EmitV6Prologue(prog);
                EmitLi(prog, 0, 0u);
                EmitStm(prog, slot, 0);
                EmitLi(prog, 0, 0xdeadbeefu);
                EmitLi(prog, 1, 0xcafebabeu);
                EmitMembit(prog, /*is_clear=*/false, slot, bit);
                EmitMembit(prog, /*is_clear=*/false, slot, bit);
                std::vector<uint8_t> tail;
                EmitCheckR0R1ThenSlotAndDrop(tail, 0xdeadbeefu, 0xcafebabeu, slot, mask);
                if (slot < 8) {
                    EmitJmbit(prog, /*jump_if_set=*/false, static_cast<uint32_t>(tail.size()), slot,
                              bit);
                }
                prog.insert(prog.end(), tail.begin(), tail.end());
                EmitPass(prog);
                EXPECT_EQ(RunProgram(prog), kDrop)
                    << "setbit failed slot=" << slot << " bit=" << bit;
            }

            // Start from 0xFFFFFFFF: clrbit twice (idempotent), verify slot==~mask.
            {
                std::vector<uint8_t> prog;
                EmitV6Prologue(prog);
                EmitLi(prog, 0, 0xffffffffu);
                EmitStm(prog, slot, 0);
                EmitLi(prog, 0, 0x12345678u);
                EmitLi(prog, 1, 0x9abcdef0u);
                EmitMembit(prog, /*is_clear=*/true, slot, bit);
                EmitMembit(prog, /*is_clear=*/true, slot, bit);
                std::vector<uint8_t> tail;
                EmitCheckR0R1ThenSlotAndDrop(tail, 0x12345678u, 0x9abcdef0u, slot, ~mask);
                if (slot < 8) {
                    EmitJmbit(prog, /*jump_if_set=*/true, static_cast<uint32_t>(tail.size()), slot,
                              bit);
                }
                prog.insert(prog.end(), tail.begin(), tail.end());
                EmitPass(prog);
                EXPECT_EQ(RunProgram(prog), kDrop)
                    << "clrbit failed slot=" << slot << " bit=" << bit;
            }
        }
    }
}

TEST(ApfNextTest, MembitBoundaryOpcodesReturnException) {
    for (uint32_t bad_ext : {61u, 511u, 1024u}) {
        for (uint32_t r = 0; r < 2; ++r) {
            std::vector<uint8_t> prog;
            EmitV6Prologue(prog);
            prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
            prog.push_back(EXCEPTIONBUFFER_EXT_OPCODE);
            PushBe16(prog, 256);
            if (bad_ext <= 0xffu) {
                prog.push_back(MakeOpcode(EXT_OPCODE, 1, r));
                prog.push_back(static_cast<uint8_t>(bad_ext));
            } else {
                prog.push_back(MakeOpcode(EXT_OPCODE, 2, r));
                PushBe16(prog, static_cast<uint16_t>(bad_ext));
            }
            EmitDrop(prog);
            ExpectException(prog);
        }
    }
}

TEST(ApfNextTest, MembitDisassembly) {
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);
    EmitMembit(prog, /*is_clear=*/false, 0, 0);
    EmitMembit(prog, /*is_clear=*/true, 7, 31);
    EmitMembit(prog, /*is_clear=*/false, 3, 17);
    EmitMembit(prog, /*is_clear=*/true, 15, 31);
    EmitDrop(prog);
    EXPECT_EQ(Disassemble(prog),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: setbit      m[0], 0",
                  "6: clrbit      m[7], 31",
                  "9: setbit      m[3], 17",
                  "12: clrbit      m[15], 31",
                  "15: drop",
              }));
}

TEST(ApfNextTest, MemAluAllOpsRegistersAndSlots) {
    struct OpSpec {
        uint32_t base;
        bool to_mem;
        uint32_t (*fn)(uint32_t dst, uint32_t src);
    };
    const OpSpec ops[] = {
        {ADD_R_M_EXT_OPCODE_BASE, false, [](uint32_t d, uint32_t s) { return d + s; }},
        {ADD_M_R_EXT_OPCODE_BASE, true,  [](uint32_t d, uint32_t s) { return d + s; }},
        {SUB_R_M_EXT_OPCODE_BASE, false, [](uint32_t d, uint32_t s) { return d - s; }},
        {SUB_M_R_EXT_OPCODE_BASE, true,  [](uint32_t d, uint32_t s) { return d - s; }},
        {OR_R_M_EXT_OPCODE_BASE, false,  [](uint32_t d, uint32_t s) { return d | s; }},
        {OR_M_R_EXT_OPCODE_BASE, true,   [](uint32_t d, uint32_t s) { return d | s; }},
        {ANDNOT_R_M_EXT_OPCODE_BASE, false, [](uint32_t d, uint32_t s) { return d & ~s; }},
        {ANDNOT_M_R_EXT_OPCODE_BASE, true,  [](uint32_t d, uint32_t s) { return d & ~s; }},
        {MIN_R_M_EXT_OPCODE_BASE, false, [](uint32_t d, uint32_t s) { return s < d ? s : d; }},
        {MIN_M_R_EXT_OPCODE_BASE, true,  [](uint32_t d, uint32_t s) { return s < d ? s : d; }},
        {MAX_R_M_EXT_OPCODE_BASE, false, [](uint32_t d, uint32_t s) { return s > d ? s : d; }},
        {MAX_M_R_EXT_OPCODE_BASE, true,  [](uint32_t d, uint32_t s) { return s > d ? s : d; }},
    };
    struct Pair {
        uint32_t a;
        uint32_t b;
    };
    const Pair pairs[] = {
        {0u, 0u},
        {10u, 3u},
        {3u, 10u},                 // sub underflow wraparound
        {0xffffffffu, 5u},         // add overflow wraparound + unsigned max
        {0x7fffffffu, 0x80000000u},// unsigned min/max across sign boundary
        {0x80000000u, 0x7fffffffu},
        {0xa55aa55au, 0x0ff00ff0u},// bit ops (or / andnot)
        {0xffffffffu, 0xffffffffu},
    };

    uint32_t slot_idx = 0;
    for (const auto& op : ops) {
        for (const auto& p : pairs) {
            const uint32_t slot = (slot_idx++) & 15u;
            for (uint32_t reg = 0; reg < 2; ++reg) {
                const uint32_t other_reg = reg ^ 1u;
                const uint32_t sentinel = 0x31415926u;
                const uint32_t init_reg = p.a;
                const uint32_t init_mem = p.b;
                const uint32_t exp_reg = op.to_mem ? init_reg : op.fn(init_reg, init_mem);
                const uint32_t exp_mem = op.to_mem ? op.fn(init_mem, init_reg) : init_mem;

                std::vector<uint8_t> prog;
                EmitV6Prologue(prog);
                EmitLi(prog, 0, init_mem);
                EmitStm(prog, slot, 0);
                EmitLi(prog, reg, init_reg);
                EmitLi(prog, other_reg, sentinel);
                EmitMemAlu(prog, op.base, slot, reg);
                // Verify R0, R1, and m[slot]; every mismatch jumps cleanly to EmitPass.
                const uint32_t exp_r0 = (reg == 0) ? exp_reg : sentinel;
                const uint32_t exp_r1 = (reg == 1) ? exp_reg : sentinel;
                EmitCheckR0R1ThenSlotAndDrop(prog, exp_r0, exp_r1, slot, exp_mem);
                EmitPass(prog);
                EXPECT_EQ(RunProgram(prog), kDrop)
                    << "base=" << op.base << " reg=" << reg << " slot=" << slot
                    << " a=0x" << std::hex << p.a << " b=0x" << p.b;
            }
        }
    }

    // Explicitly sweep all 16 slots m[0..15] for both R_M (2 B & 3 B) and M_R (2 B & 3 B).
    for (uint32_t slot = 0; slot < 16; ++slot) {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        EmitLi(prog, 0, 100u + slot);
        EmitStm(prog, slot, 0);
        EmitLi(prog, 1, 20u);
        EmitMemAlu(prog, ADD_M_R_EXT_OPCODE_BASE, slot, 1);  // m[slot] = 120 + slot
        EmitLi(prog, 0, 110u + slot);
        EmitMemAlu(prog, MAX_R_M_EXT_OPCODE_BASE, slot, 0);  // r0 = max(110+slot, 120+slot)
        std::vector<uint8_t> tail;
        EmitJmem(tail, APF_JMEM_EQ, /*jump_if_true=*/false, /*jump_offs=*/1, slot, 120u + slot);
        EmitDrop(tail);
        EmitJneImm(prog, static_cast<uint32_t>(tail.size()), 120u + slot);
        prog.insert(prog.end(), tail.begin(), tail.end());
        EmitPass(prog);
        EXPECT_EQ(RunProgram(prog), kDrop) << "slot=" << slot;
    }
}

TEST(ApfNextTest, MemAluGapOpcodesReturnException) {
    for (uint32_t bad_ext : {61u, 127u, 320u, 511u, 1024u}) {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);
        prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
        prog.push_back(EXCEPTIONBUFFER_EXT_OPCODE);
        PushBe16(prog, 256);
        if (bad_ext <= 0xffu) {
            prog.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
            prog.push_back(static_cast<uint8_t>(bad_ext));
        } else {
            prog.push_back(MakeOpcode(EXT_OPCODE, 2, 0));
            PushBe16(prog, static_cast<uint16_t>(bad_ext));
        }
        EmitDrop(prog);
        ExpectException(prog);
    }
}

TEST(ApfNextTest, MemAluDisassembly) {
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);
    EmitMemAlu(prog, ADD_R_M_EXT_OPCODE_BASE, 6, 0);
    EmitMemAlu(prog, ADD_M_R_EXT_OPCODE_BASE, 10, 1);
    EmitMemAlu(prog, SUB_R_M_EXT_OPCODE_BASE, 6, 1);
    EmitMemAlu(prog, SUB_M_R_EXT_OPCODE_BASE, 0, 0);
    EmitMemAlu(prog, OR_R_M_EXT_OPCODE_BASE, 1, 0);
    EmitMemAlu(prog, OR_M_R_EXT_OPCODE_BASE, 2, 1);
    EmitMemAlu(prog, ANDNOT_R_M_EXT_OPCODE_BASE, 3, 0);
    EmitMemAlu(prog, ANDNOT_M_R_EXT_OPCODE_BASE, 4, 1);
    EmitMemAlu(prog, MIN_R_M_EXT_OPCODE_BASE, 0, 0);
    EmitMemAlu(prog, MIN_M_R_EXT_OPCODE_BASE, 15, 1);
    EmitMemAlu(prog, MAX_R_M_EXT_OPCODE_BASE, 5, 1);
    EmitMemAlu(prog, MAX_M_R_EXT_OPCODE_BASE, 14, 0);
    EmitDrop(prog);
    EXPECT_EQ(Disassemble(prog),
              (std::vector<std::string>{
                  "0: data        0,",
                  "3: add         r0, m[6]",
                  "5: add         m[10], r1",
                  "7: sub         r1, m[6]",
                  "9: sub         m[0], r0",
                  "11: or          r0, m[1]",
                  "13: or          m[2], r1",
                  "15: andnot      r0, m[3]",
                  "17: andnot      m[4], r1",
                  "19: min         r0, m[0]",
                  "22: min         m[15], r1",
                  "25: max         r1, m[5]",
                  "28: max         m[14], r0",
                  "31: drop",
              }));
}

TEST(ApfNextTest, EndToEndMemOpcodesTimerFlow) {
    // Combine JMBIT, JMEM, MEMBIT, MEM_ALU, and SETTIMER in one session:
    // - On timer run (m[7] bit 1 set): compute deadline delta using MEM_ALU (min/max),
    //   mark state bit in m[1] via MEMBIT, verify via JMEM, arm next timer via SETTIMER, pass 8.
    // - On packet run (m[7] bit 1 clear): verify m[14] (packet_size) via JMEM, drop 9.
    constexpr uint32_t kTicksPerSecond = 1u << 14;
    std::vector<uint8_t> prog;
    EmitV6Prologue(prog);
    // Packet branch if NOT timer run: skip timer path.
    std::vector<uint8_t> timer_body;
    EmitLi(timer_body, 0, 2u * kTicksPerSecond);
    EmitStm(timer_body, 0, 0);                              // m[0] = 2s
    EmitLi(timer_body, 1, 5u * kTicksPerSecond);
    EmitMemAlu(timer_body, MIN_M_R_EXT_OPCODE_BASE, 0, 1);  // m[0] = min(2s, 5s) = 2s
    EmitLi(timer_body, 0, 1u * kTicksPerSecond);
    EmitMemAlu(timer_body, MAX_R_M_EXT_OPCODE_BASE, 0, 0);  // r0 = max(1s, m[0]) = 2s
    EmitLi(timer_body, 1, 0u);                              // precision = 0
    EmitMembit(timer_body, /*is_clear=*/false, 1, 4);       // m[1] |= (1 << 4)
    EmitJmem(timer_body, APF_JMEM_EQ, /*jump_if_true=*/false, /*jump_offs=*/4, 1, 16u);
    timer_body.push_back(MakeOpcode(EXT_OPCODE, 1, 0));
    timer_body.push_back(SETTIMER_EXT_OPCODE);              // settimer delay=r0, precision=r1
    EmitPass(timer_body, 8);                                // pass 8

    EmitJmbit(prog, /*jump_if_set=*/false, static_cast<uint32_t>(timer_body.size()), 7, 1);
    prog.insert(prog.end(), timer_body.begin(), timer_body.end());
    // Packet path: verify packet_size == sizeof(kTestPacket) via JMEM, then drop 9.
    EmitJmem(prog, APF_JMEM_EQ, /*jump_if_true=*/false, /*jump_offs=*/2, 14, sizeof(kTestPacket));
    EmitDrop(prog, 9);  // 2 B
    EmitPass(prog, 10);

    struct apf_state* state =
        apf_session_create(nullptr, prog.data(), static_cast<uint32_t>(prog.size()), kRamLen);
    ASSERT_NE(state, nullptr);
    // Initial timer run at t=0 fires and arms next timer at t=2s.
    EXPECT_EQ(apf_session_process_timer_events(0), 1);
    // Packet run at t=1s drops via counter 9.
    EXPECT_EQ(apf_session_run_packet(state, kTestPacket, sizeof(kTestPacket), kTicksPerSecond),
              kDrop);
    // Timer fires again at t=2s.
    EXPECT_EQ(apf_session_process_timer_events(2u * kTicksPerSecond), 1);

    std::vector<uint32_t> ram(kRamLen / sizeof(uint32_t), 0);
    EXPECT_EQ(apf_session_read_data(state, reinterpret_cast<uint8_t*>(ram.data()), kRamLen), 0);
    EXPECT_EQ(ReadCounter(ram, 8), 2u);   // two timer runs
    EXPECT_EQ(ReadCounter(ram, 9), 1u);   // one packet run dropped
    EXPECT_EQ(ReadCounter(ram, 10), 0u);  // never fell through
    apf_session_destroy(state);
}

// Verifies 1-byte (5B total) JTLVMATCH disassembly for both polarities (jtlvne
// and jtlveq), exact operand formatting, zero-padded lowercase hex output across
// boundary/arbitrary config and type byte values, byte-count prefix, and PC
// advancement.
TEST(ApfNextTest, JtlvMatchDisassemblyOneByte) {
    // R=0 (jtlvne) with single-hex-digit config and type values.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/false, /*len_field=*/1, /*jump_offs=*/10,
                      /*config=*/0x01, /*type=*/0x0d);
        prog.resize(20, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 5u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, 15, config=0x01, type=0x0d");
    }

    // R=1 (jtlveq) with minimum (0x00) config and type values.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/true, /*len_field=*/1, /*jump_offs=*/4,
                      /*config=*/0x00, /*type=*/0x00);
        prog.resize(16, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 5u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   0: jtlveq      r0, r1, 9, config=0x00, type=0x00");
    }

    // R=1 (jtlveq) with maximum (0xff) config (including reserved bits) and type values.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/true, /*len_field=*/1, /*jump_offs=*/2,
                      /*config=*/0xff, /*type=*/0xff);
        prog.resize(16, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 5u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   0: jtlveq      r0, r1, 7, config=0xff, type=0xff");
    }
}

// Verifies big-endian decoding and instruction-length accounting for 2-byte
// (len_field=2, 7B) and 4-byte (len_field=3, 11B) JTLVMATCH encodings.
TEST(ApfNextTest, JtlvMatchDisassemblyMultiByteOffsets) {
    // 2-byte big-endian jump offset (0x0102 = 258) -> target = 7 + 258 = 265.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/false, /*len_field=*/2, /*jump_offs=*/0x0102u,
                      /*config=*/0x03, /*type=*/0x10);
        prog.resize(300, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 7u);
        EXPECT_STREQ(ret.prefix, "(   7) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, 265, config=0x03, type=0x10");
    }

    // 4-byte big-endian jump offset (0x00010203 = 66051) -> target = 11 + 66051 = 66062.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/true, /*len_field=*/3, /*jump_offs=*/0x00010203u,
                      /*config=*/0x04, /*type=*/0x20);
        prog.resize(70000, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 11u);
        EXPECT_STREQ(ret.prefix, "(  11) ");
        EXPECT_STREQ(ret.content, "   0: jtlveq      r0, r1, 66062, config=0x04, type=0x20");
    }
}

// Verifies bounds safety when bytecode terminates prematurely at every operand
// boundary inside JTLVMATCH: PC stops at program_len, prefix reports actual
// consumed bytes, and missing trailing operands default to 0x00.
TEST(ApfNextTest, JtlvMatchDisassemblyTruncated) {
    // Truncated immediately after extended opcode (missing jump_offs, config, type).
    {
        const std::vector<uint8_t> prog = {
            MakeOpcode(EXT_OPCODE, 1, 0),
            static_cast<uint8_t>(JTLVMATCH_EXT_OPCODE),
        };
        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, prog.size());
        EXPECT_STREQ(ret.prefix, "(   2) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, PASS, config=0x00, type=0x00");
    }

    // Truncated mid-way through a 2-byte jump_offs (only 1 byte of jump_offs remains).
    // Partial jump_offs == 5 yields target = 4 + 5 = 9 (ofs = 5 -> cnt_and_drop[cnt=2]).
    {
        const std::vector<uint8_t> prog = {
            MakeOpcode(EXT_OPCODE, 2, 1),
            0x00,
            static_cast<uint8_t>(JTLVMATCH_EXT_OPCODE),
            0x05,
        };
        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, prog.size());
        EXPECT_STREQ(ret.prefix, "(   4) ");
        EXPECT_STREQ(ret.content,
                     "   0: jtlveq      r0, r1, cnt_and_drop[cnt=2], config=0x00, type=0x00");
    }

    // Truncated immediately after jump_offs (missing config and type).
    // jump_offs == 1 yields target = 3 + 1 = 4 == program_len + 1 (DROP).
    {
        const std::vector<uint8_t> prog = {
            MakeOpcode(EXT_OPCODE, 1, 0),
            static_cast<uint8_t>(JTLVMATCH_EXT_OPCODE),
            0x01,
        };
        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, prog.size());
        EXPECT_STREQ(ret.prefix, "(   3) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, DROP, config=0x00, type=0x00");
    }

    // Truncated immediately after config (missing type).
    {
        const std::vector<uint8_t> prog = {
            MakeOpcode(EXT_OPCODE, 1, 0),
            static_cast<uint8_t>(JTLVMATCH_EXT_OPCODE),
            0x00,
            0x07,
        };
        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, prog.size());
        EXPECT_STREQ(ret.prefix, "(   4) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, PASS, config=0x07, type=0x00");
    }
}

// Verifies relative jump target resolution (zero offset, PASS, DROP,
// cnt_and_pass, cnt_and_drop) as well as multi-instruction disassembly at
// non-zero PCs with clean output buffer resets across consecutive calls.
TEST(ApfNextTest, JtlvMatchDisassemblyTargetsAndStream) {
    // Zero jump offset at the exact end of the program resolves to PASS.
    {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/false, /*len_field=*/1, /*jump_offs=*/0,
                      /*config=*/0x01, /*type=*/0x02);
        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 5u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   0: jtlvne      r0, r1, PASS, config=0x01, type=0x02");
    }

    // Relative target resolution against program_len = 10 (5B instruction + 5B tail):
    // - jump_offs=0 -> 5 (next PC)
    // - jump_offs=5 -> 10 (PASS)
    // - jump_offs=6 -> 11 (DROP)
    // - jump_offs=7 -> 12 (cnt_and_pass[cnt=1])
    // - jump_offs=8 -> 13 (cnt_and_drop[cnt=1])
    struct TargetCase {
        uint32_t jump_offs;
        const char* expected_target;
    };
    const TargetCase target_cases[] = {
        {0u, "5"},
        {5u, "PASS"},
        {6u, "DROP"},
        {7u, "cnt_and_pass[cnt=1]"},
        {8u, "cnt_and_drop[cnt=1]"},
    };
    for (const auto& tc : target_cases) {
        std::vector<uint8_t> prog;
        EmitJtlvMatch(prog, /*jump_if_eq=*/false, /*len_field=*/1, tc.jump_offs,
                      /*config=*/0x01, /*type=*/0x0d);
        prog.resize(10, 0);

        uint32_t pc = 0;
        const disas_ret ret =
            apf_disassemble(prog.data(), static_cast<uint32_t>(prog.size()), &pc, true);
        EXPECT_EQ(pc, 5u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_EQ(std::string(ret.content),
                  std::string("   0: jtlvne      r0, r1, ") + tc.expected_target +
                      ", config=0x01, type=0x0d");
    }

    // Multi-instruction stream verifying non-zero PC formatting, post-instruction
    // relative jump base (prev_pc + instr_len + jump_offs), PC alignment on the
    // following opcode, and clean reset of prefix/content buffers between calls.
    {
        std::vector<uint8_t> prog;
        EmitV6Prologue(prog);  // 0..3 (3 B)
        // 3..8 (5 B), jump_offs=5 -> target = 8 + 5 = 13 (the drop instruction).
        EmitJtlvMatch(prog, /*jump_if_eq=*/false, /*len_field=*/1, /*jump_offs=*/5,
                      /*config=*/0x01, /*type=*/0x0d);
        // 8..13 (5 B), jump_offs=1 -> target = 13 + 1 = 14 == program_len (PASS).
        EmitJtlvMatch(prog, /*jump_if_eq=*/true, /*len_field=*/1, /*jump_offs=*/1,
                      /*config=*/0x02, /*type=*/0x03);
        EmitDrop(prog);  // 13..14 (1 B)

        const uint32_t len = static_cast<uint32_t>(prog.size());
        uint32_t pc = 0;

        disas_ret ret = apf_disassemble(prog.data(), len, &pc, true);
        EXPECT_EQ(pc, 3u);
        EXPECT_STREQ(ret.prefix, "(   3) ");
        EXPECT_STREQ(ret.content, "   0: data        0, ");

        ret = apf_disassemble(prog.data(), len, &pc, true);
        EXPECT_EQ(pc, 8u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   3: jtlvne      r0, r1, 13, config=0x01, type=0x0d");

        ret = apf_disassemble(prog.data(), len, &pc, true);
        EXPECT_EQ(pc, 13u);
        EXPECT_STREQ(ret.prefix, "(   5) ");
        EXPECT_STREQ(ret.content, "   8: jtlveq      r0, r1, PASS, config=0x02, type=0x03");

        ret = apf_disassemble(prog.data(), len, &pc, true);
        EXPECT_EQ(pc, 14u);
        EXPECT_STREQ(ret.prefix, "(   1) ");
        EXPECT_STREQ(ret.content, "  13: drop        ");
    }
}

}  // namespace
