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

// Host end-to-end integration tests that generate real Wi-Fi Aware (NAN) SDF filter programs
// using libapfgenerator (JTLVMATCH + JNANSDAMATCH) and execute them on libapf_nan against
// real captured OTA and synthetic 802.11 NAN Service Discovery Frames.

#include "apf_generator.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "apf_generator_e2e_test_utils.h"
#include "disassembler.h"
#include "next-nan/apf_interpreter.h"
#include "next-nan/test_nan_frames.h"

namespace {

using apf_e2e_test::DisassembleProgram;
using apf_e2e_test::ExpectExceptionBufferZero;
using apf_e2e_test::GenerateProgram;
using apf_e2e_test::kDrop;
using apf_e2e_test::kPass;
using apf_e2e_test::ParseExceptionBufferSize;
using apf_e2e_test::UniqueApfGenerator;

constexpr uint32_t kRamLen = 2048u;

// NAN SDF frame layout: 24-byte 802.11 management header + 6-byte Public Action NAN header.
constexpr uint32_t kNanClusterIdOffset = 16u;
constexpr uint32_t kNanSdfHeaderOffset = 24u;
constexpr uint32_t kNanAttrOffset = 30u;
constexpr uint8_t kNanTlvConfig = APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE;  // 0x06
constexpr uint8_t kNanAttrTypeSda = 0x03u;
constexpr uint8_t kNanAttrTypeProxyMeta = 0x33u;

constexpr std::array<uint8_t, 6> kNanSdfHeader = {0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13};
constexpr std::array<uint8_t, 6> kNanMulticastA1 = {0x51, 0x6F, 0x9A, 0x01, 0x00, 0x00};
constexpr std::array<uint8_t, 6> kDefaultClusterId = {0x50, 0x6F, 0x9A, 0x01, 0x00, 0x00};
constexpr std::array<uint8_t, 6> kOtherClusterId = {0x50, 0x6F, 0x9A, 0x01, 0x23, 0x45};

// Service IDs matching captured OTA frames in next-nan/test_nan_frames.h and synthetic frames.
constexpr std::array<uint8_t, 6> kServiceIdA4 = {0xA4, 0x97, 0x75, 0x64, 0xDF, 0xAA};
constexpr std::array<uint8_t, 6> kServiceIdB4 = {0xB4, 0x26, 0x6B, 0xAB, 0x05, 0x07};
constexpr std::array<uint8_t, 6> kServiceId93 = {0x93, 0x7E, 0x8D, 0x5F, 0xBB, 0x48};
constexpr std::array<uint8_t, 6> kServiceIdTarget = {0x68, 0x53, 0x1C, 0x27, 0x7D, 0xCF};
constexpr std::array<uint8_t, 6> kZeroServiceId = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

constexpr std::array<uint8_t, 6> kLocalNmi = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
constexpr std::array<uint8_t, 6> kOtherNmi = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};
constexpr std::array<uint8_t, 6> kExcludedOtaPublisherNmi = {0x02, 0x02, 0xFC, 0x67, 0x76, 0xA7};

constexpr uint16_t kCntPassNonNan = 7u;
constexpr uint16_t kCntPassProxyMeta = 8u;
constexpr uint16_t kCntPassNanMatch = 9u;
constexpr uint16_t kCntDropNoMatch = 10u;

uint32_t GetNanInterpreterVersion() {
    struct apf_info info = {};
    apf_get_info(&info);
    return info.apf_version;
}

class NanSession {
  public:
    explicit NanSession(const std::vector<uint8_t>& program, uint32_t ram_len = kRamLen)
        : state_(apf_enable(nullptr, ram_len)),
          program_len_(static_cast<uint32_t>(program.size())),
          except_buf_sz_(ParseExceptionBufferSize(program)) {
        if (state_ != nullptr) {
            write_ok_ = (apf_write(state_, -1, program.data(), program_len_) == 0);
            EXPECT_TRUE(write_ok_);
        }
    }

    NanSession(const NanSession&) = delete;
    NanSession& operator=(const NanSession&) = delete;

    ~NanSession() {
        if (state_ != nullptr) {
            apf_disable(state_);
        }
    }

    bool valid() const { return state_ != nullptr && write_ok_ && except_buf_sz_ > 0u; }

    // Runs frames through apf_run_full_data_packet() while apf_run_mgmt() is still a stub.
    int RunFrame(const std::vector<uint8_t>& frame) {
        return apf_run_full_data_packet(state_, frame.data(), static_cast<uint32_t>(frame.size()));
    }

    template <size_t N>
    int RunFrame(const uint8_t (&frame)[N]) {
        return apf_run_full_data_packet(state_, frame, static_cast<uint32_t>(N));
    }

    uint32_t ReadCounter(uint16_t counter_id) const {
        const uint32_t ram_size = apf_get_ram_size(state_);
        const uint32_t offset_from_end = 4u * static_cast<uint32_t>(counter_id);
        if (counter_id < 1u || offset_from_end > ram_size) {
            ADD_FAILURE() << "counter_id out of range: " << counter_id;
            return 0u;
        }
        uint32_t value = 0;
        if (apf_read(state_, ram_size - offset_from_end, reinterpret_cast<uint8_t*>(&value),
                     sizeof(value)) != 0) {
            ADD_FAILURE() << "apf_read failed for counter " << counter_id;
            return 0u;
        }
        return value;
    }

    void ExpectNoExceptionBuffer() const {
        const std::vector<uint8_t> buf = ReadExceptionBuffer();
        ExpectExceptionBufferZero(buf.data(), buf.size());
    }

    void ExpectExceptionBufferDumped() const {
        const std::vector<uint8_t> buf = ReadExceptionBuffer();
        apf_e2e_test::ExpectExceptionBufferDumped(buf.data(), buf.size());
    }

  private:
    std::vector<uint8_t> ReadExceptionBuffer() const {
        const uint32_t ram_size = apf_get_ram_size(state_);
        if (static_cast<size_t>(program_len_) + except_buf_sz_ > ram_size) {
            ADD_FAILURE() << "EXCEPTIONBUFFER out of RAM bounds: prog=" << program_len_
                          << " except_buf_sz=" << except_buf_sz_ << " ram_size=" << ram_size;
            return {};
        }
        std::vector<uint8_t> buf(except_buf_sz_, 0);
        if (apf_read(state_, program_len_, buf.data(), except_buf_sz_) != 0) {
            ADD_FAILURE() << "apf_read failed for EXCEPTIONBUFFER";
            return {};
        }
        return buf;
    }

    struct apf_state* state_;
    uint32_t program_len_;
    uint16_t except_buf_sz_;
    bool write_ok_ = false;
};

struct NanVerdictCounts {
    uint32_t pass_match = 0;
    uint32_t drop_no_match = 0;
    uint32_t pass_non_nan = 0;
    uint32_t pass_proxy_meta = 0;
};

void ExpectVerdictCounts(const NanSession& session, const NanVerdictCounts& expected) {
    const uint32_t expected_total = expected.pass_match + expected.drop_no_match +
                                    expected.pass_non_nan + expected.pass_proxy_meta;
    const uint32_t total = session.ReadCounter(APF_COUNTER_TOTAL_PACKETS);
    const uint32_t c_match = session.ReadCounter(kCntPassNanMatch);
    const uint32_t c_drop = session.ReadCounter(kCntDropNoMatch);
    const uint32_t c_non_nan = session.ReadCounter(kCntPassNonNan);
    const uint32_t c_proxy = session.ReadCounter(kCntPassProxyMeta);

    if (expected_total > 0u) {
        EXPECT_EQ(session.ReadCounter(APF_COUNTER_ENDIANNESS), 0x12345678u);
    }
    EXPECT_EQ(total, expected_total);
    EXPECT_EQ(c_match, expected.pass_match);
    EXPECT_EQ(c_drop, expected.drop_no_match);
    EXPECT_EQ(c_non_nan, expected.pass_non_nan);
    EXPECT_EQ(c_proxy, expected.pass_proxy_meta);
    EXPECT_EQ(c_match + c_drop + c_non_nan + c_proxy, total);
    session.ExpectNoExceptionBuffer();
}

struct LocalNanService {
    uint8_t config;
    std::array<uint8_t, 6> srv_id;
    uint8_t local_inst_id;
    const std::array<uint8_t, 6>* local_nmi;
};

LocalNanService MakeSubscribe(const std::array<uint8_t, 6>& srv_id, uint8_t local_inst_id = 0,
                              const std::array<uint8_t, 6>* local_nmi = nullptr) {
    const uint8_t cfg = static_cast<uint8_t>(APF_SDA_CONFIG_ROLE_SUBSCRIBE |
                                             (local_nmi ? APF_SDA_CONFIG_SRF_ENABLE : 0u));
    return LocalNanService{cfg, srv_id, local_inst_id, local_nmi};
}

LocalNanService MakeUnsolicitedPublish(const std::array<uint8_t, 6>& srv_id,
                                       const std::array<uint8_t, 6>* local_nmi = nullptr) {
    const uint8_t cfg = static_cast<uint8_t>(APF_SDA_CONFIG_ROLE_PUBLISH |
                                             (local_nmi ? APF_SDA_CONFIG_SRF_ENABLE : 0u));
    return LocalNanService{cfg, srv_id, 0u, local_nmi};
}

LocalNanService MakeSolicitedPublish(const std::array<uint8_t, 6>& srv_id,
                                     const std::array<uint8_t, 6>* local_nmi = nullptr) {
    const uint8_t cfg = static_cast<uint8_t>(APF_SDA_CONFIG_ROLE_PUBLISH |
                                             APF_SDA_CONFIG_SOLICITED |
                                             (local_nmi ? APF_SDA_CONFIG_SRF_ENABLE : 0u));
    return LocalNanService{cfg, srv_id, 0u, local_nmi};
}

struct NanFilterOptions {
    bool pass_proxy_meta = true;
    std::vector<uint8_t> extra_jmpdata = {};
    const std::array<uint8_t, 6>* sync_cluster_id = nullptr;
};

// Generates a complete Wi-Fi Aware NAN SDF filter program with libapfgenerator:
//   - Passes short (< 30 B) and non-NAN frames cleanly (kCntPassNonNan).
//   - Optionally checks A3 Cluster ID while exempting Follow-up SDAs (msg_type == 2).
//   - Optionally passes frames containing Proxy Meta attribute 0x33 via jtlveq.
//   - Loops over all SDA attributes (0x03) via jtlvne + jnansdaeq + add r0, r1 + backward jmp.
//   - Passes matching frames (kCntPassNanMatch) and drops non-matching frames (kCntDropNoMatch).
std::vector<uint8_t> BuildNanSdfFilterProgram(const std::vector<LocalNanService>& services,
                                              const NanFilterOptions& opts = {}) {
    const uint32_t apf_version = GetNanInterpreterVersion();
    EXPECT_GT(apf_version, static_cast<uint32_t>(APF_VERSION_61));

    UniqueApfGenerator gen(apf_generator_alloc(apf_version, kRamLen));
    EXPECT_NE(gen, nullptr);

    const apf_label lbl_loop = apf_gen_alloc_label(gen.get());
    EXPECT_NE(lbl_loop.id, APF_LABEL_INVALID.id);

    // Guard against frames shorter than the 30-byte 802.11 + NAN SDF header before JBSPTRMATCH.
    EXPECT_EQ(apf_gen_add_jmlt(gen.get(), APF_MEM_PACKET_SIZE, kNanAttrOffset,
                               apf_gen_cnt_pass_label(kCntPassNonNan)),
              0);

    // Non-NAN management frames (missing 04 09 50 6f 9a 13 at offset 24) pass unaffected.
    EXPECT_EQ(apf_gen_add_jbsne_at_offset(gen.get(), kNanSdfHeaderOffset,
                                          apf_gen_cnt_pass_label(kCntPassNonNan),
                                          kNanSdfHeader.data(), kNanSdfHeader.size()),
              0);

    // Optional extra JMPDATA appended after the 6-byte NAN header so tests can control
    // JMPDATA layout (e.g., odd-offset NMI dedup skip) before jnansdaeq inserts local_nmi.
    if (!opts.extra_jmpdata.empty()) {
        EXPECT_GE(apf_gen_find_or_append_data(gen.get(), opts.extra_jmpdata.data(),
                                              opts.extra_jmpdata.size()),
                  3);
    }

    // Optional synchronized NAN A3 Cluster ID check: set m[0] bit 0 when A3 != cluster_id so
    // the SDA loop drops Publish/Subscribe while still allowing matching Follow-up SDAs.
    apf_label lbl_match_services = APF_LABEL_INVALID;
    apf_label lbl_skip_sda = APF_LABEL_INVALID;
    apf_label lbl_advance = APF_LABEL_INVALID;
    if (opts.sync_cluster_id != nullptr) {
        const apf_label lbl_cluster_ok = apf_gen_alloc_label(gen.get());
        lbl_match_services = apf_gen_alloc_label(gen.get());
        lbl_skip_sda = apf_gen_alloc_label(gen.get());
        lbl_advance = apf_gen_alloc_label(gen.get());
        EXPECT_NE(lbl_cluster_ok.id, APF_LABEL_INVALID.id);
        EXPECT_NE(lbl_match_services.id, APF_LABEL_INVALID.id);
        EXPECT_NE(lbl_skip_sda.id, APF_LABEL_INVALID.id);
        EXPECT_NE(lbl_advance.id, APF_LABEL_INVALID.id);

        EXPECT_EQ(apf_gen_add_jbseq_at_offset(gen.get(), kNanClusterIdOffset, lbl_cluster_ok,
                                              opts.sync_cluster_id->data(),
                                              opts.sync_cluster_id->size()),
                  0);
        EXPECT_EQ(apf_gen_add_setbit(gen.get(), 0, 0), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_cluster_ok), 0);
    }

    // Initialize TLV search cursor [R0 = 30, R1 = packet_size).
    EXPECT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, static_cast<int32_t>(kNanAttrOffset)), 0);
    EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);

    if (opts.pass_proxy_meta) {
        EXPECT_EQ(apf_gen_add_jtlveq(gen.get(), apf_gen_cnt_pass_label(kCntPassProxyMeta),
                                     kNanTlvConfig, kNanAttrTypeProxyMeta),
                  0);
    }

    // Walk every SDA (0x03) attribute in the TLV chain.
    EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_loop), 0);
    EXPECT_EQ(apf_gen_add_jtlvne(gen.get(), apf_gen_cnt_drop_label(kCntDropNoMatch),
                                 kNanTlvConfig, kNanAttrTypeSda),
              0);

    if (opts.sync_cluster_id != nullptr) {
        // When A3 != cluster_id (m[0] bit 0 set), only Follow-up SDAs (msg_type == 2) are tested.
        EXPECT_EQ(apf_gen_add_jnmbit(gen.get(), 0, 0, lbl_match_services), 0);
        EXPECT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R0, 2), 0);
        EXPECT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R1, 3), 0);
        EXPECT_EQ(apf_gen_add_mov(gen.get(), APF_REG_R0), 0);  // R0 = sda_len
        EXPECT_EQ(apf_gen_add_jlt(gen.get(), 9u, lbl_skip_sda), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, 2), 0);   // R1 = sda_ofs
        EXPECT_EQ(apf_gen_add_ldbx(gen.get(), APF_REG_R0, 8u), 0);  // R0 = srv_ctrl
        EXPECT_EQ(apf_gen_add_and(gen.get(), APF_REG_R0, 0x03), 0);
        EXPECT_EQ(apf_gen_add_jne(gen.get(), 2u, lbl_skip_sda), 0);  // Not Follow-up -> skip
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, 2), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, 3), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_match_services), 0);
    }

    for (const LocalNanService& svc : services) {
        EXPECT_EQ(apf_gen_add_jnansdaeq(gen.get(), apf_gen_cnt_pass_label(kCntPassNanMatch),
                                        svc.config, svc.srv_id.data(), svc.local_inst_id,
                                        svc.local_nmi ? svc.local_nmi->data() : nullptr),
                  0);
    }

    if (opts.sync_cluster_id != nullptr) {
        EXPECT_EQ(apf_gen_add_jmp(gen.get(), lbl_advance), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_skip_sda), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, 2), 0);
        EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, 3), 0);
        EXPECT_EQ(apf_gen_define_label(gen.get(), lbl_advance), 0);
    }

    EXPECT_EQ(apf_gen_add_add_reg(gen.get(), APF_REG_R0), 0);  // R0 += R1 (next TLV)
    EXPECT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
    EXPECT_EQ(apf_gen_add_jmp(gen.get(), lbl_loop), 0);

    return GenerateProgram(gen.get());
}

struct NanFrameHeader {
    std::array<uint8_t, 6> a1 = kNanMulticastA1;
    std::array<uint8_t, 6> a3 = kDefaultClusterId;
    uint8_t oui_type = 0x13u;  // 0x13 = NAN SDF, 0x18 = NAN Action Frame (NAF)
};

std::vector<uint8_t> BuildNanSdfFrame(const std::vector<uint8_t>& attrs,
                                      const NanFrameHeader& hdr = {}) {
    std::vector<uint8_t> frame = {
        // 24-byte 802.11 Public Action management header
        0xD0, 0x00, 0x00, 0x00,
    };
    frame.insert(frame.end(), hdr.a1.begin(), hdr.a1.end());
    // A2: Transmitter NMI
    frame.insert(frame.end(), {0x02, 0x00, 0x00, 0x00, 0x00, 0xB1});
    frame.insert(frame.end(), hdr.a3.begin(), hdr.a3.end());
    // Sequence Control + 6-byte NAN Public Action header
    frame.insert(frame.end(), {0x10, 0x00, 0x04, 0x09, 0x50, 0x6F, 0x9A, hdr.oui_type});
    frame.insert(frame.end(), attrs.begin(), attrs.end());
    return frame;
}

void AppendNanAttr(std::vector<uint8_t>& attrs, uint8_t type,
                   const std::vector<uint8_t>& payload) {
    const uint16_t len = static_cast<uint16_t>(payload.size());
    attrs.push_back(type);
    attrs.push_back(static_cast<uint8_t>(len & 0xFFu));
    attrs.push_back(static_cast<uint8_t>(static_cast<uint32_t>(len) >> 8u));
    attrs.insert(attrs.end(), payload.begin(), payload.end());
}

struct SdaFields {
    std::array<uint8_t, 6> srv_id = kServiceIdTarget;
    uint8_t inst_id = 1u;
    uint8_t req_inst_id = 0u;
    uint8_t srv_ctrl = 0x00u;
    std::vector<uint8_t> optional_fields = {};
};

std::vector<uint8_t> MakeSdaPayload(const SdaFields& f) {
    std::vector<uint8_t> sda(f.srv_id.begin(), f.srv_id.end());
    sda.push_back(f.inst_id);
    sda.push_back(f.req_inst_id);
    sda.push_back(f.srv_ctrl);
    sda.insert(sda.end(), f.optional_fields.begin(), f.optional_fields.end());
    return sda;
}

std::vector<uint8_t> MakeSrfMacListField(bool include_mode,
                                         const std::vector<std::array<uint8_t, 6>>& macs) {
    std::vector<uint8_t> srf;
    srf.push_back(static_cast<uint8_t>(1u + 6u * macs.size()));  // SRF Length
    srf.push_back(include_mode ? 0x02u : 0x00u);                 // MAC Address Set
    for (const auto& mac : macs) {
        srf.insert(srf.end(), mac.begin(), mac.end());
    }
    return srf;
}

// IEEE 802.11 FCS CRC-32 (reflected polynomial 0xEDB88320) for NAN Bloom filter construction.
uint32_t Ieee80211Crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1u) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

std::vector<uint8_t> MakeSrfBloomFilterField(const std::array<uint8_t, 6>& nmi, uint8_t bf_idx,
                                             bool include_mode, size_t bf_len = 8u) {
    std::vector<uint8_t> srf(2u + bf_len, 0u);
    srf[0] = static_cast<uint8_t>(1u + bf_len);
    srf[1] = static_cast<uint8_t>((static_cast<uint32_t>(bf_idx) << 2u) |
                                  (include_mode ? 0x03u : 0x01u));
    const uint32_t filter_bits = static_cast<uint32_t>(bf_len * 8u);
    const uint32_t start_j = 4u * static_cast<uint32_t>(bf_idx);
    for (uint32_t j = start_j; j < start_j + 4u; ++j) {
        const uint8_t a_j_x[7] = {
            static_cast<uint8_t>(j), nmi[0], nmi[1], nmi[2], nmi[3], nmi[4], nmi[5],
        };
        const uint32_t bit = ((~Ieee80211Crc32(a_j_x, sizeof(a_j_x))) & 0xFFFFu) % filter_bits;
        srf[2u + (bit / 8u)] |= static_cast<uint8_t>(1u << (bit % 8u));
    }
    return srf;
}

TEST(ApfGeneratorNanE2eTest, CapturedOtaNanSdfMultiAttributeWalk) {
    // 1. Local Subscriber for kServiceIdA4 + Local Solicited Publisher for kServiceIdB4.
    {
        const auto prog = BuildNanSdfFilterProgram({
            MakeSubscribe(kServiceIdA4, /*local_inst_id=*/1),
            MakeSolicitedPublish(kServiceIdB4),
        });
        NanSession session(prog);
        ASSERT_TRUE(session.valid());

        // Captured Publish SDFs with non-first SDAs at offsets 158 and 146 -> PASS.
        EXPECT_EQ(session.RunFrame(apf::kCapturedPublishSdaOffset158Pkt), kPass);
        EXPECT_EQ(session.RunFrame(apf::kCapturedPublishSdaOffset146Pkt), kPass);
        // Captured Active Subscribe SDF with Matching Filter -> PASS for Solicited Publisher.
        EXPECT_EQ(session.RunFrame(apf::kCapturedActiveSubscribeMfPkt), kPass);
        // Captured Publish SDF for unrelated kServiceId93 -> DROP.
        EXPECT_EQ(session.RunFrame(apf::kCapturedUnsolicitedPublishPkt), kDrop);

        // Non-NAN 802.11 Public Action frame passes unaffected via kCntPassNonNan.
        NanFrameHeader non_nan_hdr;
        non_nan_hdr.oui_type = 0x99u;
        EXPECT_EQ(session.RunFrame(BuildNanSdfFrame({}, non_nan_hdr)), kPass);

        // Frame carrying Proxy Meta attribute (0x33) passes via jtlveq (kCntPassProxyMeta).
        std::vector<uint8_t> proxy_attrs;
        AppendNanAttr(proxy_attrs, kNanAttrTypeProxyMeta, {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE});
        EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(proxy_attrs)), kPass);

        ExpectVerdictCounts(session, {.pass_match = 3,
                                      .drop_no_match = 1,
                                      .pass_non_nan = 1,
                                      .pass_proxy_meta = 1});
    }

    // 2. Captured Active Subscribe with Exclude Bloom Filter SRF (bf_idx=0):
    //    kExcludedOtaPublisherNmi is excluded (DROP), whereas kLocalNmi passes (PASS).
    {
        NanSession excluded_session(
            BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdA4,
                                                           &kExcludedOtaPublisherNmi)}));
        ASSERT_TRUE(excluded_session.valid());
        EXPECT_EQ(excluded_session.RunFrame(apf::kCapturedSubscribeBfIdx0Pkt), kDrop);
        ExpectVerdictCounts(excluded_session, {.drop_no_match = 1});

        NanSession allowed_session(
            BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdA4, &kLocalNmi)}));
        ASSERT_TRUE(allowed_session.valid());
        EXPECT_EQ(allowed_session.RunFrame(apf::kCapturedSubscribeBfIdx0Pkt), kPass);
        ExpectVerdictCounts(allowed_session, {.pass_match = 1});
    }
}

TEST(ApfGeneratorNanE2eTest, MultiSdaLoopAdvancingWithAddRegAndBothPolarities) {
    // Build a frame with two non-SDA attributes followed by three distinct SDAs:
    //   SDA #1: unrelated Publish (kServiceId93)
    //   SDA #2: Subscribe (kServiceIdB4)
    //   SDA #3: Follow-up (kServiceIdTarget)
    std::vector<uint8_t> attrs;
    AppendNanAttr(attrs, 0x00u, {0x40, 0x2A});  // Master Indication
    AppendNanAttr(attrs, 0x0Fu, {0x00, 0x09, 0x04, 0x14, 0x15, 0x22, 0x00, 0x00, 0x08});
    AppendNanAttr(attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kServiceId93, .inst_id = 1, .srv_ctrl = 0x00u}));
    AppendNanAttr(attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kServiceIdB4, .inst_id = 2, .srv_ctrl = 0x01u}));
    AppendNanAttr(
        attrs, kNanAttrTypeSda,
        MakeSdaPayload(
            {.srv_id = kServiceIdTarget, .inst_id = 3, .req_inst_id = 1, .srv_ctrl = 0x02u}));
    const auto multi_sda_frame = BuildNanSdfFrame(attrs);

    // Match SDA #2 (requires skipping non-SDA attrs + SDA #1 via add r0, r1).
    {
        NanSession session(BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdB4)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(multi_sda_frame), kPass);
        ExpectVerdictCounts(session, {.pass_match = 1});
    }

    // Match SDA #3 (requires advancing across both SDA #1 and SDA #2 via add r0, r1).
    {
        NanSession session(BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(multi_sda_frame), kPass);
        ExpectVerdictCounts(session, {.pass_match = 1});
    }

    // Match none -> loop exhausts all 3 SDAs and drops cleanly.
    {
        NanSession session(BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdA4)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(multi_sda_frame), kDrop);
        ExpectVerdictCounts(session, {.drop_no_match = 1});
    }

    // Verify jnansdane polarity end-to-end (jump to next_sda on ignore, fall through on match).
    {
        UniqueApfGenerator gen(apf_generator_alloc(GetNanInterpreterVersion(), kRamLen));
        ASSERT_NE(gen, nullptr);
        const apf_label lbl_loop = apf_gen_alloc_label(gen.get());
        const apf_label lbl_next = apf_gen_alloc_label(gen.get());
        ASSERT_NE(lbl_loop.id, APF_LABEL_INVALID.id);
        ASSERT_NE(lbl_next.id, APF_LABEL_INVALID.id);

        ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, static_cast<int32_t>(kNanAttrOffset)), 0);
        ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_loop), 0);
        ASSERT_EQ(apf_gen_add_jtlvne(gen.get(), apf_gen_cnt_drop_label(kCntDropNoMatch),
                                     kNanTlvConfig, kNanAttrTypeSda),
                  0);
        ASSERT_EQ(apf_gen_add_jnansdane(gen.get(), lbl_next, APF_SDA_CONFIG_ROLE_SUBSCRIBE,
                                        kServiceIdTarget.data(), /*local_inst_id=*/0, nullptr),
                  0);
        ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassNanMatch), 0);
        ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_next), 0);
        ASSERT_EQ(apf_gen_add_add_reg(gen.get(), APF_REG_R0), 0);
        ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        ASSERT_EQ(apf_gen_add_jmp(gen.get(), lbl_loop), 0);

        NanSession session(GenerateProgram(gen.get()));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(multi_sda_frame), kPass);
        EXPECT_EQ(session.RunFrame(apf::kCapturedUnsolicitedPublishPkt), kDrop);
        ExpectVerdictCounts(session, {.pass_match = 1, .drop_no_match = 1});
    }
}

TEST(ApfGeneratorNanE2eTest, SubscriberAndPublisherRolesInstanceIdAndFollowUp) {
    auto single_sda_frame = [](const SdaFields& fields) {
        std::vector<uint8_t> attrs;
        AppendNanAttr(attrs, kNanAttrTypeSda, MakeSdaPayload(fields));
        return BuildNanSdfFrame(attrs);
    };

    const auto solicited_publish =
        single_sda_frame({.inst_id = 3u, .req_inst_id = 7u, .srv_ctrl = 0x00u});
    const auto unsolicited_publish =
        single_sda_frame({.inst_id = 3u, .req_inst_id = 0u, .srv_ctrl = 0x00u});
    const auto subscribe_frame =
        single_sda_frame({.inst_id = 1u, .req_inst_id = 0u, .srv_ctrl = 0x01u});
    const auto followup_frame =
        single_sda_frame({.inst_id = 2u, .req_inst_id = 7u, .srv_ctrl = 0x02u});

    // Local Subscriber: wildcard (inst=0) matches Publish & Follow-up, rejects Subscribe.
    {
        NanSession sub_wildcard(BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget, 0)}));
        ASSERT_TRUE(sub_wildcard.valid());
        EXPECT_EQ(sub_wildcard.RunFrame(solicited_publish), kPass);
        EXPECT_EQ(sub_wildcard.RunFrame(followup_frame), kPass);
        EXPECT_EQ(sub_wildcard.RunFrame(subscribe_frame), kDrop);
        ExpectVerdictCounts(sub_wildcard, {.pass_match = 2, .drop_no_match = 1});
    }

    // Local Subscriber: specific local_inst_id=7 matches req_inst_id=7; local_inst_id=8 drops
    // solicited Publish for req_inst_id=7, but still passes Follow-up (ignores req_inst_id) and
    // unsolicited Publish (req_inst_id == 0).
    {
        NanSession sub_exact(BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget, 7)}));
        ASSERT_TRUE(sub_exact.valid());
        EXPECT_EQ(sub_exact.RunFrame(solicited_publish), kPass);
        EXPECT_EQ(sub_exact.RunFrame(followup_frame), kPass);
        ExpectVerdictCounts(sub_exact, {.pass_match = 2});

        NanSession sub_mismatch(BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget, 8)}));
        ASSERT_TRUE(sub_mismatch.valid());
        EXPECT_EQ(sub_mismatch.RunFrame(solicited_publish), kDrop);
        EXPECT_EQ(sub_mismatch.RunFrame(followup_frame), kPass);
        EXPECT_EQ(sub_mismatch.RunFrame(unsolicited_publish), kPass);
        ExpectVerdictCounts(sub_mismatch, {.pass_match = 2, .drop_no_match = 1});
    }

    // Local Unsolicited Publisher: passes Follow-up only; drops Subscribe and Publish.
    {
        NanSession unsol_pub(BuildNanSdfFilterProgram({MakeUnsolicitedPublish(kServiceIdTarget)}));
        ASSERT_TRUE(unsol_pub.valid());
        EXPECT_EQ(unsol_pub.RunFrame(subscribe_frame), kDrop);
        EXPECT_EQ(unsol_pub.RunFrame(solicited_publish), kDrop);
        EXPECT_EQ(unsol_pub.RunFrame(followup_frame), kPass);
        ExpectVerdictCounts(unsol_pub, {.pass_match = 1, .drop_no_match = 2});
    }

    // Local Solicited Publisher: passes Subscribe and Follow-up; drops Publish.
    {
        NanSession sol_pub(BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdTarget)}));
        ASSERT_TRUE(sol_pub.valid());
        EXPECT_EQ(sol_pub.RunFrame(subscribe_frame), kPass);
        EXPECT_EQ(sol_pub.RunFrame(followup_frame), kPass);
        EXPECT_EQ(sol_pub.RunFrame(solicited_publish), kDrop);
        ExpectVerdictCounts(sol_pub, {.pass_match = 2, .drop_no_match = 1});
    }
}

TEST(ApfGeneratorNanE2eTest, SrfMacAndBloomFilterWithOddOffsetNmiDedupSkip) {
    // 1. Place kLocalNmi at an ODD JMPDATA offset right after the 6-byte kNanSdfHeader:
    //    data[0..5] = kNanSdfHeader, data[6] = 0xAA, data[7..12] = kLocalNmi (odd offset 7!).
    //    The first jnansdaeq must skip the odd-offset match at @7, insert 1 pad byte (13 -> 14),
    //    and allocate a new even slot @14; the second jnansdaeq must deduplicate to @14.
    std::vector<uint8_t> odd_nmi_jmpdata = {0xAAu};
    odd_nmi_jmpdata.insert(odd_nmi_jmpdata.end(), kLocalNmi.begin(), kLocalNmi.end());
    const auto prog = BuildNanSdfFilterProgram(
        {
            MakeSolicitedPublish(kServiceIdTarget, &kLocalNmi),
            MakeSolicitedPublish(kServiceIdB4, &kLocalNmi),
        },
        {.pass_proxy_meta = false, .extra_jmpdata = odd_nmi_jmpdata});

    const auto disas = DisassembleProgram(prog);
    std::vector<std::string> jnansda_lines;
    for (const std::string& line : disas) {
        if (line.find("jnansdaeq") != std::string::npos) {
            jnansda_lines.push_back(line);
        }
    }
    ASSERT_EQ(jnansda_lines.size(), 2u);
    EXPECT_NE(jnansda_lines[0].find("nmi=@14[021122334455]"), std::string::npos);
    EXPECT_NE(jnansda_lines[1].find("nmi=@14[021122334455]"), std::string::npos);

    auto make_srf_frame = [](const std::array<uint8_t, 6>& srv_id, uint8_t msg_type,
                             const std::vector<uint8_t>& srf_field) {
        std::vector<uint8_t> attrs;
        AppendNanAttr(
            attrs, kNanAttrTypeSda,
            MakeSdaPayload({.srv_id = srv_id,
                            .inst_id = 1u,
                            .req_inst_id = 0u,
                            .srv_ctrl = static_cast<uint8_t>(msg_type | 0x08u),
                            .optional_fields = srf_field}));
        return BuildNanSdfFrame(attrs);
    };

    const auto include_sub_with_us = make_srf_frame(
        kServiceIdTarget, 0x01u, MakeSrfMacListField(/*include_mode=*/true, {kOtherNmi, kLocalNmi}));
    const auto include_sub_without_us = make_srf_frame(
        kServiceIdTarget, 0x01u, MakeSrfMacListField(/*include_mode=*/true, {kOtherNmi}));
    const auto exclude_sub_with_us = make_srf_frame(
        kServiceIdB4, 0x01u, MakeSrfMacListField(/*include_mode=*/false, {kOtherNmi, kLocalNmi}));
    const auto exclude_sub_without_us = make_srf_frame(
        kServiceIdB4, 0x01u, MakeSrfMacListField(/*include_mode=*/false, {kOtherNmi}));

    NanSession pub_session(prog);
    ASSERT_TRUE(pub_session.valid());
    EXPECT_EQ(pub_session.RunFrame(include_sub_with_us), kPass);
    EXPECT_EQ(pub_session.RunFrame(include_sub_without_us), kDrop);
    EXPECT_EQ(pub_session.RunFrame(exclude_sub_with_us), kDrop);
    EXPECT_EQ(pub_session.RunFrame(exclude_sub_without_us), kPass);
    ExpectVerdictCounts(pub_session, {.pass_match = 2, .drop_no_match = 2});

    // With SRF_ENABLE unset, an Exclude MAC list containing kLocalNmi is ignored -> PASS.
    NanSession no_srf_session(
        BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdB4, /*local_nmi=*/nullptr)}));
    ASSERT_TRUE(no_srf_session.valid());
    EXPECT_EQ(no_srf_session.RunFrame(exclude_sub_with_us), kPass);
    ExpectVerdictCounts(no_srf_session, {.pass_match = 1});

    // 2. Subscriber | SRF_ENABLE (config=0x09): SRF on Publish, Follow-up, and Include Bloom
    //    filter with bf_idx != 0 (bf_idx=2).
    const auto pub_srf_inc_us = make_srf_frame(
        kServiceIdTarget, 0x00u, MakeSrfMacListField(/*include_mode=*/true, {kLocalNmi}));
    const auto pub_srf_inc_other = make_srf_frame(
        kServiceIdTarget, 0x00u, MakeSrfMacListField(/*include_mode=*/true, {kOtherNmi}));
    const auto fu_srf_exc_us = make_srf_frame(
        kServiceIdTarget, 0x02u, MakeSrfMacListField(/*include_mode=*/false, {kLocalNmi}));
    const auto fu_srf_exc_other = make_srf_frame(
        kServiceIdTarget, 0x02u, MakeSrfMacListField(/*include_mode=*/false, {kOtherNmi}));
    const auto pub_bf_idx2_inc_us = make_srf_frame(
        kServiceIdTarget, 0x00u,
        MakeSrfBloomFilterField(kLocalNmi, /*bf_idx=*/2u, /*include_mode=*/true));
    // Same Bloom filter bytes stamped with wrong bf_idx=3 must NOT match kLocalNmi.
    auto pub_bf_wrong_idx = pub_bf_idx2_inc_us;
    ASSERT_EQ(pub_bf_wrong_idx[43], static_cast<uint8_t>((2u << 2u) | 0x03u));
    pub_bf_wrong_idx[43] = static_cast<uint8_t>((3u << 2u) | 0x03u);

    NanSession sub_srf_session(
        BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget, /*local_inst_id=*/0,
                                                &kLocalNmi)}));
    ASSERT_TRUE(sub_srf_session.valid());
    EXPECT_EQ(sub_srf_session.RunFrame(pub_srf_inc_us), kPass);
    EXPECT_EQ(sub_srf_session.RunFrame(pub_srf_inc_other), kDrop);
    EXPECT_EQ(sub_srf_session.RunFrame(fu_srf_exc_us), kDrop);
    EXPECT_EQ(sub_srf_session.RunFrame(fu_srf_exc_other), kPass);
    EXPECT_EQ(sub_srf_session.RunFrame(pub_bf_idx2_inc_us), kPass);
    EXPECT_EQ(sub_srf_session.RunFrame(pub_bf_wrong_idx), kDrop);
    ExpectVerdictCounts(sub_srf_session, {.pass_match = 3, .drop_no_match = 3});

    NanSession other_sub_srf_session(
        BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget, /*local_inst_id=*/0,
                                                &kOtherNmi)}));
    ASSERT_TRUE(other_sub_srf_session.valid());
    EXPECT_EQ(other_sub_srf_session.RunFrame(pub_bf_idx2_inc_us), kDrop);
    ExpectVerdictCounts(other_sub_srf_session, {.drop_no_match = 1});
}

TEST(ApfGeneratorNanE2eTest, RandomizedServiceIdReservedTypeAndOptionalFields) {
    // 1. Randomized Service ID (srv_ctrl & 0x80) with zeroed wire Service ID:
    //    passes for matching role, drops on wrong role or excluding SRF.
    std::vector<uint8_t> rand_pub_attrs;
    AppendNanAttr(rand_pub_attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kZeroServiceId, .inst_id = 1u, .srv_ctrl = 0x80u}));
    const auto rand_pub_frame = BuildNanSdfFrame(rand_pub_attrs);

    std::vector<uint8_t> rand_pub_srf_exc_attrs;
    AppendNanAttr(
        rand_pub_srf_exc_attrs, kNanAttrTypeSda,
        MakeSdaPayload({.srv_id = kZeroServiceId,
                        .inst_id = 1u,
                        .srv_ctrl = 0x88u,  // Publish | SRF | Randomized
                        .optional_fields = MakeSrfMacListField(/*include_mode=*/false,
                                                               {kLocalNmi})}));
    const auto rand_pub_srf_exc_frame = BuildNanSdfFrame(rand_pub_srf_exc_attrs);

    // 2. Reserved msg_type == 3 (srv_ctrl = 0x03) -> DROP for any role.
    std::vector<uint8_t> reserved_type_attrs;
    AppendNanAttr(reserved_type_attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kServiceIdTarget, .inst_id = 1u, .srv_ctrl = 0x03u}));
    const auto reserved_type_frame = BuildNanSdfFrame(reserved_type_attrs);

    // 3. Optional fields before SRF + SSI / Discovery Range Limited:
    //    srv_ctrl = Publish (0x00) | Matching Filter (0x04) | SRF (0x08) | SSI (0x10) |
    //               Discovery Range Limited (0x20) | Binding Bitmap (0x40) = 0x7C.
    std::vector<uint8_t> all_opt_fields = {
        0x12, 0x34,                    // Binding Bitmap (2B)
        0x04, 0x01, 0xAA, 0x01, 0xBB,  // Matching Filter (len=4)
    };
    const auto srf_inc_local = MakeSrfMacListField(/*include_mode=*/true, {kLocalNmi});
    all_opt_fields.insert(all_opt_fields.end(), srf_inc_local.begin(), srf_inc_local.end());
    all_opt_fields.insert(all_opt_fields.end(), {0x04, 0xDE, 0xAD, 0xBE, 0xEF});  // SSI (len=4)

    std::vector<uint8_t> all_opt_attrs;
    AppendNanAttr(all_opt_attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kServiceIdTarget,
                                  .inst_id = 3u,
                                  .srv_ctrl = 0x7Cu,
                                  .optional_fields = all_opt_fields}));
    const auto all_opt_frame = BuildNanSdfFrame(all_opt_attrs);

    // Local Subscriber (kLocalNmi): passes rand_pub & all_opt; drops rand_pub_srf_exc & reserved.
    {
        NanSession session(BuildNanSdfFilterProgram(
            {MakeSubscribe(kServiceIdTarget, /*local_inst_id=*/0, &kLocalNmi)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(rand_pub_frame), kPass);
        EXPECT_EQ(session.RunFrame(rand_pub_srf_exc_frame), kDrop);
        EXPECT_EQ(session.RunFrame(reserved_type_frame), kDrop);
        EXPECT_EQ(session.RunFrame(all_opt_frame), kPass);
        ExpectVerdictCounts(session, {.pass_match = 2, .drop_no_match = 2});
    }

    // Local Subscriber (kOtherNmi): drops all_opt because walked SRF includes only kLocalNmi.
    {
        NanSession session(BuildNanSdfFilterProgram(
            {MakeSubscribe(kServiceIdTarget, /*local_inst_id=*/0, &kOtherNmi)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(all_opt_frame), kDrop);
        ExpectVerdictCounts(session, {.drop_no_match = 1});
    }

    // Local Solicited Publisher: drops randomized Publish (wrong role) and reserved msg_type == 3.
    {
        NanSession session(
            BuildNanSdfFilterProgram({MakeSolicitedPublish(kServiceIdTarget, &kLocalNmi)}));
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunFrame(rand_pub_frame), kDrop);
        EXPECT_EQ(session.RunFrame(reserved_type_frame), kDrop);
        ExpectVerdictCounts(session, {.drop_no_match = 2});
    }
}

TEST(ApfGeneratorNanE2eTest, MalformedTlvOrderingProxyMetaAndNonSdfFrames) {
    const auto prog = BuildNanSdfFilterProgram({
        MakeSubscribe(kServiceIdTarget, /*local_inst_id=*/0, &kLocalNmi),
        MakeSolicitedPublish(kServiceIdB4, &kLocalNmi),
    });
    NanSession session(prog);
    ASSERT_TRUE(session.valid());

    const auto matching_pub_sda =
        MakeSdaPayload({.srv_id = kServiceIdTarget, .inst_id = 2u, .srv_ctrl = 0x00u});
    const auto non_matching_sda =
        MakeSdaPayload({.srv_id = kServiceId93, .inst_id = 1u, .srv_ctrl = 0x00u});

    // 1. Truncated TLV header (only 2 bytes remaining, needs 3 bytes) -> DROP.
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame({0x03, 0x09})), kDrop);

    // 2. Overrunning TLV followed by matching SDA -> stops walk cleanly and DROPs.
    std::vector<uint8_t> overrun_then_match = {0x0F, 0xFF, 0x00, 0x01, 0x02, 0x03};
    AppendNanAttr(overrun_then_match, kNanAttrTypeSda, matching_pub_sda);
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(overrun_then_match)), kDrop);

    // 3. Matching SDA followed by overrunning TLV -> matches SDA #1 and PASSes.
    std::vector<uint8_t> match_then_overrun;
    AppendNanAttr(match_then_overrun, kNanAttrTypeSda, matching_pub_sda);
    match_then_overrun.insert(match_then_overrun.end(), {0x0F, 0xFF, 0x00, 0x01});
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(match_then_overrun)), kPass);

    // 4. Malformed short SDA (8 B < 9 B) alone -> DROP; followed by valid matching SDA -> PASS.
    std::vector<uint8_t> short_sda_only;
    AppendNanAttr(short_sda_only, kNanAttrTypeSda,
                  {0x68, 0x53, 0x1C, 0x27, 0x7D, 0xCF, 0x01, 0x00});
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(short_sda_only)), kDrop);

    std::vector<uint8_t> short_then_valid = short_sda_only;
    AppendNanAttr(short_then_valid, kNanAttrTypeSda, matching_pub_sda);
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(short_then_valid)), kPass);

    // 5. Malformed SRF payload (declared SRF len 7 exceeds remaining bytes) -> DROP.
    std::vector<uint8_t> malformed_srf_attrs;
    AppendNanAttr(malformed_srf_attrs, kNanAttrTypeSda,
                  MakeSdaPayload({.srv_id = kServiceIdB4,
                                  .inst_id = 1u,
                                  .srv_ctrl = 0x09u,
                                  .optional_fields = {0x07, 0x02, 0x02}}));
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(malformed_srf_attrs)), kDrop);

    // 6. [non-matching SDA] + [Proxy Meta 0x33] -> PASS via kCntPassProxyMeta.
    std::vector<uint8_t> sda_then_proxy;
    AppendNanAttr(sda_then_proxy, kNanAttrTypeSda, non_matching_sda);
    AppendNanAttr(sda_then_proxy, kNanAttrTypeProxyMeta, {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE});
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(sda_then_proxy)), kPass);

    // 7. [SDA #1 excluded by SRF] + [SDA #2 matching] -> PASS via kCntPassNanMatch.
    std::vector<uint8_t> excluded_then_match;
    AppendNanAttr(
        excluded_then_match, kNanAttrTypeSda,
        MakeSdaPayload({.srv_id = kServiceIdB4,
                        .inst_id = 1u,
                        .srv_ctrl = 0x09u,
                        .optional_fields = MakeSrfMacListField(/*include_mode=*/false,
                                                               {kLocalNmi})}));
    AppendNanAttr(excluded_then_match, kNanAttrTypeSda, matching_pub_sda);
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(excluded_then_match)), kPass);

    // 8. Non-SDF / edge frames: NAF (OUI type 0x18) -> PASS (non-NAN), short (<30 B) -> PASS
    //    (non-NAN without exception), empty 30 B SDF -> DROP, unicast A1=kLocalNmi -> PASS.
    NanFrameHeader naf_hdr;
    naf_hdr.oui_type = 0x18u;
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame({}, naf_hdr)), kPass);

    const std::vector<uint8_t> short_frame(20u, 0xD0u);  // 14 <= 20 < 30
    EXPECT_EQ(session.RunFrame(short_frame), kPass);

    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame({})), kDrop);

    std::vector<uint8_t> unicast_attrs;
    AppendNanAttr(unicast_attrs, kNanAttrTypeSda, matching_pub_sda);
    NanFrameHeader unicast_hdr;
    unicast_hdr.a1 = kLocalNmi;
    EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(unicast_attrs, unicast_hdr)), kPass);

    ExpectVerdictCounts(session, {.pass_match = 4,
                                  .drop_no_match = 5,
                                  .pass_non_nan = 2,
                                  .pass_proxy_meta = 1});
}

TEST(ApfGeneratorNanE2eTest, ClusterIdFilteringWithFollowUpExemption) {
    const auto prog = BuildNanSdfFilterProgram(
        {
            MakeSubscribe(kServiceIdTarget),
            MakeSolicitedPublish(kServiceIdB4),
        },
        {.pass_proxy_meta = false, .sync_cluster_id = &kDefaultClusterId});
    NanSession session(prog);
    ASSERT_TRUE(session.valid());

    auto make_frame = [](const std::array<uint8_t, 6>& cluster_id,
                         const std::vector<SdaFields>& sdas) {
        std::vector<uint8_t> attrs;
        for (const SdaFields& s : sdas) {
            AppendNanAttr(attrs, kNanAttrTypeSda, MakeSdaPayload(s));
        }
        NanFrameHeader hdr;
        hdr.a3 = cluster_id;
        return BuildNanSdfFrame(attrs, hdr);
    };

    const SdaFields match_pub = {.srv_id = kServiceIdTarget, .inst_id = 1u, .srv_ctrl = 0x00u};
    const SdaFields match_sub = {.srv_id = kServiceIdB4, .inst_id = 1u, .srv_ctrl = 0x01u};
    const SdaFields match_fu = {.srv_id = kServiceIdTarget, .inst_id = 2u, .srv_ctrl = 0x02u};
    const SdaFields other_fu = {.srv_id = kServiceId93, .inst_id = 2u, .srv_ctrl = 0x02u};

    // Matching A3 cluster: Publish, Subscribe, and Follow-up all PASS.
    EXPECT_EQ(session.RunFrame(make_frame(kDefaultClusterId, {match_pub})), kPass);
    EXPECT_EQ(session.RunFrame(make_frame(kDefaultClusterId, {match_sub})), kPass);
    EXPECT_EQ(session.RunFrame(make_frame(kDefaultClusterId, {match_fu})), kPass);

    // Different A3 cluster: Publish & Subscribe DROP, matching Follow-up PASSes, unrelated
    // Follow-up DROPs, and [Publish + Follow-up] skips Publish and PASSes on Follow-up.
    EXPECT_EQ(session.RunFrame(make_frame(kOtherClusterId, {match_pub})), kDrop);
    EXPECT_EQ(session.RunFrame(make_frame(kOtherClusterId, {match_sub})), kDrop);
    EXPECT_EQ(session.RunFrame(make_frame(kOtherClusterId, {match_fu})), kPass);
    EXPECT_EQ(session.RunFrame(make_frame(kOtherClusterId, {other_fu})), kDrop);
    EXPECT_EQ(session.RunFrame(make_frame(kOtherClusterId, {match_pub, match_fu})), kPass);

    ExpectVerdictCounts(session, {.pass_match = 5, .drop_no_match = 3});
}

TEST(ApfGeneratorNanE2eTest, FailOpenAndWideJumpIntegration) {
    // 1. Instruction budget exhaustion: pad a frame with many non-matching SDAs so the TLV loop
    //    exceeds instructions_remaining (initialized to program_len) -> fail-open PASS + dump.
    {
        const auto prog = BuildNanSdfFilterProgram({MakeSubscribe(kServiceIdTarget)},
                                                   {.pass_proxy_meta = false});
        NanSession session(prog);
        ASSERT_TRUE(session.valid());

        std::vector<uint8_t> many_sdas;
        const auto miss_sda =
            MakeSdaPayload({.srv_id = kServiceId93, .inst_id = 1u, .srv_ctrl = 0x00u});
        for (int i = 0; i < 32; ++i) {
            AppendNanAttr(many_sdas, kNanAttrTypeSda, miss_sda);
        }
        EXPECT_EQ(session.RunFrame(BuildNanSdfFrame(many_sdas)), kPass);
        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
        EXPECT_EQ(session.ReadCounter(kCntPassNanMatch), 0u);
        EXPECT_EQ(session.ReadCounter(kCntDropNoMatch), 0u);
        session.ExpectExceptionBufferDumped();
    }

    // 2. jnansda* out-of-bounds [R0, R0 + R1) -> EXCEPTION (fail-open PASS + exception dump).
    {
        UniqueApfGenerator gen(apf_generator_alloc(GetNanInterpreterVersion(), kRamLen));
        ASSERT_NE(gen, nullptr);
        ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 100), 0);
        ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 20), 0);
        ASSERT_EQ(apf_gen_add_jnansdaeq(gen.get(), apf_gen_cnt_pass_label(kCntPassNanMatch),
                                        APF_SDA_CONFIG_ROLE_SUBSCRIBE, kServiceIdTarget.data(),
                                        /*local_inst_id=*/0, nullptr),
                  0);
        ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropNoMatch), 0);

        NanSession session(GenerateProgram(gen.get()));
        ASSERT_TRUE(session.valid());
        const std::vector<uint8_t> small_frame = BuildNanSdfFrame({0x00, 0x01, 0x02, 0x03});
        EXPECT_EQ(session.RunFrame(small_frame), kPass);
        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
        EXPECT_EQ(session.ReadCounter(kCntPassNanMatch), 0u);
        EXPECT_EQ(session.ReadCounter(kCntDropNoMatch), 0u);
        session.ExpectExceptionBufferDumped();
    }

    // 3. Wide (> 255 B) forward jump across 25 services verifies 2-byte jump width (len_field=2)
    //    for both JTLVMATCH (61) and JNANSDAMATCH (62).
    {
        constexpr size_t kNumServices = 25u;
        std::vector<LocalNanService> services;
        services.reserve(kNumServices);
        for (size_t i = 0; i < kNumServices; ++i) {
            std::array<uint8_t, 6> srv_id = {0x10, 0x20, 0x30, 0x40, 0x50,
                                             static_cast<uint8_t>(i + 1u)};
            services.push_back(MakeSubscribe(srv_id));
        }

        const auto prog = BuildNanSdfFilterProgram(services, {.pass_proxy_meta = false});
        ASSERT_GT(prog.size(), 260u);

        // Verify both jtlvne (opcode 61) and early jnansdaeq (opcode 62) encoded with len_field=2:
        // EXT_OPCODE(21) | len_field(2) | R=0 -> 0xAC (jtlvne); R=1 -> 0xAD (jnansdaeq).
        bool saw_wide_jtlvne = false;
        bool saw_wide_jnansdaeq = false;
        const uint32_t len = static_cast<uint32_t>(prog.size());
        for (uint32_t pc = 0; pc < len;) {
            const uint32_t prev_pc = pc;
            if (pc + 2u < len && prog[pc] == 0xACu && prog[pc + 1u] == 0x00u &&
                prog[pc + 2u] == 61u) {
                saw_wide_jtlvne = true;
            }
            if (pc + 2u < len && prog[pc] == 0xADu && prog[pc + 1u] == 0x00u &&
                prog[pc + 2u] == 62u) {
                saw_wide_jnansdaeq = true;
            }
            (void)apf_disassemble(prog.data(), len, &pc, true);
            ASSERT_GT(pc, prev_pc);
        }
        EXPECT_TRUE(saw_wide_jtlvne);
        EXPECT_TRUE(saw_wide_jnansdaeq);

        NanSession session(prog);
        ASSERT_TRUE(session.valid());

        auto make_pub = [](const std::array<uint8_t, 6>& srv_id) {
            std::vector<uint8_t> attrs;
            AppendNanAttr(attrs, kNanAttrTypeSda,
                          MakeSdaPayload({.srv_id = srv_id, .inst_id = 1u, .srv_ctrl = 0x00u}));
            return BuildNanSdfFrame(attrs);
        };
        EXPECT_EQ(session.RunFrame(make_pub(services.front().srv_id)), kPass);
        EXPECT_EQ(session.RunFrame(make_pub(services.back().srv_id)), kPass);
        EXPECT_EQ(session.RunFrame(make_pub(kServiceId93)), kDrop);
        ExpectVerdictCounts(session, {.pass_match = 2, .drop_no_match = 1});
    }
}

}  // namespace
