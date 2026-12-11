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

// Host end-to-end integration tests that generate real APFv6.1/APFv8 bytecode with
// libapfgenerator, install it into the real libapf interpreter, and verify packet verdicts,
// RAM counters, transmitted/injected frames, checksums, and timer callbacks on real packets.

#include "apf_generator.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

#include "apf_generator_e2e_test_utils.h"
#include "apf_interpreter.h"
#include "apflib.h"

extern "C" {
#include "test_buf_allocator.h"
}

namespace {

using apf_e2e_test::ExpectExceptionBufferZero;
using apf_e2e_test::GenerateProgram;
using apf_e2e_test::kDrop;
using apf_e2e_test::kPass;
using apf_e2e_test::ParseExceptionBufferSize;
using apf_e2e_test::UniqueApfGenerator;

constexpr uint32_t kRamLen = 4096u;
constexpr uint16_t kMaxTestCounters = 32u;

constexpr uint16_t kEthHeaderLen = 14u;
constexpr uint16_t kEthTypeIpv4 = 0x0800u;
constexpr uint16_t kEthTypeArp = 0x0806u;
constexpr uint16_t kEthTypeIpv6 = 0x86DDu;
constexpr uint16_t kEthTypeExperimental = 0x88B5u;

constexpr uint8_t kIpProtoTcp = 6u;
constexpr uint8_t kIpProtoUdp = 17u;
constexpr uint8_t kIpProtoIcmpv6 = 58u;

constexpr uint16_t kArpOpRequest = 1u;
constexpr uint16_t kArpOpReply = 2u;
constexpr uint16_t kMdnsPort = 5353u;
constexpr uint16_t kDhcpClientPort = 68u;

constexpr uint8_t kIcmpv6EchoRequest = 128u;
constexpr uint8_t kIcmpv6EchoReply = 129u;
constexpr uint8_t kIcmpv6RouterSolicitation = 133u;

constexpr std::array<uint8_t, 6> kOurMac = {0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
constexpr std::array<uint8_t, 6> kPeerMac = {0x02, 0x22, 0x33, 0x44, 0x55, 0x66};
constexpr std::array<uint8_t, 6> kBroadcastMac = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
constexpr std::array<uint8_t, 6> kMdnsV4Mac = {0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB};

constexpr std::array<uint8_t, 4> kOurIpv4 = {10, 0, 0, 1};
constexpr std::array<uint8_t, 4> kPeerIpv4 = {10, 0, 0, 2};
constexpr std::array<uint8_t, 4> kOtherIpv4 = {10, 0, 0, 99};
constexpr std::array<uint8_t, 4> kZeroIpv4 = {0, 0, 0, 0};
constexpr std::array<uint8_t, 4> kBroadcastIpv4 = {255, 255, 255, 255};
constexpr std::array<uint8_t, 4> kMdnsIpv4 = {224, 0, 0, 251};

constexpr std::array<uint8_t, 16> kOurIpv6Global = {
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};
constexpr std::array<uint8_t, 16> kOurIpv6LinkLocal = {
    0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};
constexpr std::array<uint8_t, 16> kPeerIpv6 = {
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
};
constexpr std::array<uint8_t, 16> kOtherIpv6 = {
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x99,
};
constexpr std::array<uint8_t, 16> kAllRoutersIpv6 = {
    0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
};

uint32_t LatestInterpreterVersion() {
    const uint32_t* versions = apf_supported_versions();
    uint32_t latest = 0;
    for (size_t i = 0; versions[i] != 0; ++i) {
        latest = versions[i];
    }
    return latest;
}

UniqueApfGenerator AllocGen(uint32_t version, uint32_t ram_len = kRamLen) {
    return UniqueApfGenerator(apf_generator_alloc(version, ram_len));
}

uint32_t Ipv4ToBeU32(const std::array<uint8_t, 4>& ip) {
    return (static_cast<uint32_t>(ip[0]) << 24u) | (static_cast<uint32_t>(ip[1]) << 16u) |
           (static_cast<uint32_t>(ip[2]) << 8u) | static_cast<uint32_t>(ip[3]);
}

void AppendBe16(std::vector<uint8_t>& out, uint16_t val) {
    out.push_back(static_cast<uint8_t>(static_cast<uint32_t>(val) >> 8u));
    out.push_back(static_cast<uint8_t>(val & 0xFFu));
}

void AppendBe32(std::vector<uint8_t>& out, uint32_t val) {
    out.push_back(static_cast<uint8_t>((val >> 24u) & 0xFFu));
    out.push_back(static_cast<uint8_t>((val >> 16u) & 0xFFu));
    out.push_back(static_cast<uint8_t>((val >> 8u) & 0xFFu));
    out.push_back(static_cast<uint8_t>(val & 0xFFu));
}

template <size_t N>
void AppendBytes(std::vector<uint8_t>& out, const std::array<uint8_t, N>& bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

void WriteBe16At(std::vector<uint8_t>& out, size_t offset, uint16_t val) {
    out[offset] = static_cast<uint8_t>(static_cast<uint32_t>(val) >> 8u);
    out[offset + 1] = static_cast<uint8_t>(val & 0xFFu);
}

uint16_t ReadBe16At(const std::vector<uint8_t>& buf, size_t offset) {
    if (offset + 2u > buf.size()) {
        ADD_FAILURE() << "ReadBe16At out of bounds: offset=" << offset << " size=" << buf.size();
        return 0u;
    }
    return static_cast<uint16_t>((static_cast<uint32_t>(buf[offset]) << 8u) |
                                 static_cast<uint32_t>(buf[offset + 1]));
}

// Independent RFC 1071 ones'-complement checksum over [data, data + len) with optional initial sum.
uint16_t OnesComplementChecksum(const uint8_t* data, size_t len, uint32_t init_sum = 0) {
    uint32_t sum = init_sum;
    for (size_t i = 0; i < len; ++i) {
        sum += static_cast<uint32_t>(data[i]) * ((i & 1u) ? 1u : 256u);
    }
    while (sum >> 16u) {
        sum = (sum & 0xFFFFu) + (sum >> 16u);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint16_t VerifyIpv4HeaderChecksum(const std::vector<uint8_t>& pkt) {
    if (pkt.size() < kEthHeaderLen + 20u) {
        ADD_FAILURE() << "Truncated IPv4 header: size=" << pkt.size();
        return 0xFFFFu;
    }
    const size_t ihl = static_cast<size_t>(pkt[kEthHeaderLen] & 0x0Fu) * 4u;
    if (ihl < 20u || kEthHeaderLen + ihl > pkt.size()) {
        ADD_FAILURE() << "Invalid IPv4 IHL=" << ihl << " for size=" << pkt.size();
        return 0xFFFFu;
    }
    return OnesComplementChecksum(pkt.data() + kEthHeaderLen, ihl);
}

uint16_t VerifyIpv4UdpChecksum(const std::vector<uint8_t>& pkt) {
    if (pkt.size() < kEthHeaderLen + 20u) {
        ADD_FAILURE() << "Truncated IPv4/UDP packet: size=" << pkt.size();
        return 0xFFFFu;
    }
    const size_t ihl = static_cast<size_t>(pkt[kEthHeaderLen] & 0x0Fu) * 4u;
    if (ihl < 20u || kEthHeaderLen + ihl + 8u > pkt.size()) {
        ADD_FAILURE() << "Invalid IPv4/UDP header bounds: ihl=" << ihl << " size=" << pkt.size();
        return 0xFFFFu;
    }
    const size_t udp_ofs = kEthHeaderLen + ihl;
    const uint16_t udp_len = ReadBe16At(pkt, udp_ofs + 4u);
    if (udp_len < 8u || udp_ofs + udp_len > pkt.size()) {
        ADD_FAILURE() << "Invalid UDP length=" << udp_len << " at ofs=" << udp_ofs
                      << " size=" << pkt.size();
        return 0xFFFFu;
    }
    uint32_t pseudo = static_cast<uint32_t>(kIpProtoUdp) + static_cast<uint32_t>(udp_len);
    for (size_t i = 0; i < 8; i += 2) {
        pseudo += ReadBe16At(pkt, kEthHeaderLen + 12u + i);
    }
    return OnesComplementChecksum(pkt.data() + udp_ofs, udp_len, pseudo);
}

uint16_t VerifyIpv6Icmpv6Checksum(const std::vector<uint8_t>& pkt) {
    constexpr size_t kIcmpOfs = kEthHeaderLen + 40u;
    if (pkt.size() < kIcmpOfs) {
        ADD_FAILURE() << "Truncated IPv6 header: size=" << pkt.size();
        return 0xFFFFu;
    }
    const uint16_t payload_len = ReadBe16At(pkt, kEthHeaderLen + 4u);
    if (kIcmpOfs + payload_len > pkt.size()) {
        ADD_FAILURE() << "Invalid IPv6 payload_len=" << payload_len << " for size=" << pkt.size();
        return 0xFFFFu;
    }
    uint32_t pseudo = static_cast<uint32_t>(kIpProtoIcmpv6) + static_cast<uint32_t>(payload_len);
    for (size_t i = 0; i < 32; i += 2) {
        pseudo += ReadBe16At(pkt, kEthHeaderLen + 8u + i);
    }
    return OnesComplementChecksum(pkt.data() + kIcmpOfs, payload_len, pseudo);
}

struct CapturedPacket {
    std::vector<uint8_t> bytes;
    bool ingress;
    uint8_t tx_type;
};

std::vector<CapturedPacket> ConsumeCapturedPackets() {
    std::vector<CapturedPacket> result;
    packet_buffer* cur = head;
    while (cur != nullptr) {
        packet_buffer* next = cur->next;
        result.push_back(CapturedPacket{
            std::vector<uint8_t>(cur->data, cur->data + cur->len),
            cur->ingress,
            cur->tx_type,
        });
        free(cur);
        cur = next;
    }
    head = nullptr;
    tail = nullptr;
    return result;
}

std::optional<std::pair<uint32_t, uint32_t>> ConsumeSetTimerCall() {
    if (!apf_test_set_timer_called) {
        return std::nullopt;
    }
    apf_test_set_timer_called = false;
    return std::make_pair(apf_test_timer_relative_ticks, apf_test_timer_precision_ticks);
}

void ResetTestEnvironment() {
    (void)ConsumeCapturedPackets();
    apf_test_set_timer_called = false;
    apf_test_timer_relative_ticks = 0;
    apf_test_timer_precision_ticks = 0;
    apf_test_tx_dscp = 0;
    apf_test_set_time_in_ticks(0);
}

class ApfSession {
  public:
    explicit ApfSession(const std::vector<uint8_t>& program, uint32_t ram_len = kRamLen)
        : state_(apf_session_create(nullptr, program.data(),
                                    static_cast<uint32_t>(program.size()), ram_len)),
          program_len_(static_cast<uint32_t>(program.size())),
          except_buf_sz_(ParseExceptionBufferSize(program)) {}

    ApfSession(const ApfSession&) = delete;
    ApfSession& operator=(const ApfSession&) = delete;

    ~ApfSession() {
        if (state_ != nullptr) {
            apf_session_destroy(state_);
        }
    }

    bool valid() const { return state_ != nullptr && except_buf_sz_ > 0u; }

    int RunPacket(const std::vector<uint8_t>& packet, uint32_t filter_age_16384ths = 0) {
        return apf_session_run_packet(state_, packet.data(),
                                      static_cast<uint32_t>(packet.size()),
                                      filter_age_16384ths);
    }

    void Suspend() { apf_session_suspend(state_); }
    void Resume() { apf_session_resume(state_); }

    uint32_t ReadCounter(uint16_t counter_id) const {
        if (counter_id < 1u || counter_id > kMaxTestCounters) {
            ADD_FAILURE() << "counter_id out of range: " << counter_id;
            return 0u;
        }
        std::vector<uint8_t> tail_bytes(kMaxTestCounters * sizeof(uint32_t), 0);
        if (apf_session_read_data(state_, tail_bytes.data(),
                                  static_cast<uint32_t>(tail_bytes.size())) != 0) {
            ADD_FAILURE() << "apf_session_read_data failed";
            return 0u;
        }
        uint32_t value = 0;
        const size_t byte_ofs = tail_bytes.size() - static_cast<size_t>(counter_id) * 4u;
        std::memcpy(&value, tail_bytes.data() + byte_ofs, sizeof(value));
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
        const uint32_t actual_ram_len = apf_session_get_ram_size(state_);
        if (static_cast<size_t>(program_len_) + except_buf_sz_ > actual_ram_len) {
            ADD_FAILURE() << "EXCEPTIONBUFFER out of RAM bounds: prog=" << program_len_
                          << " except_buf_sz=" << except_buf_sz_
                          << " actual_ram_len=" << actual_ram_len;
            return {};
        }
        // Reading all actual_ram_len bytes starts at offset 0 of state->ram even when
        // apf_enable() rounds actual_ram_len up to APF_MEMORY_ALLOCATION_GRANULARITY.
        std::vector<uint8_t> ram(actual_ram_len, 0);
        if (apf_session_read_data(state_, ram.data(), actual_ram_len) != 0) {
            ADD_FAILURE() << "apf_session_read_data failed";
            return {};
        }
        return std::vector<uint8_t>(ram.data() + program_len_,
                                    ram.data() + program_len_ + except_buf_sz_);
    }

    struct apf_state* state_;
    uint32_t program_len_;
    uint16_t except_buf_sz_;
};

// Executes APFv6.1 bytecode directly on apfv61__apf_run via apf_run_generic() while persisting
// counters and the EXCEPTIONBUFFER region across packets like ApfSession.
class ApfV61Session {
  public:
    explicit ApfV61Session(const std::vector<uint8_t>& program, uint32_t ram_len = kRamLen)
        : ram_(ram_len / sizeof(uint32_t), 0),
          program_len_(static_cast<uint32_t>(program.size())),
          ram_len_(ram_len),
          except_buf_sz_(ParseExceptionBufferSize(program)) {
        if ((ram_len % sizeof(uint32_t)) == 0u && program_len_ <= ram_len_) {
            std::memcpy(ram_.data(), program.data(), program_len_);
            valid_ = (except_buf_sz_ > 0u &&
                      static_cast<size_t>(program_len_) + except_buf_sz_ <= ram_len_);
        }
    }

    bool valid() const { return valid_; }

    int RunPacket(const std::vector<uint8_t>& packet, uint32_t filter_age_16384ths = 0) {
        return apf_run_generic(APF_VERSION_61, ram_.data(), program_len_, ram_len_, packet.data(),
                               static_cast<uint32_t>(packet.size()), filter_age_16384ths);
    }

    uint32_t ReadCounter(uint16_t counter_id) const {
        if (counter_id < 1u || counter_id > ram_.size()) {
            ADD_FAILURE() << "counter_id out of range: " << counter_id;
            return 0u;
        }
        return ram_[ram_.size() - counter_id];
    }

    void ExpectNoExceptionBuffer() const {
        const auto* ram_bytes = reinterpret_cast<const uint8_t*>(ram_.data());
        ExpectExceptionBufferZero(ram_bytes + program_len_, except_buf_sz_);
    }

    void ExpectExceptionBufferDumped() const {
        const auto* ram_bytes = reinterpret_cast<const uint8_t*>(ram_.data());
        apf_e2e_test::ExpectExceptionBufferDumped(ram_bytes + program_len_, except_buf_sz_);
    }

  private:
    std::vector<uint32_t> ram_;
    uint32_t program_len_;
    uint32_t ram_len_;
    uint16_t except_buf_sz_;
    bool valid_ = false;
};

std::vector<uint8_t> BuildArpPacket(const std::array<uint8_t, 6>& eth_dst,
                                    const std::array<uint8_t, 6>& eth_src, uint16_t opcode,
                                    const std::array<uint8_t, 6>& sha,
                                    const std::array<uint8_t, 4>& spa,
                                    const std::array<uint8_t, 6>& tha,
                                    const std::array<uint8_t, 4>& tpa,
                                    uint16_t htype = 1u, uint16_t ptype = kEthTypeIpv4) {
    std::vector<uint8_t> pkt;
    pkt.reserve(42);
    AppendBytes(pkt, eth_dst);
    AppendBytes(pkt, eth_src);
    AppendBe16(pkt, kEthTypeArp);
    AppendBe16(pkt, htype);
    AppendBe16(pkt, ptype);
    pkt.push_back(6u);
    pkt.push_back(4u);
    AppendBe16(pkt, opcode);
    AppendBytes(pkt, sha);
    AppendBytes(pkt, spa);
    AppendBytes(pkt, tha);
    AppendBytes(pkt, tpa);
    return pkt;
}

std::vector<uint8_t> BuildIpv4UdpPacket(const std::array<uint8_t, 6>& eth_dst,
                                        const std::array<uint8_t, 6>& eth_src,
                                        const std::array<uint8_t, 4>& src_ip,
                                        const std::array<uint8_t, 4>& dst_ip,
                                        uint16_t sport, uint16_t dport,
                                        const std::vector<uint8_t>& payload,
                                        const std::vector<uint8_t>& ip_options = {}) {
    EXPECT_EQ(ip_options.size() % 4u, 0u);
    const uint16_t ihl = static_cast<uint16_t>(20u + ip_options.size());
    const uint16_t udp_len = static_cast<uint16_t>(8u + payload.size());
    const uint16_t ip_total_len = static_cast<uint16_t>(ihl + udp_len);

    std::vector<uint8_t> pkt;
    pkt.reserve(kEthHeaderLen + ip_total_len);
    AppendBytes(pkt, eth_dst);
    AppendBytes(pkt, eth_src);
    AppendBe16(pkt, kEthTypeIpv4);

    pkt.push_back(static_cast<uint8_t>(0x40u | (ihl / 4u)));
    pkt.push_back(0x00u);  // DSCP/ECN
    AppendBe16(pkt, ip_total_len);
    AppendBe16(pkt, 0x1234u);  // Identification
    AppendBe16(pkt, 0x4000u);  // DF, frag offset 0
    pkt.push_back(64u);        // TTL
    pkt.push_back(kIpProtoUdp);
    AppendBe16(pkt, 0u);  // Checksum placeholder
    AppendBytes(pkt, src_ip);
    AppendBytes(pkt, dst_ip);
    pkt.insert(pkt.end(), ip_options.begin(), ip_options.end());

    const uint16_t ip_csum = OnesComplementChecksum(pkt.data() + kEthHeaderLen, ihl);
    WriteBe16At(pkt, kEthHeaderLen + 10u, ip_csum);

    const size_t udp_ofs = pkt.size();
    AppendBe16(pkt, sport);
    AppendBe16(pkt, dport);
    AppendBe16(pkt, udp_len);
    AppendBe16(pkt, 0u);  // UDP checksum placeholder
    pkt.insert(pkt.end(), payload.begin(), payload.end());

    uint32_t pseudo = static_cast<uint32_t>(kIpProtoUdp) + static_cast<uint32_t>(udp_len);
    for (size_t i = 0; i < 8; i += 2) {
        pseudo += ReadBe16At(pkt, kEthHeaderLen + 12u + i);
    }
    uint16_t udp_csum = OnesComplementChecksum(pkt.data() + udp_ofs, udp_len, pseudo);
    if (udp_csum == 0u) udp_csum = 0xFFFFu;
    WriteBe16At(pkt, udp_ofs + 6u, udp_csum);
    return pkt;
}

std::vector<uint8_t> BuildIpv4TcpPacket(const std::array<uint8_t, 6>& eth_dst,
                                        const std::array<uint8_t, 6>& eth_src,
                                        const std::array<uint8_t, 4>& src_ip,
                                        const std::array<uint8_t, 4>& dst_ip,
                                        uint16_t sport, uint16_t dport) {
    constexpr uint16_t kTcpLen = 20u;
    constexpr uint16_t kIpTotalLen = 20u + kTcpLen;
    std::vector<uint8_t> pkt;
    pkt.reserve(kEthHeaderLen + kIpTotalLen);
    AppendBytes(pkt, eth_dst);
    AppendBytes(pkt, eth_src);
    AppendBe16(pkt, kEthTypeIpv4);

    pkt.push_back(0x45u);
    pkt.push_back(0x00u);
    AppendBe16(pkt, kIpTotalLen);
    AppendBe16(pkt, 0x0001u);
    AppendBe16(pkt, 0x4000u);
    pkt.push_back(64u);
    pkt.push_back(kIpProtoTcp);
    AppendBe16(pkt, 0u);
    AppendBytes(pkt, src_ip);
    AppendBytes(pkt, dst_ip);
    WriteBe16At(pkt, kEthHeaderLen + 10u, OnesComplementChecksum(pkt.data() + kEthHeaderLen, 20u));

    AppendBe16(pkt, sport);
    AppendBe16(pkt, dport);
    AppendBe32(pkt, 0x01020304u);  // seq
    AppendBe32(pkt, 0u);           // ack
    pkt.push_back(0x50u);          // data offset 20B
    pkt.push_back(0x02u);          // SYN
    AppendBe16(pkt, 65535u);       // window
    AppendBe16(pkt, 0u);           // checksum
    AppendBe16(pkt, 0u);           // urgent
    return pkt;
}

std::vector<uint8_t> BuildIpv6Packet(const std::array<uint8_t, 6>& eth_dst,
                                     const std::array<uint8_t, 6>& eth_src,
                                     const std::array<uint8_t, 16>& src_ip,
                                     const std::array<uint8_t, 16>& dst_ip,
                                     uint8_t next_hdr, uint8_t hop_limit, uint8_t dscp,
                                     const std::vector<uint8_t>& l4_payload) {
    const uint16_t payload_len = static_cast<uint16_t>(l4_payload.size());
    std::vector<uint8_t> pkt;
    pkt.reserve(kEthHeaderLen + 40u + payload_len);
    AppendBytes(pkt, eth_dst);
    AppendBytes(pkt, eth_src);
    AppendBe16(pkt, kEthTypeIpv6);

    const uint32_t vtf = (6u << 28u) | ((static_cast<uint32_t>(dscp) & 0x3Fu) << 22u);
    AppendBe32(pkt, vtf);
    AppendBe16(pkt, payload_len);
    pkt.push_back(next_hdr);
    pkt.push_back(hop_limit);
    AppendBytes(pkt, src_ip);
    AppendBytes(pkt, dst_ip);
    pkt.insert(pkt.end(), l4_payload.begin(), l4_payload.end());
    return pkt;
}

std::vector<uint8_t> BuildIcmpv6EchoPacket(const std::array<uint8_t, 6>& eth_dst,
                                           const std::array<uint8_t, 6>& eth_src,
                                           const std::array<uint8_t, 16>& src_ip,
                                           const std::array<uint8_t, 16>& dst_ip,
                                           uint8_t type, uint8_t dscp, uint16_t id, uint16_t seq,
                                           const std::vector<uint8_t>& echo_data) {
    std::vector<uint8_t> icmp;
    icmp.push_back(type);
    icmp.push_back(0u);  // code
    AppendBe16(icmp, 0u);  // checksum placeholder
    AppendBe16(icmp, id);
    AppendBe16(icmp, seq);
    icmp.insert(icmp.end(), echo_data.begin(), echo_data.end());

    std::vector<uint8_t> pkt =
        BuildIpv6Packet(eth_dst, eth_src, src_ip, dst_ip, kIpProtoIcmpv6, 64u, dscp, icmp);
    const uint16_t csum = VerifyIpv6Icmpv6Checksum(pkt);
    WriteBe16At(pkt, kEthHeaderLen + 40u + 2u, csum);
    return pkt;
}

// Encodes a single DNS query packet with one question (RFC 1035).
std::vector<uint8_t> BuildDnsQueryPayload(const std::vector<uint8_t>& encoded_qname,
                                          uint16_t qtype) {
    std::vector<uint8_t> dns = {
        0x00, 0x00,  // Transaction ID
        0x00, 0x00,  // Standard query
        0x00, 0x01,  // QDCOUNT = 1
        0x00, 0x00,  // ANCOUNT = 0
        0x00, 0x00,  // NSCOUNT = 0
        0x00, 0x00,  // ARCOUNT = 0
    };
    dns.insert(dns.end(), encoded_qname.begin(), encoded_qname.end());
    AppendBe16(dns, qtype);
    AppendBe16(dns, 0x0001u);  // QCLASS = IN
    return dns;
}

// Encodes an mDNS response packet with one answer record (RFC 1035).
std::vector<uint8_t> BuildDnsReplyPayload(const std::vector<uint8_t>& encoded_name,
                                          uint16_t rr_type, const std::vector<uint8_t>& rdata) {
    std::vector<uint8_t> dns = {
        0x00, 0x00,  // Transaction ID
        0x84, 0x00,  // Standard query response, authoritative
        0x00, 0x00,  // QDCOUNT = 0
        0x00, 0x01,  // ANCOUNT = 1
        0x00, 0x00,  // NSCOUNT = 0
        0x00, 0x00,  // ARCOUNT = 0
    };
    dns.insert(dns.end(), encoded_name.begin(), encoded_name.end());
    AppendBe16(dns, rr_type);
    AppendBe16(dns, 0x0001u);  // CLASS = IN
    AppendBe32(dns, 120u);     // TTL = 120 s
    AppendBe16(dns, static_cast<uint16_t>(rdata.size()));
    dns.insert(dns.end(), rdata.begin(), rdata.end());
    return dns;
}

class ApfGeneratorE2eTest : public ::testing::Test {
  protected:
    void SetUp() override { ResetTestEnvironment(); }
    void TearDown() override { ResetTestEnvironment(); }
};

TEST_F(ApfGeneratorE2eTest, ArpFilteringAndReplyOffload) {
    constexpr uint16_t kCntDropArpNonIpv4 = 7u;
    constexpr uint16_t kCntDropArpUnknown = 8u;
    constexpr uint16_t kCntDropArpReplySpaZero = 9u;
    constexpr uint16_t kCntPassArpUnicastReply = 10u;
    constexpr uint16_t kCntDropArpBroadcastReply = 11u;
    constexpr uint16_t kCntDropArpOtherHost = 12u;
    constexpr uint16_t kCntDropArpRequestReplied = 13u;
    constexpr uint16_t kCntPassNonArp = 14u;

    const uint8_t kArpIpv4Header[6] = {0x00, 0x01, 0x08, 0x00, 0x06, 0x04};
    const uint8_t kFixedArpReplyHeader[10] = {
        0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
    };

    auto gen = AllocGen(APF_VERSION_61);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_check_arp_request = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_check_arp_request.id, APF_LABEL_INVALID.id);

    // Non-ARP traffic passes cleanly.
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeArp, apf_gen_cnt_pass_label(kCntPassNonArp)), 0);

    // Validate Ethernet/IPv4 ARP header via JBSPTRMATCH at fixed offset 14.
    ASSERT_EQ(apf_gen_add_jbsne_at_offset(gen.get(), 14,
                                          apf_gen_cnt_drop_label(kCntDropArpNonIpv4),
                                          kArpIpv4Header, sizeof(kArpIpv4Header)),
              0);

    // Dispatch ARP Request vs Reply.
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 20), 0);
    ASSERT_EQ(apf_gen_add_jeq(gen.get(), kArpOpRequest, lbl_check_arp_request), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kArpOpReply, apf_gen_cnt_drop_label(kCntDropArpUnknown)),
              0);

    // ARP Reply: drop SPA == 0.0.0.0; pass unicast reply; drop broadcast reply.
    ASSERT_EQ(apf_gen_add_ldw(gen.get(), APF_REG_R0, 28), 0);
    ASSERT_EQ(apf_gen_add_jeq(gen.get(), 0, apf_gen_cnt_drop_label(kCntDropArpReplySpaZero)), 0);
    ASSERT_EQ(apf_gen_add_jbsne_at_offset(gen.get(), 0,
                                          apf_gen_cnt_pass_label(kCntPassArpUnicastReply),
                                          kBroadcastMac.data(), kBroadcastMac.size()),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropArpBroadcastReply), 0);

    // ARP Request: drop if TPA != our IPv4, else construct and transmit a 60-byte ARP Reply.
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_check_arp_request), 0);
    ASSERT_EQ(apf_gen_add_ldw(gen.get(), APF_REG_R0, 38), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), Ipv4ToBeU32(kOurIpv4),
                              apf_gen_cnt_drop_label(kCntDropArpOtherHost)),
              0);
    ASSERT_EQ(apf_gen_add_allocate(gen.get(), 60), 0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 6, 6), 0);  // Dst MAC = requester MAC
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kOurMac.data(), kOurMac.size()), 0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kFixedArpReplyHeader, sizeof(kFixedArpReplyHeader)),
              0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kOurMac.data(), kOurMac.size()), 0);
    ASSERT_EQ(apf_gen_add_write_u32(gen.get(), Ipv4ToBeU32(kOurIpv4)), 0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 6, 6), 0);   // THA = requester MAC
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 28, 4), 0);  // TPA = requester IPv4
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_TX_BUF_OFFSET), 0);
    ASSERT_EQ(apf_gen_add_add(gen.get(), APF_REG_R0, 18), 0);  // 42 + 18 = 60B min Ethernet frame
    ASSERT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R0, APF_MEM_TX_BUF_OFFSET), 0);
    ASSERT_EQ(apf_gen_add_transmit_without_csum(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropArpRequestReplied), 0);

    const std::vector<uint8_t> program = GenerateProgram(gen.get());
    std::vector<uint8_t> expected_reply = BuildArpPacket(
        kPeerMac, kOurMac, kArpOpReply, kOurMac, kOurIpv4, kPeerMac, kPeerIpv4);
    expected_reply.resize(60, 0u);

    const std::vector<uint8_t> arp_req_for_us = BuildArpPacket(
        kBroadcastMac, kPeerMac, kArpOpRequest, kPeerMac, kPeerIpv4,
        {0, 0, 0, 0, 0, 0}, kOurIpv4);
    const std::vector<uint8_t> arp_req_other_host = BuildArpPacket(
        kBroadcastMac, kPeerMac, kArpOpRequest, kPeerMac, kPeerIpv4,
        {0, 0, 0, 0, 0, 0}, kOtherIpv4);
    const std::vector<uint8_t> arp_reply_spa_zero = BuildArpPacket(
        kOurMac, kPeerMac, kArpOpReply, kPeerMac, kZeroIpv4, kOurMac, kOurIpv4);
    const std::vector<uint8_t> arp_unicast_reply = BuildArpPacket(
        kOurMac, kPeerMac, kArpOpReply, kPeerMac, kPeerIpv4, kOurMac, kOurIpv4);
    const std::vector<uint8_t> arp_bcast_reply = BuildArpPacket(
        kBroadcastMac, kPeerMac, kArpOpReply, kPeerMac, kPeerIpv4, kBroadcastMac, kOurIpv4);
    const std::vector<uint8_t> arp_unknown_op = BuildArpPacket(
        kBroadcastMac, kPeerMac, 3u, kPeerMac, kPeerIpv4, kOurMac, kOurIpv4);
    const std::vector<uint8_t> arp_non_ipv4 = BuildArpPacket(
        kBroadcastMac, kPeerMac, kArpOpRequest, kPeerMac, kPeerIpv4,
        {0, 0, 0, 0, 0, 0}, kOurIpv4, /*htype=*/1u, /*ptype=*/kEthTypeIpv6);
    const std::vector<uint8_t> non_arp_pkt =
        BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 12345u, 443u);

    auto run_arp_suite = [&](auto& session) {
        ASSERT_TRUE(session.valid());

        EXPECT_EQ(session.RunPacket(arp_req_for_us), kDrop);
        const auto tx = ConsumeCapturedPackets();
        ASSERT_EQ(tx.size(), 1u);
        EXPECT_FALSE(tx[0].ingress);
        EXPECT_EQ(tx[0].tx_type, static_cast<uint8_t>(UNICAST_RETURN));
        EXPECT_EQ(tx[0].bytes, expected_reply);

        EXPECT_EQ(session.RunPacket(arp_req_other_host), kDrop);
        EXPECT_EQ(session.RunPacket(arp_reply_spa_zero), kDrop);
        EXPECT_EQ(session.RunPacket(arp_unicast_reply), kPass);
        EXPECT_EQ(session.RunPacket(arp_bcast_reply), kDrop);
        EXPECT_EQ(session.RunPacket(arp_unknown_op), kDrop);
        EXPECT_EQ(session.RunPacket(arp_non_ipv4), kDrop);
        EXPECT_EQ(session.RunPacket(non_arp_pkt), kPass);
        EXPECT_TRUE(ConsumeCapturedPackets().empty());

        const uint32_t c_replied = session.ReadCounter(kCntDropArpRequestReplied);
        const uint32_t c_other = session.ReadCounter(kCntDropArpOtherHost);
        const uint32_t c_bcast_reply = session.ReadCounter(kCntDropArpBroadcastReply);
        const uint32_t c_spa_zero = session.ReadCounter(kCntDropArpReplySpaZero);
        const uint32_t c_unicast_reply = session.ReadCounter(kCntPassArpUnicastReply);
        const uint32_t c_unknown = session.ReadCounter(kCntDropArpUnknown);
        const uint32_t c_non_ipv4 = session.ReadCounter(kCntDropArpNonIpv4);
        const uint32_t c_non_arp = session.ReadCounter(kCntPassNonArp);

        EXPECT_EQ(session.ReadCounter(APF_COUNTER_ENDIANNESS), 0x12345678u);
        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 8u);
        EXPECT_EQ(c_replied, 1u);
        EXPECT_EQ(c_other, 1u);
        EXPECT_EQ(c_bcast_reply, 1u);
        EXPECT_EQ(c_spa_zero, 1u);
        EXPECT_EQ(c_unicast_reply, 1u);
        EXPECT_EQ(c_unknown, 1u);
        EXPECT_EQ(c_non_ipv4, 1u);
        EXPECT_EQ(c_non_arp, 1u);
        EXPECT_EQ(c_replied + c_other + c_bcast_reply + c_spa_zero + c_unicast_reply +
                      c_unknown + c_non_ipv4 + c_non_arp,
                  session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
        session.ExpectNoExceptionBuffer();
    };

    // Verify all 8 packets on both the next/ interpreter session and APFv6.1 (apfv61__apf_run).
    {
        ApfSession session(program);
        run_arp_suite(session);
    }
    {
        ApfV61Session session(program);
        run_arp_suite(session);
    }
}

TEST_F(ApfGeneratorE2eTest, Ipv4UdpTcpAndIndexedHeaderFiltering) {
    constexpr uint16_t kCntPassNonIpv4 = 7u;
    constexpr uint16_t kCntDropInvalidIpv4 = 8u;
    constexpr uint16_t kCntPassDhcp = 9u;
    constexpr uint16_t kCntDropL2Broadcast = 10u;
    constexpr uint16_t kCntDropBcastBadBootp = 11u;
    constexpr uint16_t kCntDropNbns = 12u;
    constexpr uint16_t kCntPassIpv4Frag = 13u;
    constexpr uint16_t kCntPassStandbyPort = 14u;
    constexpr uint16_t kCntDropStandby = 15u;
    constexpr uint16_t kCntPassIpv4Unicast = 16u;

    const uint32_t kNbnsPorts[2] = {137u, 138u};
    const uint32_t kAllowedStandbyTcpPorts[2] = {443u, 5228u};

    auto gen = AllocGen(APF_VERSION_61);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_not_broadcast = apf_gen_alloc_label(gen.get());
    const apf_label lbl_check_tcp = apf_gen_alloc_label(gen.get());
    const apf_label lbl_not_suspended = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_not_broadcast.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_check_tcp.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_not_suspended.id, APF_LABEL_INVALID.id);

    // Require IPv4 EtherType and valid version=4, IHL >= 5 ([0x45..0x4F]).
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeIpv4, apf_gen_cnt_pass_label(kCntPassNonIpv4)), 0);
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 14), 0);
    ASSERT_EQ(apf_gen_add_jlt(gen.get(), 0x45u, apf_gen_cnt_drop_label(kCntDropInvalidIpv4)), 0);
    ASSERT_EQ(apf_gen_add_jgt(gen.get(), 0x4Fu, apf_gen_cnt_drop_label(kCntDropInvalidIpv4)), 0);

    // Preload R1 with IPv4 header size so ldhx [r1 + 16] reads L4 dst port even with IP options.
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_IPV4_HEADER_SIZE), 0);

    // L2 broadcast: allow UDP DHCP client port 68 with BOOTP reply header
    // (op=BOOTREPLY, htype=Ethernet, hlen=6, hops=0; verified via jbseq_at_offset + R0 jbsne),
    // drop all other L2 broadcast IPv4.
    const uint8_t kBootpReplyHeader[4] = {0x02, 0x01, 0x06, 0x00};
    const apf_label lbl_check_broadcast = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_check_broadcast.id, APF_LABEL_INVALID.id);
    ASSERT_EQ(apf_gen_add_jbseq_at_offset(gen.get(), 0, lbl_check_broadcast, kBroadcastMac.data(),
                                          kBroadcastMac.size()),
              0);
    ASSERT_EQ(apf_gen_add_jmp(gen.get(), lbl_not_broadcast), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_check_broadcast), 0);
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 23), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIpProtoUdp, apf_gen_cnt_drop_label(kCntDropL2Broadcast)),
              0);
    ASSERT_EQ(apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kDhcpClientPort,
                              apf_gen_cnt_drop_label(kCntDropL2Broadcast)),
              0);
    // Point R0 to UDP payload (ETH 14 + IPv4 IHL + UDP 8) and match via R0-based jbsne.
    ASSERT_EQ(apf_gen_add_mov(gen.get(), APF_REG_R0), 0);
    ASSERT_EQ(apf_gen_add_add(gen.get(), APF_REG_R0, 22), 0);
    ASSERT_EQ(apf_gen_add_jbsne(gen.get(), apf_gen_cnt_drop_label(kCntDropBcastBadBootp),
                                kBootpReplyHeader, sizeof(kBootpReplyHeader)),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassDhcp), 0);

    // Unicast IPv4: drop unfragmented UDP NetBIOS (137/138) using joneof + ldhx.
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_not_broadcast), 0);
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 23), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIpProtoUdp, lbl_check_tcp), 0);
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 20), 0);
    ASSERT_EQ(apf_gen_add_jset(gen.get(), 0x1FFFu, apf_gen_cnt_pass_label(kCntPassIpv4Frag)), 0);
    ASSERT_EQ(apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16), 0);
    ASSERT_EQ(apf_gen_add_joneof(gen.get(), APF_REG_R0, apf_gen_cnt_drop_label(kCntDropNbns),
                                 kNbnsPorts, 2),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassIpv4Unicast), 0);

    // TCP: while suspended, allow only allowlisted dst ports {443, 5228} via jnoneof.
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_check_tcp), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIpProtoTcp, apf_gen_cnt_pass_label(kCntPassIpv4Unicast)),
              0);
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_INTERNAL_STATE), 0);
    ASSERT_EQ(apf_gen_add_jnset(gen.get(), APF_INTERNAL_STATE_SUSPENDED, lbl_not_suspended), 0);
    ASSERT_EQ(apf_gen_add_ldhx(gen.get(), APF_REG_R0, 16), 0);
    ASSERT_EQ(apf_gen_add_jnoneof(gen.get(), APF_REG_R0, apf_gen_cnt_drop_label(kCntDropStandby),
                                  kAllowedStandbyTcpPorts, 2),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassStandbyPort), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_not_suspended), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassIpv4Unicast), 0);

    const std::vector<uint8_t> program = GenerateProgram(gen.get());

    const auto non_ipv4_arp = BuildArpPacket(
        kBroadcastMac, kPeerMac, kArpOpRequest, kPeerMac, kPeerIpv4,
        {0, 0, 0, 0, 0, 0}, kOurIpv4);
    std::vector<uint8_t> bad_ipv4_ihl =
        BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 53u, {0x01});
    bad_ipv4_ihl[14] = 0x44u;  // IHL = 4 (< 5)
    std::vector<uint8_t> bad_ipv4_ver =
        BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 53u, {0x01});
    bad_ipv4_ver[14] = 0x55u;  // IP version = 5 (!= 4)

    // Distinct sport != dport ensures ldhx reads dst port rather than src port.
    const auto nbns_20b = BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 137u,
                                             {0x01, 0x02, 0x03, 0x04});
    const auto nbns_24b_opt = BuildIpv4UdpPacket(
        kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54322u, 138u, {0xAA, 0xBB},
        /*ip_options=*/{0x94, 0x04, 0x00, 0x00});

    // Fragmented UDP (non-zero fragment offset, dport 137) passes via fragment check.
    std::vector<uint8_t> frag_udp =
        BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 137u, {0x01, 0x02});
    frag_udp[20] = 0x00u;
    frag_udp[21] = 0x01u;

    const auto udp_dns = BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 53u,
                                            {0x01, 0x02});
    std::vector<uint8_t> ipv4_icmp =
        BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 53u, {0x08, 0x00});
    ipv4_icmp[23] = 1u;  // IPPROTO_ICMP (neither UDP nor TCP)

    const auto bootp_reply = BuildIpv4UdpPacket(kBroadcastMac, kPeerMac, kPeerIpv4, kBroadcastIpv4,
                                                67u, kDhcpClientPort, {0x02, 0x01, 0x06, 0x00});
    const auto bootp_bad_hdr = BuildIpv4UdpPacket(kBroadcastMac, kPeerMac, kPeerIpv4,
                                                  kBroadcastIpv4, 67u, kDhcpClientPort,
                                                  {0x01, 0x01, 0x06, 0x00});  // BOOTREQUEST
    const auto bcast_other = BuildIpv4UdpPacket(kBroadcastMac, kPeerMac, kPeerIpv4, kBroadcastIpv4,
                                                5000u, 5001u, {0xDE, 0xAD});
    const auto bcast_tcp =
        BuildIpv4TcpPacket(kBroadcastMac, kPeerMac, kPeerIpv4, kBroadcastIpv4, 54321u, 80u);
    const auto tcp_https = BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 443u);
    const auto tcp_alt = BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 54321u, 8080u);

    auto run_nonsuspended_suite = [&](auto& session) {
        ASSERT_TRUE(session.valid());
        EXPECT_EQ(session.RunPacket(non_ipv4_arp), kPass);
        EXPECT_EQ(session.RunPacket(bad_ipv4_ihl), kDrop);
        EXPECT_EQ(session.RunPacket(bad_ipv4_ver), kDrop);
        EXPECT_EQ(session.RunPacket(bcast_tcp), kDrop);
        EXPECT_EQ(session.RunPacket(bcast_other), kDrop);
        EXPECT_EQ(session.RunPacket(bootp_bad_hdr), kDrop);
        EXPECT_EQ(session.RunPacket(bootp_reply), kPass);
        EXPECT_EQ(session.RunPacket(nbns_20b), kDrop);
        EXPECT_EQ(session.RunPacket(nbns_24b_opt), kDrop);
        EXPECT_EQ(session.RunPacket(frag_udp), kPass);
        EXPECT_EQ(session.RunPacket(udp_dns), kPass);
        EXPECT_EQ(session.RunPacket(ipv4_icmp), kPass);
        EXPECT_EQ(session.RunPacket(tcp_alt), kPass);

        const uint32_t c_non_ipv4 = session.ReadCounter(kCntPassNonIpv4);
        const uint32_t c_invalid = session.ReadCounter(kCntDropInvalidIpv4);
        const uint32_t c_dhcp = session.ReadCounter(kCntPassDhcp);
        const uint32_t c_bcast = session.ReadCounter(kCntDropL2Broadcast);
        const uint32_t c_bad_bootp = session.ReadCounter(kCntDropBcastBadBootp);
        const uint32_t c_nbns = session.ReadCounter(kCntDropNbns);
        const uint32_t c_frag = session.ReadCounter(kCntPassIpv4Frag);
        const uint32_t c_unicast = session.ReadCounter(kCntPassIpv4Unicast);

        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 13u);
        EXPECT_EQ(c_non_ipv4, 1u);
        EXPECT_EQ(c_invalid, 2u);
        EXPECT_EQ(c_dhcp, 1u);
        EXPECT_EQ(c_bcast, 2u);
        EXPECT_EQ(c_bad_bootp, 1u);
        EXPECT_EQ(c_nbns, 2u);
        EXPECT_EQ(c_frag, 1u);
        EXPECT_EQ(c_unicast, 3u);
        EXPECT_EQ(c_non_ipv4 + c_invalid + c_dhcp + c_bcast + c_bad_bootp + c_nbns + c_frag +
                      c_unicast,
                  session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
        session.ExpectNoExceptionBuffer();
    };

    // 1. Run non-suspended suite + suspend/resume standby filtering on next/.
    {
        ApfSession session(program);
        run_nonsuspended_suite(session);

        session.Suspend();
        EXPECT_EQ(session.RunPacket(tcp_https), kPass);
        EXPECT_EQ(session.RunPacket(tcp_alt), kDrop);
        session.Resume();
        EXPECT_EQ(session.RunPacket(tcp_alt), kPass);

        const uint32_t total = session.ReadCounter(APF_COUNTER_TOTAL_PACKETS);
        EXPECT_EQ(total, 16u);
        EXPECT_EQ(session.ReadCounter(kCntPassStandbyPort), 1u);
        EXPECT_EQ(session.ReadCounter(kCntDropStandby), 1u);
        EXPECT_EQ(session.ReadCounter(kCntPassIpv4Unicast), 4u);
        EXPECT_EQ(session.ReadCounter(kCntPassNonIpv4) + session.ReadCounter(kCntDropInvalidIpv4) +
                      session.ReadCounter(kCntPassDhcp) +
                      session.ReadCounter(kCntDropL2Broadcast) +
                      session.ReadCounter(kCntDropBcastBadBootp) +
                      session.ReadCounter(kCntDropNbns) + session.ReadCounter(kCntPassIpv4Frag) +
                      session.ReadCounter(kCntPassStandbyPort) +
                      session.ReadCounter(kCntDropStandby) +
                      session.ReadCounter(kCntPassIpv4Unicast),
                  total);
        session.ExpectNoExceptionBuffer();
    }

    // 2. Verify all non-suspended IPv4 packets identically on APFv6.1 (slot[7] is always 0).
    {
        ApfV61Session session(program);
        run_nonsuspended_suite(session);
    }
}

TEST_F(ApfGeneratorE2eTest, Ipv6Icmpv6FilteringAndEchoReplyOffload) {
    constexpr uint16_t kCntPassNonIpv6 = 7u;
    constexpr uint16_t kCntDropRs = 8u;
    constexpr uint16_t kCntDropOtherHost = 9u;
    constexpr uint16_t kCntDropIcmp6EchoReplied = 10u;
    constexpr uint16_t kCntPassIpv6 = 11u;
    constexpr uint8_t kIcmpv6NeighborAdvertisement = 136u;

    uint8_t our_ipv6_addrs[32];
    std::memcpy(our_ipv6_addrs, kOurIpv6Global.data(), 16);
    std::memcpy(our_ipv6_addrs + 16, kOurIpv6LinkLocal.data(), 16);

    auto gen = AllocGen(APF_VERSION_61);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_not_icmp6 = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_not_icmp6.id, APF_LABEL_INVALID.id);

    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeIpv6, apf_gen_cnt_pass_label(kCntPassNonIpv6)), 0);

    // Check IPv6 Next Header == ICMPv6 (58).
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 20), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIpProtoIcmpv6, lbl_not_icmp6), 0);

    // Drop Router Solicitation (type 133).
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 54), 0);
    ASSERT_EQ(apf_gen_add_jeq(gen.get(), kIcmpv6RouterSolicitation,
                              apf_gen_cnt_drop_label(kCntDropRs)),
              0);
    // Only offload Echo Request (type 128); pass other ICMPv6.
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIcmpv6EchoRequest, apf_gen_cnt_pass_label(kCntPassIpv6)),
              0);

    // Match IPv6 destination against either of our interface addresses (multi-pattern JBSPTRMATCH).
    ASSERT_EQ(apf_gen_add_jbsne_at_offset_multi(gen.get(), 38,
                                                apf_gen_cnt_drop_label(kCntDropOtherHost),
                                                our_ipv6_addrs, /*cnt=*/2, /*len=*/16),
              0);

    // Construct and transmit ICMPv6 Echo Reply with L4 checksum offload (ether/ipv6/icmp).
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE), 0);
    ASSERT_EQ(apf_gen_add_allocate_r0(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 6, 6), 0);  // Dst MAC
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kOurMac.data(), kOurMac.size()), 0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 12, 9), 0);  // EtherType + VTF + PayloadLen + NextHdr
    ASSERT_EQ(apf_gen_add_write_u8(gen.get(), 64u), 0);   // Hop Limit
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 38, 16), 0);  // Src IPv6 = incoming Dst IPv6
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 22, 16), 0);  // Dst IPv6 = incoming Src IPv6
    ASSERT_EQ(apf_gen_add_write_u16(
                  gen.get(), static_cast<uint16_t>(static_cast<uint32_t>(kIcmpv6EchoReply) << 8u)),
              0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 18, 2), 0);  // Seed csum with IPv6 payload length
    ASSERT_EQ(apf_gen_add_add(gen.get(), APF_REG_R0, -58), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 58), 0);
    ASSERT_EQ(apf_gen_add_swap(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_epktcopy_r1(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_transmit_l4(gen.get(), /*ip_ofs=*/14, /*csum_ofs=*/56, /*csum_start=*/22,
                                      /*partial_csum=*/kIpProtoIcmpv6, /*is_udp=*/false),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropIcmp6EchoReplied), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_not_icmp6), 0);
    ASSERT_EQ(apf_gen_add_jbsne_at_offset_multi(gen.get(), 38,
                                                apf_gen_cnt_drop_label(kCntDropOtherHost),
                                                our_ipv6_addrs, /*cnt=*/2, /*len=*/16),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassIpv6), 0);

    const std::vector<uint8_t> program = GenerateProgram(gen.get());

    const auto non_ipv6_pkt =
        BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 12345u, 443u);
    const std::vector<uint8_t> echo_payload = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    const auto echo_req = BuildIcmpv6EchoPacket(
        kOurMac, kPeerMac, kPeerIpv6, kOurIpv6Global, kIcmpv6EchoRequest,
        /*dscp=*/10u, /*id=*/0xABCDu, /*seq=*/0x0007u, echo_payload);
    const auto expected_echo_reply = BuildIcmpv6EchoPacket(
        kPeerMac, kOurMac, kOurIpv6Global, kPeerIpv6, kIcmpv6EchoReply,
        /*dscp=*/10u, /*id=*/0xABCDu, /*seq=*/0x0007u, echo_payload);
    const std::vector<uint8_t> rs_icmp = {kIcmpv6RouterSolicitation, 0x00, 0x00, 0x00,
                                          0x00, 0x00, 0x00, 0x00};
    const auto rs_pkt = BuildIpv6Packet(
        {0x33, 0x33, 0x00, 0x00, 0x00, 0x02}, kPeerMac, kPeerIpv6, kAllRoutersIpv6,
        kIpProtoIcmpv6, 255u, 0u, rs_icmp);
    const std::vector<uint8_t> na_icmp = {kIcmpv6NeighborAdvertisement, 0x00, 0x00, 0x00,
                                          0x00, 0x00, 0x00, 0x00};
    const auto na_pkt = BuildIpv6Packet(kOurMac, kPeerMac, kPeerIpv6, kOurIpv6Global,
                                        kIpProtoIcmpv6, 255u, 0u, na_icmp);
    const auto echo_other = BuildIcmpv6EchoPacket(
        kOurMac, kPeerMac, kPeerIpv6, kOtherIpv6, kIcmpv6EchoRequest,
        /*dscp=*/0u, /*id=*/1u, /*seq=*/1u, {0x42, 0x43});
    const std::vector<uint8_t> tcp_payload(20, 0u);
    const auto ipv6_tcp = BuildIpv6Packet(kOurMac, kPeerMac, kPeerIpv6, kOurIpv6LinkLocal,
                                          kIpProtoTcp, 64u, 0u, tcp_payload);
    const auto ipv6_tcp_other = BuildIpv6Packet(kOurMac, kPeerMac, kPeerIpv6, kOtherIpv6,
                                                kIpProtoTcp, 64u, 0u, tcp_payload);

    auto run_ipv6_suite = [&](auto& session) {
        ASSERT_TRUE(session.valid());
        apf_test_tx_dscp = 0;

        EXPECT_EQ(session.RunPacket(non_ipv6_pkt), kPass);
        EXPECT_EQ(session.RunPacket(echo_req), kDrop);

        const auto tx = ConsumeCapturedPackets();
        ASSERT_EQ(tx.size(), 1u);
        EXPECT_FALSE(tx[0].ingress);
        EXPECT_EQ(tx[0].tx_type, static_cast<uint8_t>(UNICAST_RETURN));
        EXPECT_EQ(apf_test_tx_dscp, 10u);
        ASSERT_EQ(tx[0].bytes, expected_echo_reply);
        EXPECT_EQ(VerifyIpv6Icmpv6Checksum(tx[0].bytes), 0u);

        EXPECT_EQ(session.RunPacket(rs_pkt), kDrop);
        EXPECT_EQ(session.RunPacket(na_pkt), kPass);
        EXPECT_EQ(session.RunPacket(echo_other), kDrop);
        EXPECT_EQ(session.RunPacket(ipv6_tcp), kPass);
        EXPECT_EQ(session.RunPacket(ipv6_tcp_other), kDrop);
        EXPECT_TRUE(ConsumeCapturedPackets().empty());

        const uint32_t c_non_ipv6 = session.ReadCounter(kCntPassNonIpv6);
        const uint32_t c_replied = session.ReadCounter(kCntDropIcmp6EchoReplied);
        const uint32_t c_rs = session.ReadCounter(kCntDropRs);
        const uint32_t c_other = session.ReadCounter(kCntDropOtherHost);
        const uint32_t c_pass_ipv6 = session.ReadCounter(kCntPassIpv6);

        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 7u);
        EXPECT_EQ(c_non_ipv6, 1u);
        EXPECT_EQ(c_replied, 1u);
        EXPECT_EQ(c_rs, 1u);
        EXPECT_EQ(c_other, 2u);
        EXPECT_EQ(c_pass_ipv6, 2u);
        EXPECT_EQ(c_non_ipv6 + c_replied + c_rs + c_other + c_pass_ipv6,
                  session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
        session.ExpectNoExceptionBuffer();
    };

    {
        ApfSession session(program);
        run_ipv6_suite(session);
    }
    {
        ApfV61Session session(program);
        run_ipv6_suite(session);
    }
}

TEST_F(ApfGeneratorE2eTest, MdnsQueryOffloadAndReplyFiltering) {
    constexpr uint16_t kCntPassNonMdns = 7u;
    constexpr uint16_t kCntDropMdnsReplied = 8u;
    constexpr uint16_t kCntPassMdnsQuery = 9u;
    constexpr uint16_t kCntDropMdnsQuery = 10u;
    constexpr uint16_t kCntPassMdnsReply = 11u;
    constexpr uint16_t kCntDropMdnsReply = 12u;

    // Uppercase NUL-terminated DNS name lists (with trailing extra 0x00) for jdnsq*/jdnsa*.
    const uint8_t kCastQnameUpper[] = {
        11, '_', 'G', 'O', 'O', 'G', 'L', 'E', 'C', 'A', 'S', 'T',
        4, '_', 'T', 'C', 'P',
        5, 'L', 'O', 'C', 'A', 'L',
        0, 0,
    };
    const uint8_t kHostQnameUpper[] = {
        6, 'M', 'Y', 'H', 'O', 'S', 'T',
        5, 'L', 'O', 'C', 'A', 'L',
        0, 0,
    };

    // Canned mDNS PTR reply payload for _googlecast._tcp.local -> cast._googlecast._tcp.local.
    const std::vector<uint8_t> kCastQnameWire = {
        11, '_', 'g', 'o', 'o', 'g', 'l', 'e', 'c', 'a', 's', 't',
        4, '_', 't', 'c', 'p',
        5, 'l', 'o', 'c', 'a', 'l',
        0,
    };
    const std::vector<uint8_t> kPtrRdata = {
        4, 'c', 'a', 's', 't', 0xC0, 0x0C,  // RFC 1035 compression pointer to offset 12
    };
    const std::vector<uint8_t> kMdnsReplyDnsPayload =
        BuildDnsReplyPayload(kCastQnameWire, /*rr_type=*/12u, kPtrRdata);

    const uint16_t kReplyUdpLen = static_cast<uint16_t>(8u + kMdnsReplyDnsPayload.size());
    const uint16_t kReplyIpv4TotalLen = static_cast<uint16_t>(20u + kReplyUdpLen);
    const uint16_t kReplyFrameLen = static_cast<uint16_t>(kEthHeaderLen + kReplyIpv4TotalLen);

    std::vector<uint8_t> kMdnsReplyPrefix;
    AppendBytes(kMdnsReplyPrefix, kMdnsV4Mac);
    AppendBytes(kMdnsReplyPrefix, kOurMac);
    AppendBe16(kMdnsReplyPrefix, kEthTypeIpv4);
    kMdnsReplyPrefix.push_back(0x45u);
    kMdnsReplyPrefix.push_back(0x00u);
    AppendBe16(kMdnsReplyPrefix, kReplyIpv4TotalLen);
    AppendBe16(kMdnsReplyPrefix, 0x0000u);  // ID
    AppendBe16(kMdnsReplyPrefix, 0x4000u);  // DF
    kMdnsReplyPrefix.push_back(255u);       // RFC 6762 TTL = 255
    kMdnsReplyPrefix.push_back(kIpProtoUdp);
    AppendBe16(kMdnsReplyPrefix, 0x0000u);  // IPv4 checksum filled by transmit_l4
    AppendBytes(kMdnsReplyPrefix, kOurIpv4);
    AppendBytes(kMdnsReplyPrefix, kMdnsIpv4);
    AppendBe16(kMdnsReplyPrefix, kMdnsPort);
    AppendBe16(kMdnsReplyPrefix, kMdnsPort);
    AppendBe16(kMdnsReplyPrefix, kReplyUdpLen);
    AppendBe16(kMdnsReplyPrefix, 0x0000u);  // UDP checksum filled by transmit_l4

    auto gen = AllocGen(APF_VERSION_61);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_check_reply = apf_gen_alloc_label(gen.get());
    const apf_label lbl_offload_cast = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_check_reply.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_offload_cast.id, APF_LABEL_INVALID.id);

    // Filter to IPv4 UDP mDNS (dst MAC 01:00:5e:00:00:fb, IP 224.0.0.251, port 5353).
    const apf_label lbl_pass_non_mdns = apf_gen_cnt_pass_label(kCntPassNonMdns);
    ASSERT_EQ(apf_gen_add_jbsne_at_offset(gen.get(), 0, lbl_pass_non_mdns, kMdnsV4Mac.data(),
                                          kMdnsV4Mac.size()),
              0);
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeIpv4, lbl_pass_non_mdns), 0);
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 23), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kIpProtoUdp, lbl_pass_non_mdns), 0);
    ASSERT_EQ(apf_gen_add_ldw(gen.get(), APF_REG_R0, 30), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), Ipv4ToBeU32(kMdnsIpv4), lbl_pass_non_mdns), 0);
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 36), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kMdnsPort, lbl_pass_non_mdns), 0);

    // Dispatch mDNS query (qdcount > 0) vs reply (qdcount == 0); R0 = UDP payload offset 42.
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 46), 0);
    ASSERT_EQ(apf_gen_add_jeq(gen.get(), 0, lbl_check_reply), 0);

    // mDNS query path: run jdnsqnesafe first (passes matching A query or fail-open PASS +
    // CORRUPT_DNS_PACKET on malformed DNS), then jdnsqeq for PTR offload.
    const apf_label lbl_check_cast = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_check_cast.id, APF_LABEL_INVALID.id);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 42), 0);
    ASSERT_EQ(apf_gen_add_jdnsqnesafe(gen.get(), lbl_check_cast, /*qtype=*/1u,
                                      kHostQnameUpper, sizeof(kHostQnameUpper)),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPassMdnsQuery), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_check_cast), 0);
    ASSERT_EQ(apf_gen_add_jdnsqeq(gen.get(), lbl_offload_cast, /*qtype=*/12u,
                                  kCastQnameUpper, sizeof(kCastQnameUpper)),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropMdnsQuery), 0);

    // Offload reply for matching _googlecast._tcp.local PTR query via transmit_l4 (IPv4/UDP).
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_offload_cast), 0);
    ASSERT_EQ(apf_gen_add_allocate(gen.get(), kReplyFrameLen), 0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kMdnsReplyPrefix.data(), kMdnsReplyPrefix.size()),
              0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kMdnsReplyDnsPayload.data(),
                                    kMdnsReplyDnsPayload.size()),
              0);
    ASSERT_EQ(apf_gen_add_transmit_l4(gen.get(), /*ip_ofs=*/14, /*csum_ofs=*/40, /*csum_start=*/26,
                                      static_cast<uint16_t>(kIpProtoUdp + kReplyUdpLen),
                                      /*is_udp=*/true),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropMdnsReplied), 0);

    // mDNS reply path: pass only replies containing _googlecast._tcp.local answers.
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_check_reply), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 42), 0);
    ASSERT_EQ(apf_gen_add_jdnsaeq(gen.get(), apf_gen_cnt_pass_label(kCntPassMdnsReply),
                                  kCastQnameUpper, sizeof(kCastQnameUpper)),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDropMdnsReply), 0);

    const std::vector<uint8_t> program = GenerateProgram(gen.get());

    // Non-mDNS packets covering each of the 5 mDNS header guards.
    const auto non_mdns_mac =
        BuildIpv4UdpPacket(kOurMac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort, {0x00});
    const auto non_mdns_eth = BuildArpPacket(
        kMdnsV4Mac, kPeerMac, kArpOpRequest, kPeerMac, kPeerIpv4, {0, 0, 0, 0, 0, 0}, kOurIpv4);
    const auto non_mdns_proto =
        BuildIpv4TcpPacket(kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort);
    const auto non_mdns_ip =
        BuildIpv4UdpPacket(kMdnsV4Mac, kPeerMac, kPeerIpv4, kOurIpv4, kMdnsPort, kMdnsPort, {0x00});
    const auto non_mdns_port = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort + 1u, {0x00});

    const auto cast_query = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort,
        BuildDnsQueryPayload(kCastQnameWire, /*qtype=*/12u));
    const std::vector<uint8_t> kHostWire = {6, 'm', 'y', 'h', 'o', 's', 't',
                                            5, 'l', 'o', 'c', 'a', 'l', 0};
    const auto host_query = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort,
        BuildDnsQueryPayload(kHostWire, /*qtype=*/1u));
    const std::vector<uint8_t> kIppWire = {4, '_', 'i', 'p', 'p',
                                           4, '_', 't', 'c', 'p',
                                           5, 'l', 'o', 'c', 'a', 'l', 0};
    const auto ipp_query = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort,
        BuildDnsQueryPayload(kIppWire, /*qtype=*/12u));
    const std::vector<uint8_t> kCorruptDns = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        40, 'b', 'a', 'd',
    };
    const auto corrupt_query = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort, kCorruptDns);
    const auto matching_reply = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort, kMdnsReplyDnsPayload);
    const auto unrelated_reply = BuildIpv4UdpPacket(
        kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort,
        BuildDnsReplyPayload(kIppWire, /*rr_type=*/12u, {3, 'f', 'o', 'o', 0}));

    auto run_mdns_suite = [&](auto& session) {
        ASSERT_TRUE(session.valid());

        EXPECT_EQ(session.RunPacket(non_mdns_mac), kPass);
        EXPECT_EQ(session.RunPacket(non_mdns_eth), kPass);
        EXPECT_EQ(session.RunPacket(non_mdns_proto), kPass);
        EXPECT_EQ(session.RunPacket(non_mdns_ip), kPass);
        EXPECT_EQ(session.RunPacket(non_mdns_port), kPass);
        EXPECT_TRUE(ConsumeCapturedPackets().empty());

        // 1. Lowercase _googlecast._tcp.local PTR query -> offloaded reply + dropped.
        EXPECT_EQ(session.RunPacket(cast_query), kDrop);
        const auto tx = ConsumeCapturedPackets();
        ASSERT_EQ(tx.size(), 1u);
        EXPECT_FALSE(tx[0].ingress);
        ASSERT_EQ(tx[0].bytes.size(), kReplyFrameLen);
        EXPECT_EQ(VerifyIpv4HeaderChecksum(tx[0].bytes), 0u);
        EXPECT_EQ(VerifyIpv4UdpChecksum(tx[0].bytes), 0u);
        EXPECT_NE(ReadBe16At(tx[0].bytes, 40u), 0u);  // RFC 768 UDP checksum non-zero
        EXPECT_EQ(std::vector<uint8_t>(tx[0].bytes.begin() + 42, tx[0].bytes.end()),
                  kMdnsReplyDnsPayload);

        // 2. Matching A query, unrelated PTR query, corrupt DNS query (safe fail-open), replies.
        EXPECT_EQ(session.RunPacket(host_query), kPass);
        EXPECT_EQ(session.RunPacket(ipp_query), kDrop);
        EXPECT_EQ(session.RunPacket(corrupt_query), kPass);
        EXPECT_EQ(session.RunPacket(matching_reply), kPass);
        EXPECT_EQ(session.RunPacket(unrelated_reply), kDrop);
        EXPECT_TRUE(ConsumeCapturedPackets().empty());

        const uint32_t c_non_mdns = session.ReadCounter(kCntPassNonMdns);
        const uint32_t c_corrupt = session.ReadCounter(APF_COUNTER_CORRUPT_DNS_PACKET);
        const uint32_t c_replied = session.ReadCounter(kCntDropMdnsReplied);
        const uint32_t c_pass_q = session.ReadCounter(kCntPassMdnsQuery);
        const uint32_t c_drop_q = session.ReadCounter(kCntDropMdnsQuery);
        const uint32_t c_pass_r = session.ReadCounter(kCntPassMdnsReply);
        const uint32_t c_drop_r = session.ReadCounter(kCntDropMdnsReply);

        EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 11u);
        EXPECT_EQ(c_non_mdns, 5u);
        EXPECT_EQ(c_corrupt, 1u);
        EXPECT_EQ(c_replied, 1u);
        EXPECT_EQ(c_pass_q, 1u);
        EXPECT_EQ(c_drop_q, 1u);
        EXPECT_EQ(c_pass_r, 1u);
        EXPECT_EQ(c_drop_r, 1u);
        EXPECT_EQ(c_non_mdns + c_corrupt + c_replied + c_pass_q + c_drop_q + c_pass_r + c_drop_r,
                  session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
        session.ExpectNoExceptionBuffer();
    };

    {
        ApfSession session(program);
        run_mdns_suite(session);
    }
    {
        ApfV61Session session(program);
        run_mdns_suite(session);
    }
}

TEST_F(ApfGeneratorE2eTest, ApfV8RxHostPacketInjection) {
    const uint32_t apf_version = LatestInterpreterVersion();
    ASSERT_GT(apf_version, static_cast<uint32_t>(APF_VERSION_61));

    constexpr uint16_t kCntInjectedImm = 7u;
    constexpr uint16_t kCntInjectedR0 = 8u;
    constexpr uint16_t kCntPassOther = 9u;

    // Synthetic IPv4/UDP packet injected to the host on trigger cmd=1 (46 bytes total).
    constexpr uint16_t kRxUdpLen = 12u;  // 8B UDP hdr + 4B payload
    constexpr uint16_t kRxIpv4Len = 20u + kRxUdpLen;
    constexpr uint16_t kRxFrameLen = kEthHeaderLen + kRxIpv4Len;

    std::vector<uint8_t> kRxHeaderPrefix;
    AppendBytes(kRxHeaderPrefix, kOurMac);
    AppendBytes(kRxHeaderPrefix, kPeerMac);
    AppendBe16(kRxHeaderPrefix, kEthTypeIpv4);
    kRxHeaderPrefix.push_back(0x45u);
    kRxHeaderPrefix.push_back(0x00u);
    AppendBe16(kRxHeaderPrefix, kRxIpv4Len);
    AppendBe16(kRxHeaderPrefix, 0x0001u);
    AppendBe16(kRxHeaderPrefix, 0x4000u);
    kRxHeaderPrefix.push_back(64u);
    kRxHeaderPrefix.push_back(kIpProtoUdp);
    AppendBe16(kRxHeaderPrefix, 0x0000u);
    AppendBytes(kRxHeaderPrefix, kPeerIpv4);
    AppendBytes(kRxHeaderPrefix, kOurIpv4);
    AppendBe16(kRxHeaderPrefix, 40000u);
    AppendBe16(kRxHeaderPrefix, 40001u);
    AppendBe16(kRxHeaderPrefix, kRxUdpLen);
    AppendBe16(kRxHeaderPrefix, 0x0000u);

    auto gen = AllocGen(apf_version);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_cmd2 = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_cmd2.id, APF_LABEL_INVALID.id);

    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeExperimental,
                              apf_gen_cnt_pass_label(kCntPassOther)),
              0);
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 14), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), 1u, lbl_cmd2), 0);

    // Path 1: allocate_rx(imm) + data_copy + ewrite4 + transmit_l4 -> host RX path.
    ASSERT_EQ(apf_gen_add_allocate_rx(gen.get(), kRxFrameLen), 0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kRxHeaderPrefix.data(), kRxHeaderPrefix.size()), 0);
    ASSERT_EQ(apf_gen_add_ldw(gen.get(), APF_REG_R1, 16), 0);
    ASSERT_EQ(apf_gen_add_ewrite4(gen.get(), APF_REG_R1), 0);
    ASSERT_EQ(apf_gen_add_transmit_l4(gen.get(), /*ip_ofs=*/14, /*csum_ofs=*/40, /*csum_start=*/26,
                                      static_cast<uint16_t>(kIpProtoUdp + kRxUdpLen),
                                      /*is_udp=*/true),
              0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntInjectedImm), 0);

    // Path 2: allocate_rx_r0() sized dynamically from PACKET_SIZE + pktcopy + write_u16.
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_cmd2), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), 2u, apf_gen_cnt_pass_label(kCntPassOther)), 0);
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, APF_MEM_PACKET_SIZE), 0);
    ASSERT_EQ(apf_gen_add_allocate_rx_r0(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_pktcopy(gen.get(), 0, 14), 0);
    ASSERT_EQ(apf_gen_add_write_u16(gen.get(), 0xCAFEu), 0);
    ASSERT_EQ(apf_gen_add_add(gen.get(), APF_REG_R0, -16), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 16), 0);
    ASSERT_EQ(apf_gen_add_swap(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_epktcopy_r1(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_transmit_without_csum(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntInjectedR0), 0);

    ApfSession session(GenerateProgram(gen.get()));
    ASSERT_TRUE(session.valid());

    // 1. Trigger cmd=1 -> allocate_rx(46) injects valid IPv4/UDP packet to host RX.
    std::vector<uint8_t> trigger1;
    AppendBytes(trigger1, kOurMac);
    AppendBytes(trigger1, kPeerMac);
    AppendBe16(trigger1, kEthTypeExperimental);
    trigger1.push_back(1u);
    trigger1.push_back(0u);
    AppendBe32(trigger1, 0xDEADBEEFu);
    EXPECT_EQ(session.RunPacket(trigger1), kDrop);

    const auto rx1 = ConsumeCapturedPackets();
    ASSERT_EQ(rx1.size(), 1u);
    EXPECT_TRUE(rx1[0].ingress);
    EXPECT_EQ(rx1[0].tx_type, 0xFFu);
    ASSERT_EQ(rx1[0].bytes.size(), kRxFrameLen);
    EXPECT_EQ(VerifyIpv4HeaderChecksum(rx1[0].bytes), 0u);
    EXPECT_EQ(VerifyIpv4UdpChecksum(rx1[0].bytes), 0u);
    const std::vector<uint8_t> rx1_payload(rx1[0].bytes.begin() + 42, rx1[0].bytes.end());
    EXPECT_EQ(rx1_payload, (std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));

    // 2. Trigger cmd=2 -> allocate_rx_r0() injects rewritten 22-byte frame to host RX.
    std::vector<uint8_t> trigger2;
    AppendBytes(trigger2, kOurMac);
    AppendBytes(trigger2, kPeerMac);
    AppendBe16(trigger2, kEthTypeExperimental);
    trigger2.push_back(2u);
    trigger2.push_back(0u);
    const std::vector<uint8_t> tail_bytes = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    trigger2.insert(trigger2.end(), tail_bytes.begin(), tail_bytes.end());
    EXPECT_EQ(session.RunPacket(trigger2), kDrop);

    const auto rx2 = ConsumeCapturedPackets();
    ASSERT_EQ(rx2.size(), 1u);
    EXPECT_TRUE(rx2[0].ingress);
    EXPECT_EQ(rx2[0].tx_type, 0xFFu);
    std::vector<uint8_t> expected_rx2 = trigger2;
    expected_rx2[14] = 0xCAu;
    expected_rx2[15] = 0xFEu;
    EXPECT_EQ(rx2[0].bytes, expected_rx2);

    // 3. Unknown cmd (cmd=3) and unrelated EtherType -> pass cleanly without injecting anything.
    std::vector<uint8_t> trigger_unknown;
    AppendBytes(trigger_unknown, kOurMac);
    AppendBytes(trigger_unknown, kPeerMac);
    AppendBe16(trigger_unknown, kEthTypeExperimental);
    trigger_unknown.push_back(3u);
    trigger_unknown.push_back(0u);
    EXPECT_EQ(session.RunPacket(trigger_unknown), kPass);

    const auto other_pkt = BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 1000u, 2000u);
    EXPECT_EQ(session.RunPacket(other_pkt), kPass);
    EXPECT_TRUE(ConsumeCapturedPackets().empty());

    const uint32_t c_imm = session.ReadCounter(kCntInjectedImm);
    const uint32_t c_r0 = session.ReadCounter(kCntInjectedR0);
    const uint32_t c_other = session.ReadCounter(kCntPassOther);
    EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 4u);
    EXPECT_EQ(c_imm, 1u);
    EXPECT_EQ(c_r0, 1u);
    EXPECT_EQ(c_other, 2u);
    EXPECT_EQ(c_imm + c_r0 + c_other, session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
    session.ExpectNoExceptionBuffer();
}

TEST_F(ApfGeneratorE2eTest, ApfV8TimerAndMemorySlotStateFlow) {
    const uint32_t apf_version = LatestInterpreterVersion();
    ASSERT_GT(apf_version, static_cast<uint32_t>(APF_VERSION_61));

    constexpr uint32_t kTicksPerSec = 1u << static_cast<uint32_t>(APF_TICKS_PER_SECOND_LOG2);
    constexpr uint32_t kTimerInterval = 2u * kTicksPerSec;
    constexpr uint32_t kTimerPrecision = kTicksPerSec / 4u;

    constexpr uint16_t kCntTimerFired = 7u;
    constexpr uint16_t kCntLastTimerTick = 8u;
    constexpr uint16_t kCntPullIn = 9u;
    constexpr uint16_t kCntReplaceTimer = 10u;
    constexpr uint16_t kCntClearTimer = 11u;
    constexpr uint16_t kCntNormalPacket = 12u;
    constexpr uint16_t kCntAssertFailed = 13u;

    std::vector<uint8_t> kKeepaliveFrame;
    AppendBytes(kKeepaliveFrame, kPeerMac);  // Unicast dst -> UNICAST_OTHER on timer runs
    AppendBytes(kKeepaliveFrame, kOurMac);
    AppendBe16(kKeepaliveFrame, kEthTypeExperimental);
    AppendBe32(kKeepaliveFrame, 0x4B414C56u);  // "KALV"

    auto gen = AllocGen(apf_version);
    ASSERT_NE(gen, nullptr);
    const apf_label lbl_packet_run = apf_gen_alloc_label(gen.get());
    const apf_label lbl_cmd_replace = apf_gen_alloc_label(gen.get());
    const apf_label lbl_cmd_clear = apf_gen_alloc_label(gen.get());
    const apf_label lbl_normal_pkt = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_packet_run.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_cmd_replace.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_cmd_clear.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_normal_pkt.id, APF_LABEL_INVALID.id);

    // Branch on APF_INTERNAL_STATE_TIMER (bit 1 of APF_MEM_INTERNAL_STATE) via jnmbit.
    ASSERT_EQ(apf_gen_add_jnmbit(gen.get(), APF_MEM_INTERNAL_STATE, /*bit=*/1, lbl_packet_run), 0);

    // --- Timer run path ---
    // Exercise MEM_ALU (min/max/add/sub/or/andnot), setbit/clrbit, and jmem (imm & _r0):
    // 1. Compute clamped interval = max(1s, min(5s, 2s)) = 2s using m[0] so both min_to_mem
    //    (mutates m[0]: 5s -> 2s) and max_from_mem (mutates R0: 1s -> 2s) change their dst.
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, static_cast<int32_t>(5u * kTicksPerSec)), 0);
    ASSERT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R0, 0), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, static_cast<int32_t>(kTimerInterval)), 0);
    ASSERT_EQ(apf_gen_add_min_to_mem(gen.get(), APF_REG_R1, 0), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, static_cast<int32_t>(kTicksPerSec)), 0);
    ASSERT_EQ(apf_gen_add_max_from_mem(gen.get(), APF_REG_R0, 0), 0);
    ASSERT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R0, 0), 0);  // m[0] = 2s

    // 2. Verify setbit/clrbit + or_to_mem/andnot_to_mem + jmnall/jmany (not-taken & taken) on m[1].
    const apf_label lbl_jmnall_taken = apf_gen_alloc_label(gen.get());
    const apf_label lbl_jmany_taken = apf_gen_alloc_label(gen.get());
    ASSERT_NE(lbl_jmnall_taken.id, APF_LABEL_INVALID.id);
    ASSERT_NE(lbl_jmany_taken.id, APF_LABEL_INVALID.id);
    ASSERT_EQ(apf_gen_add_setbit(gen.get(), 1, 3), 0);
    ASSERT_EQ(apf_gen_add_setbit(gen.get(), 1, 7), 0);
    ASSERT_EQ(apf_gen_add_clrbit(gen.get(), 1, 3), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 0x05), 0);
    ASSERT_EQ(apf_gen_add_or_to_mem(gen.get(), APF_REG_R1, 1), 0);      // m[1] = 0x85
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 0x01), 0);
    ASSERT_EQ(apf_gen_add_andnot_to_mem(gen.get(), APF_REG_R1, 1), 0);  // m[1] = 0x84
    ASSERT_EQ(apf_gen_add_jmnall(gen.get(), 1, 0x84u, apf_gen_cnt_pass_label(kCntAssertFailed)),
              0);
    // Partially overlapping mask 0x86 vs m[1]=0x84: not all set -> jmnall must jump (catches
    // jmnall->jmnone), and at least one bit set -> jmany must jump (catches jmany->jmall).
    ASSERT_EQ(apf_gen_add_jmnall(gen.get(), 1, 0x86u, lbl_jmnall_taken), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntAssertFailed), 0);
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_jmnall_taken), 0);
    ASSERT_EQ(apf_gen_add_jmany(gen.get(), 1, 0x09u, apf_gen_cnt_pass_label(kCntAssertFailed)), 0);
    ASSERT_EQ(apf_gen_add_jmany(gen.get(), 1, 0x86u, lbl_jmany_taken), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntAssertFailed), 0);
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_jmany_taken), 0);

    // 3. Verify CURRENT_TIME_16384THS (m[6]) >= previous stored tick (monotonic clock) using
    //    lddw + jmlt_r0, then record current time in counter kCntLastTimerTick (8).
    ASSERT_EQ(apf_gen_add_lddw(gen.get(), APF_REG_R0, kCntLastTimerTick), 0);
    ASSERT_EQ(apf_gen_add_jmlt_r0(gen.get(), APF_MEM_CURRENT_TIME_16384THS,
                                  apf_gen_cnt_pass_label(kCntAssertFailed)),
              0);
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R1, APF_MEM_CURRENT_TIME_16384THS), 0);
    ASSERT_EQ(apf_gen_add_stdw(gen.get(), APF_REG_R1, kCntLastTimerTick), 0);

    // 4. Verify add_to_mem / sub_from_mem arithmetic round-trip on non-zero m[2]:
    //    40 + 60 -> 100 (catches plain stm or no-op), then 125 - 100 -> 25.
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 40), 0);
    ASSERT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R0, 2), 0);         // m[2] = 40
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 60), 0);
    ASSERT_EQ(apf_gen_add_add_to_mem(gen.get(), APF_REG_R1, 2), 0);  // m[2] = 100
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, 125), 0);
    ASSERT_EQ(apf_gen_add_sub_from_mem(gen.get(), APF_REG_R1, 2), 0);  // r1 = 25
    ASSERT_EQ(apf_gen_add_stm(gen.get(), APF_REG_R1, 2), 0);
    ASSERT_EQ(apf_gen_add_jmne(gen.get(), 2, 25u, apf_gen_cnt_pass_label(kCntAssertFailed)), 0);

    // 5. Arm next timer via settimer_r0_r1 BEFORE transmitting keepalive.
    ASSERT_EQ(apf_gen_add_ldm(gen.get(), APF_REG_R0, 0), 0);
    ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R1, static_cast<int32_t>(kTimerPrecision)), 0);
    ASSERT_EQ(apf_gen_add_settimer_r0_r1(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_allocate(gen.get(), static_cast<uint16_t>(kKeepaliveFrame.size())), 0);
    ASSERT_EQ(apf_gen_add_data_copy(gen.get(), kKeepaliveFrame.data(), kKeepaliveFrame.size()), 0);
    ASSERT_EQ(apf_gen_add_transmit_without_csum(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntTimerFired), 0);

    // --- Packet run path ---
    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_packet_run), 0);
    // Double-check TIMER bit is clear via jmbit, and PACKET_SIZE >= 16 via jmlt immediate.
    ASSERT_EQ(apf_gen_add_jmbit(gen.get(), APF_MEM_INTERNAL_STATE, /*bit=*/1,
                                apf_gen_cnt_pass_label(kCntAssertFailed)),
              0);
    ASSERT_EQ(apf_gen_add_jmlt(gen.get(), APF_MEM_PACKET_SIZE, 16u, lbl_normal_pkt), 0);
    ASSERT_EQ(apf_gen_add_ldh(gen.get(), APF_REG_R0, 12), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), kEthTypeExperimental, lbl_normal_pkt), 0);

    // Command byte at offset 14:
    //   1 -> pull timer earlier with settimer(1s, 0) (without cleartimer)
    //   2 -> cleartimer + settimer(5s, 1s) to push deadline out
    //   3 -> cleartimer alone to disarm timer
    ASSERT_EQ(apf_gen_add_ldb(gen.get(), APF_REG_R0, 14), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), 1u, lbl_cmd_replace), 0);
    ASSERT_EQ(apf_gen_add_settimer(gen.get(), kTicksPerSec, 0u), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntPullIn), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_cmd_replace), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), 2u, lbl_cmd_clear), 0);
    ASSERT_EQ(apf_gen_add_cleartimer(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_settimer(gen.get(), 5u * kTicksPerSec, kTicksPerSec), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntReplaceTimer), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_cmd_clear), 0);
    ASSERT_EQ(apf_gen_add_jne(gen.get(), 3u, lbl_normal_pkt), 0);
    ASSERT_EQ(apf_gen_add_cleartimer(gen.get()), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntClearTimer), 0);

    ASSERT_EQ(apf_gen_define_label(gen.get(), lbl_normal_pkt), 0);
    ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntNormalPacket), 0);

    auto make_cmd_pkt = [](uint8_t cmd) {
        std::vector<uint8_t> pkt;
        AppendBytes(pkt, kOurMac);
        AppendBytes(pkt, kPeerMac);
        AppendBe16(pkt, kEthTypeExperimental);
        pkt.push_back(cmd);
        pkt.push_back(0u);
        return pkt;
    };

    ApfSession session(GenerateProgram(gen.get()));
    ASSERT_TRUE(session.valid());

    // 1. Installing the program arms an immediate (0-tick) timer run.
    EXPECT_EQ(ConsumeSetTimerCall(), std::make_optional(std::make_pair(0u, 0u)));

    // 2. Initial timer run at t = 0: transmits keepalive (UNICAST_OTHER), arms [2s, 2.25s].
    EXPECT_EQ(apf_session_process_timer_events(0u), 1);
    EXPECT_EQ(ConsumeSetTimerCall(),
              std::make_optional(std::make_pair(kTimerInterval, kTimerPrecision)));
    {
        const auto tx = ConsumeCapturedPackets();
        ASSERT_EQ(tx.size(), 1u);
        EXPECT_FALSE(tx[0].ingress);
        EXPECT_EQ(tx[0].tx_type, static_cast<uint8_t>(UNICAST_OTHER));
        EXPECT_EQ(tx[0].bytes, kKeepaliveFrame);
    }

    // 3. Normal packet, short (<16B) frame, and unknown cmd=99 pass without touching the timer.
    const auto normal_pkt =
        BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 12345u, 443u);
    std::vector<uint8_t> short_pkt;
    AppendBytes(short_pkt, kOurMac);
    AppendBytes(short_pkt, kPeerMac);
    AppendBe16(short_pkt, kEthTypeExperimental);  // 14 B (< 16 B)
    EXPECT_EQ(session.RunPacket(normal_pkt, kTicksPerSec), kPass);
    EXPECT_EQ(session.RunPacket(short_pkt, kTicksPerSec), kPass);
    EXPECT_EQ(session.RunPacket(make_cmd_pkt(99u), kTicksPerSec), kPass);
    EXPECT_EQ(ConsumeSetTimerCall(), std::nullopt);

    // 4. Early timer wake at t = 1s runs 0 events and re-arms remaining [1s, 1.25s].
    EXPECT_EQ(apf_session_process_timer_events(kTicksPerSec), 0);
    EXPECT_EQ(ConsumeSetTimerCall(),
              std::make_optional(std::make_pair(kTicksPerSec, kTimerPrecision)));

    // 5. Scheduled timer fires at t = 2s: sends 2nd keepalive, records tick 2s, arms [4s, 4.25s].
    EXPECT_EQ(apf_session_process_timer_events(2u * kTicksPerSec), 1);
    EXPECT_EQ(ConsumeSetTimerCall(),
              std::make_optional(std::make_pair(kTimerInterval, kTimerPrecision)));
    EXPECT_EQ(session.ReadCounter(kCntLastTimerTick), 2u * kTicksPerSec);
    ASSERT_EQ(ConsumeCapturedPackets().size(), 1u);

    // 6. Packet at t = 2.5s pulls timer earlier to [3.5s, 3.5s] (relative delay 1s, precision 0).
    const uint32_t t_2_5s = (5u * kTicksPerSec) / 2u;
    EXPECT_EQ(session.RunPacket(make_cmd_pkt(1u), t_2_5s), kDrop);
    EXPECT_EQ(ConsumeSetTimerCall(), std::make_optional(std::make_pair(kTicksPerSec, 0u)));

    // 7. Pulled-in timer fires at t = 3.5s: sends 3rd keepalive, arms [5.5s, 5.75s].
    const uint32_t t_3_5s = (7u * kTicksPerSec) / 2u;
    EXPECT_EQ(apf_session_process_timer_events(t_3_5s), 1);
    EXPECT_EQ(ConsumeSetTimerCall(),
              std::make_optional(std::make_pair(kTimerInterval, kTimerPrecision)));
    EXPECT_EQ(session.ReadCounter(kCntLastTimerTick), t_3_5s);
    ASSERT_EQ(ConsumeCapturedPackets().size(), 1u);

    // 8. Packet at t = 4s replaces window with [9s, 10s] via cleartimer + settimer(5s, 1s).
    EXPECT_EQ(session.RunPacket(make_cmd_pkt(2u), 4u * kTicksPerSec), kDrop);
    EXPECT_EQ(ConsumeSetTimerCall(),
              std::make_optional(std::make_pair(5u * kTicksPerSec, kTicksPerSec)));

    // 9. Packet at t = 4.5s disarms timer via cleartimer -> apf_set_timer(0xFFFFFFFF, 0).
    const uint32_t t_4_5s = (9u * kTicksPerSec) / 2u;
    EXPECT_EQ(session.RunPacket(make_cmd_pkt(3u), t_4_5s), kDrop);
    EXPECT_EQ(ConsumeSetTimerCall(), std::make_optional(std::make_pair(0xFFFFFFFFu, 0u)));

    // 10. Advancing clock well past 10s runs 0 events because the timer is disarmed.
    EXPECT_EQ(apf_session_process_timer_events(20u * kTicksPerSec), 0);
    EXPECT_EQ(ConsumeSetTimerCall(), std::nullopt);
    EXPECT_TRUE(ConsumeCapturedPackets().empty());

    // Timer runs do not increment APF_COUNTER_TOTAL_PACKETS (only the 6 packet runs do).
    const uint32_t c_normal = session.ReadCounter(kCntNormalPacket);
    const uint32_t c_pull_in = session.ReadCounter(kCntPullIn);
    const uint32_t c_replace = session.ReadCounter(kCntReplaceTimer);
    const uint32_t c_clear = session.ReadCounter(kCntClearTimer);
    const uint32_t c_assert_fail = session.ReadCounter(kCntAssertFailed);
    EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 6u);
    EXPECT_EQ(session.ReadCounter(kCntTimerFired), 3u);
    EXPECT_EQ(c_normal, 3u);
    EXPECT_EQ(c_pull_in, 1u);
    EXPECT_EQ(c_replace, 1u);
    EXPECT_EQ(c_clear, 1u);
    EXPECT_EQ(c_assert_fail, 0u);
    EXPECT_EQ(c_normal + c_pull_in + c_replace + c_clear + c_assert_fail,
              session.ReadCounter(APF_COUNTER_TOTAL_PACKETS));
    session.ExpectNoExceptionBuffer();
}

TEST_F(ApfGeneratorE2eTest, FailOpenAndErrorPaths) {
    constexpr uint16_t kCntDrop = 7u;
    constexpr uint16_t kCntPass = 8u;
    const auto probe_pkt = BuildIpv4TcpPacket(kOurMac, kPeerMac, kPeerIpv4, kOurIpv4, 1234u, 443u);

    // 1. Allocate failure (> 1514 B BUFFER_SIZE) -> PASS + PASSED_ALLOCATE_FAILURE + exception dump.
    {
        auto gen = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen, nullptr);
        ASSERT_EQ(apf_gen_add_allocate(gen.get(), 1600u), 0);
        ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDrop), 0);
        const auto prog = GenerateProgram(gen.get());

        auto verify = [&](auto& session) {
            ASSERT_TRUE(session.valid());
            EXPECT_EQ(session.RunPacket(probe_pkt), kPass);
            EXPECT_TRUE(ConsumeCapturedPackets().empty());
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_PASSED_ALLOCATE_FAILURE), 1u);
            EXPECT_EQ(session.ReadCounter(kCntDrop), 0u);
            session.ExpectExceptionBufferDumped();
        };
        ApfSession next_session(prog);
        verify(next_session);
        ApfV61Session v61_session(prog);
        verify(v61_session);
    }

    // 2. Transmit failure (< 14 B Ethernet header) -> PASS + PASSED_TRANSMIT_FAILURE + exception dump.
    {
        auto gen = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen, nullptr);
        ASSERT_EQ(apf_gen_add_allocate(gen.get(), 60u), 0);
        ASSERT_EQ(apf_gen_add_write_u32(gen.get(), 0x11223344u), 0);
        ASSERT_EQ(apf_gen_add_transmit_without_csum(gen.get()), 0);
        ASSERT_EQ(apf_gen_add_cnt_and_drop(gen.get(), kCntDrop), 0);
        const auto prog = GenerateProgram(gen.get());

        auto verify = [&](auto& session) {
            ASSERT_TRUE(session.valid());
            EXPECT_EQ(session.RunPacket(probe_pkt), kPass);
            // Rejected transmit leaves the allocated entry on the list with len == 0.
            const auto tx = ConsumeCapturedPackets();
            ASSERT_EQ(tx.size(), 1u);
            EXPECT_TRUE(tx[0].bytes.empty());
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_PASSED_TRANSMIT_FAILURE), 1u);
            EXPECT_EQ(session.ReadCounter(kCntDrop), 0u);
            session.ExpectExceptionBufferDumped();
        };
        ApfSession next_session(prog);
        verify(next_session);
        ApfV61Session v61_session(prog);
        verify(v61_session);
    }

    // 3. Non-safe corrupt DNS -> DROP + CORRUPT_DNS_PACKET (no exception dump).
    {
        const uint8_t kQnameUpper[] = {
            4, 'T', 'E', 'S', 'T', 5, 'L', 'O', 'C', 'A', 'L', 0, 0,
        };
        const std::vector<uint8_t> kCorruptDns = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            40, 'b', 'a', 'd',
        };
        const auto corrupt_pkt = BuildIpv4UdpPacket(
            kMdnsV4Mac, kPeerMac, kPeerIpv4, kMdnsIpv4, kMdnsPort, kMdnsPort, kCorruptDns);

        auto gen = AllocGen(APF_VERSION_61);
        ASSERT_NE(gen, nullptr);
        ASSERT_EQ(apf_gen_add_li(gen.get(), APF_REG_R0, 42), 0);
        ASSERT_EQ(apf_gen_add_jdnsqeq(gen.get(), apf_gen_cnt_pass_label(kCntPass), /*qtype=*/12u,
                                      kQnameUpper, sizeof(kQnameUpper)),
                  0);
        ASSERT_EQ(apf_gen_add_cnt_and_pass(gen.get(), kCntPass), 0);
        const auto prog = GenerateProgram(gen.get());

        auto verify = [&](auto& session) {
            ASSERT_TRUE(session.valid());
            EXPECT_EQ(session.RunPacket(corrupt_pkt), kDrop);
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
            EXPECT_EQ(session.ReadCounter(APF_COUNTER_CORRUPT_DNS_PACKET), 1u);
            EXPECT_EQ(session.ReadCounter(kCntPass), 0u);
            session.ExpectNoExceptionBuffer();
        };
        ApfSession next_session(prog);
        verify(next_session);
        ApfV61Session v61_session(prog);
        verify(v61_session);
    }

    // 4. Mainline next/ interpreter fails open (PASS + exception dump) on next-nan-only opcodes
    //    jtlv* (61) and jnansda* (62).
    {
        const uint32_t apf_version = LatestInterpreterVersion();
        ASSERT_GT(apf_version, static_cast<uint32_t>(APF_VERSION_61));

        auto gen_tlv = AllocGen(apf_version);
        ASSERT_NE(gen_tlv, nullptr);
        ASSERT_EQ(apf_gen_add_li(gen_tlv.get(), APF_REG_R0, 14), 0);
        ASSERT_EQ(apf_gen_add_ldm(gen_tlv.get(), APF_REG_R1, APF_MEM_PACKET_SIZE), 0);
        ASSERT_EQ(apf_gen_add_jtlvne(gen_tlv.get(), apf_gen_cnt_drop_label(kCntDrop),
                                     APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE, 0x03u),
                  0);
        ASSERT_EQ(apf_gen_add_cnt_and_drop(gen_tlv.get(), kCntDrop), 0);
        ApfSession tlv_session(GenerateProgram(gen_tlv.get()));
        ASSERT_TRUE(tlv_session.valid());
        EXPECT_EQ(tlv_session.RunPacket(probe_pkt), kPass);
        EXPECT_EQ(tlv_session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
        EXPECT_EQ(tlv_session.ReadCounter(kCntDrop), 0u);
        tlv_session.ExpectExceptionBufferDumped();

        const uint8_t kSrvId[6] = {0x68, 0x53, 0x1C, 0x27, 0x7D, 0xCF};
        auto gen_sda = AllocGen(apf_version);
        ASSERT_NE(gen_sda, nullptr);
        ASSERT_EQ(apf_gen_add_li(gen_sda.get(), APF_REG_R0, 14), 0);
        ASSERT_EQ(apf_gen_add_li(gen_sda.get(), APF_REG_R1, 9), 0);
        ASSERT_EQ(apf_gen_add_jnansdaeq(gen_sda.get(), apf_gen_cnt_drop_label(kCntDrop),
                                        APF_SDA_CONFIG_ROLE_SUBSCRIBE, kSrvId, 0u, nullptr),
                  0);
        ASSERT_EQ(apf_gen_add_cnt_and_drop(gen_sda.get(), kCntDrop), 0);
        ApfSession sda_session(GenerateProgram(gen_sda.get()));
        ASSERT_TRUE(sda_session.valid());
        EXPECT_EQ(sda_session.RunPacket(probe_pkt), kPass);
        EXPECT_EQ(sda_session.ReadCounter(APF_COUNTER_TOTAL_PACKETS), 1u);
        EXPECT_EQ(sda_session.ReadCounter(kCntDrop), 0u);
        sda_session.ExpectExceptionBufferDumped();
    }
}

}  // namespace
