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

#include <stdint.h>
#include <string.h>
#include <ios>
#include <vector>
#include <gtest/gtest.h>

#include "apf_interpreter.h"
#include "test_program.h"
#include "apf_sda.h"
#include "apf_tlv.h"
#include "test_nan_frames.h"

namespace apf {

// TLV formats: the format byte of apf_internal_find_tlv().
constexpr uint8_t kIeFormat = 0x00;   // IEEE 802.11 elements: 1-byte Element ID and Length
constexpr uint8_t kNdFormat = 0x38;   // ND options: Length in units of 8 bytes, with the header

// A target type that fits no Type field: the call checks the whole chain.
constexpr uint32_t kNoType = 0xFFFFFFFF;

// Calls apf_internal_find_tlv() and checks that *value_ofs and *value_len are only written on
// match.
static match_result_type Find(const uint8_t* packet, uint32_t packet_len, uint32_t start_ofs,
                              uint32_t limit_ofs, uint8_t config, uint32_t target_type,
                              uint32_t* value_ofs, uint32_t* value_len) {
    const uint32_t old_ofs = *value_ofs;
    const uint32_t old_len = *value_len;
    const match_result_type ret = apf_internal_find_tlv(packet, packet_len, start_ofs, limit_ofs,
                                                        config, target_type, value_ofs, value_len);
    if (ret != match) {
        EXPECT_EQ(*value_ofs, old_ofs);
        EXPECT_EQ(*value_len, old_len);
    }
    return ret;
}

// Finds the first Vendor Specific TLV (type 0xdd) whose value starts with a 3-byte OUI: the
// value of each Vendor Specific TLV is checked, and the walk goes on at the next TLV.
static match_result_type FindVendorSpecific(const uint8_t* packet, uint32_t packet_len,
                                            uint32_t start_ofs, uint8_t config,
                                            const uint8_t* oui, uint32_t* value_ofs,
                                            uint32_t* value_len) {
    uint32_t ofs = 0;
    uint32_t len = 0;
    match_result_type ret;
    while ((ret = Find(packet, packet_len, start_ofs, packet_len, config, 0xdd, &ofs, &len)) ==
           match) {
        if (len >= 3 && !memcmp(packet + ofs, oui, 3)) {
            *value_ofs = ofs;
            *value_len = len;
            return match;
        }
        start_ofs = ofs + len;
    }
    return ret;
}

TEST(ApfTlvTest, ElementsWith1ByteLength) {
    // [0..3]:  Type 0x01, Len 2, Val [0xAA, 0xBB]
    // [4..8]:  Type 0x02, Len 3, Val [0x11, 0x22, 0x33]
    // [9..11]: Type 0x03, Len 1, Val [0xFF]
    const uint8_t packet[] = {
        0x01, 0x02, 0xaa, 0xbb,
        0x02, 0x03, 0x11, 0x22, 0x33,
        0x03, 0x01, 0xff
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x01, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 2u);

    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 6u);
    EXPECT_EQ(value_len, 3u);

    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 11u);
    EXPECT_EQ(value_len, 1u);

    // Not in the chain.
    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x04, &value_ofs, &value_len), nomatch);
}

TEST(ApfTlvTest, NanAttributesWith2ByteLittleEndianLength) {
    // [0..6]:   Attr 0x01, Len 4 (0x04, 0x00), 4 bytes data
    // [7..19]:  Attr 0x03 (SDA), Len 10 (0x0A, 0x00), 10 bytes data
    // [20..24]: Attr 0x04, Len 2 (0x02, 0x00), 2 bytes data
    const uint8_t packet[] = {
        0x01, 0x04, 0x00, 0x10, 0x20, 0x30, 0x40,
        0x03, 0x0a, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x04, 0x02, 0x00, 0xaa, 0xbb
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, kNanFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 10u);
    EXPECT_EQ(value_len, 10u);

    // value_ofs + value_len is the next attribute.
    EXPECT_EQ(Find(packet, len, value_ofs + value_len, len, kNanFormat, 0x04, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 23u);
    EXPECT_EQ(value_len, 2u);
}

TEST(ApfTlvTest, NanSdfAttributeChain) {
    // Wi-Fi Aware (NAN) Service Discovery Frame, constructed for this test: an 802.11 Public
    // Action header, the 6-byte NAN SDF header, then NAN attributes from offset 30.
    const uint8_t sdf[] = {
        // --- 802.11 management header (24 bytes, offsets 0..23) ---
        0xd0, 0x00,                         // Frame Control: Action
        0x00, 0x00,                         // Duration
        0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, // A1: NAN Management Multicast Address
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // A2: transmitter NAN Management Interface
        0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, // A3: NAN Cluster ID
        0x10, 0x00,                         // Sequence Control

        // --- NAN SDF header (6 bytes, offsets 24..29) ---
        0x04,                               // Category: Public Action
        0x09,                               // Action: Vendor Specific
        0x50, 0x6f, 0x9a,                   // OUI: Wi-Fi Alliance
        0x13,                               // OUI Type: NAN

        // --- NAN attributes (1-byte ID, 2-byte little-endian length) ---
        // Offset 30: Master Indication (ID 0x00), 2 bytes
        0x00, 0x02, 0x00,
        0x40,                               // Master Preference
        0x2a,                               // Random Factor

        // Offset 35: Cluster (ID 0x01), 7 bytes
        0x01, 0x07, 0x00,
        0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,

        // Offset 45: Service Descriptor Attribute (ID 0x03), 13 bytes
        0x03, 0x0d, 0x00,
        0x68, 0x53, 0x1c, 0x27, 0x7d, 0xcf, // Service ID
        0x01,                               // Instance ID
        0x00,                               // Requestor Instance ID
        0x10,                               // Service Control: Publish, Service Info present
        0x03, 0x01, 0x02, 0x03,             // Service Info: length 3, payload

        // Offset 61: NAN Availability (ID 0x12), 4 bytes
        0x12, 0x04, 0x00,
        0x11, 0x22, 0x33, 0x44
    };
    const uint32_t sdf_len = sizeof(sdf); // 68 bytes
    const uint32_t attr_ofs = 30;
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // The Service Descriptor Attribute.
    EXPECT_EQ(Find(sdf, sdf_len, attr_ofs, sdf_len, kNanFormat, 0x03, &value_ofs, &value_len),
              match);
    EXPECT_EQ(value_ofs, 48u);
    EXPECT_EQ(value_len, 13u);

    // Continue to the NAN Availability attribute, which ends the frame.
    EXPECT_EQ(Find(sdf, sdf_len, value_ofs + value_len, sdf_len, kNanFormat, 0x12, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 64u);
    EXPECT_EQ(value_len, 4u);
    EXPECT_EQ(value_ofs + value_len, sdf_len);

    // An attribute that is not in the frame.
    EXPECT_EQ(Find(sdf, sdf_len, attr_ofs, sdf_len, kNanFormat, 0x05, &value_ofs, &value_len),
              nomatch);

    // Attribute ID 0 (Master Indication) is an ordinary attribute: nothing ends the chain early.
    EXPECT_EQ(Find(sdf, sdf_len, attr_ofs, sdf_len, kNanFormat, 0x00, &value_ofs, &value_len),
              match);
    EXPECT_EQ(value_ofs, 33u);
    EXPECT_EQ(value_len, 2u);

    // The whole chain is well-formed.
    EXPECT_EQ(Find(sdf, sdf_len, attr_ofs, sdf_len, kNanFormat, kNoType, &value_ofs, &value_len),
              nomatch);
}

TEST(ApfTlvTest, CapturedNanSdfNonFirstSdaAndAttributeWalk) {
    // Captured over-the-air 802.11 NAN SDF frames where Device Capability (0x0f), DCEA (0x2a),
    // and two NAN Availability (0x12) attributes precede the mid-frame SDA (0x03), followed by
    // SDEA (0x0e), CSIA (0x22), SCIA (0x23), Country Code (0x0b), NPBA (0x2c), NIRA (0x2b), and
    // Extended WLAN Infrastructure (0x1e) (Service ID a4:97:75:64:df:aa).
    const uint32_t attr_ofs = 30;
    const uint8_t service_id[6] = {0xa4, 0x97, 0x75, 0x64, 0xdf, 0xaa};

    // 1. Unsolicited Publish SDF (260 bytes) with SDA header at 155 (payload at 158, 9 bytes).
    const uint32_t pkt1_len = sizeof(kCapturedPublishSdaOffset158Pkt);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // Locate the mid-frame SDA and feed its payload into apf_internal_match_nan_sda().
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x03,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 158u);
    EXPECT_EQ(value_len, 9u);
    EXPECT_EQ(apf_internal_match_nan_sda(kCapturedPublishSdaOffset158Pkt, pkt1_len, value_ofs,
                                         value_len, service_id, 0x01 /* Subscriber */, 1,
                                         nullptr),
              nan_sda_publish);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, value_ofs + value_len, pkt1_len,
                   kNanFormat, 0x03, &value_ofs, &value_len), nomatch);

    // Leapfrog both 51-byte NAN Availability (0x12) attributes preceding the SDA.
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x12,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 50u);
    EXPECT_EQ(value_len, 51u);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, value_ofs + value_len, pkt1_len,
                   kNanFormat, 0x12, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 104u);
    EXPECT_EQ(value_len, 51u);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, value_ofs + value_len, pkt1_len,
                   kNanFormat, 0x12, &value_ofs, &value_len), nomatch);

    // Country Code (0x0b) "US", NIRA (0x2b), and the final attribute (0x1e).
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x0b,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 207u);
    EXPECT_EQ(value_len, 2u);
    EXPECT_EQ(kCapturedPublishSdaOffset158Pkt[value_ofs], 'U');
    EXPECT_EQ(kCapturedPublishSdaOffset158Pkt[value_ofs + 1], 'S');
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x2b,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 220u);
    EXPECT_EQ(value_len, 17u);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x1e,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 240u);
    EXPECT_EQ(value_len, 20u);
    EXPECT_EQ(value_ofs + value_len, pkt1_len);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat, 0x33,
                   &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset158Pkt, pkt1_len, attr_ofs, pkt1_len, kNanFormat,
                   kNoType, &value_ofs, &value_len), nomatch);

    // 2. Second captured Unsolicited Publish SDF (248 bytes) with SDA header at 143 (payload 146).
    const uint32_t pkt2_len = sizeof(kCapturedPublishSdaOffset146Pkt);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset146Pkt, pkt2_len, attr_ofs, pkt2_len, kNanFormat, 0x03,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 146u);
    EXPECT_EQ(value_len, 9u);
    EXPECT_EQ(apf_internal_match_nan_sda(kCapturedPublishSdaOffset146Pkt, pkt2_len, value_ofs,
                                         value_len, service_id, 0x01 /* Subscriber */, 1,
                                         nullptr),
              nan_sda_publish);
    EXPECT_EQ(Find(kCapturedPublishSdaOffset146Pkt, pkt2_len, attr_ofs, pkt2_len, kNanFormat, 0x1e,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 228u);
    EXPECT_EQ(value_len, 20u);
    EXPECT_EQ(value_ofs + value_len, pkt2_len);
}

TEST(ApfTlvTest, CapturedNanSdfMatchingFilterSrfAndVendorOui) {
    // Captured over-the-air 802.11 NAN SDF frames covering SDAs with Matching Filters, Bloom
    // Filter SRFs, multiple NDC (0x13) attributes, and NAN Vendor Specific (0xdd) OUIs.
    const uint32_t attr_ofs = 30;
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // 1. Active Subscribe SDF (213 bytes) with 24-byte Matching Filter in SDA (34 bytes).
    const uint8_t mf_service_id[6] = {0xb4, 0x26, 0x6b, 0xab, 0x05, 0x07};
    const uint32_t mf_len = sizeof(kCapturedActiveSubscribeMfPkt);
    EXPECT_EQ(Find(kCapturedActiveSubscribeMfPkt, mf_len, attr_ofs, mf_len, kNanFormat, 0x03,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 33u);
    EXPECT_EQ(value_len, 34u);
    EXPECT_EQ(apf_internal_match_nan_sda(kCapturedActiveSubscribeMfPkt, mf_len, value_ofs,
                                         value_len, mf_service_id,
                                         0x04 /* Solicited Publisher */, 0, nullptr),
              nan_sda_subscribe);
    EXPECT_EQ(Find(kCapturedActiveSubscribeMfPkt, mf_len, value_ofs + value_len, mf_len,
                   kNanFormat, 0x12, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 137u);
    EXPECT_EQ(value_len, 76u);
    EXPECT_EQ(value_ofs + value_len, mf_len);

    // 2. Unsolicited Publish SDF (217 bytes) ending with Vendor Specific (0xdd, OUI 00:90:4c).
    const uint32_t pub_len = sizeof(kCapturedUnsolicitedPublishPkt);
    const uint8_t oui_00904c[] = {0x00, 0x90, 0x4c};
    const uint8_t oui_0017f2[] = {0x00, 0x17, 0xf2};
    EXPECT_EQ(Find(kCapturedUnsolicitedPublishPkt, pub_len, attr_ofs, pub_len, kNanFormat, 0x1a,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 167u);
    EXPECT_EQ(value_len, 3u);
    EXPECT_EQ(FindVendorSpecific(kCapturedUnsolicitedPublishPkt, pub_len, attr_ofs, kNanFormat,
                                 oui_00904c, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 198u);
    EXPECT_EQ(value_len, 19u);
    EXPECT_EQ(value_ofs + value_len, pub_len);
    EXPECT_EQ(FindVendorSpecific(kCapturedUnsolicitedPublishPkt, pub_len, attr_ofs, kNanFormat,
                                 oui_0017f2, &value_ofs, &value_len), nomatch);

    // 3. Active Subscribe SDF (226 bytes) with Exclude Bloom Filter SRF, two NDC (0x13)
    // attributes, and Vendor Specific (0xdd, OUI 00:17:f2).
    const uint8_t bf_service_id[6] = {0xa4, 0x97, 0x75, 0x64, 0xdf, 0xaa};
    const uint8_t excluded_nmi[6] = {0x02, 0x02, 0xfc, 0x67, 0x76, 0xa7};
    const uint8_t other_nmi[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint32_t bf_len = sizeof(kCapturedSubscribeBfIdx0Pkt);
    EXPECT_EQ(Find(kCapturedSubscribeBfIdx0Pkt, bf_len, attr_ofs, bf_len, kNanFormat, 0x03,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 33u);
    EXPECT_EQ(value_len, 17u);
    EXPECT_EQ(apf_internal_match_nan_sda(kCapturedSubscribeBfIdx0Pkt, bf_len, value_ofs, value_len,
                                         bf_service_id,
                                         0x0c /* Solicited Publisher + SRF enable */, 1,
                                         excluded_nmi),
              nan_sda_ignore);
    EXPECT_EQ(apf_internal_match_nan_sda(kCapturedSubscribeBfIdx0Pkt, bf_len, value_ofs, value_len,
                                         bf_service_id,
                                         0x0c /* Solicited Publisher + SRF enable */, 1,
                                         other_nmi),
              nan_sda_subscribe);

    // Leapfrog both NDC (0x13) attributes and match the trailing 00:17:f2 Vendor Specific OUI.
    EXPECT_EQ(Find(kCapturedSubscribeBfIdx0Pkt, bf_len, attr_ofs, bf_len, kNanFormat, 0x13,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 158u);
    EXPECT_EQ(value_len, 12u);
    EXPECT_EQ(Find(kCapturedSubscribeBfIdx0Pkt, bf_len, value_ofs + value_len, bf_len, kNanFormat,
                   0x13, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 173u);
    EXPECT_EQ(value_len, 13u);
    EXPECT_EQ(Find(kCapturedSubscribeBfIdx0Pkt, bf_len, value_ofs + value_len, bf_len, kNanFormat,
                   0x13, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(FindVendorSpecific(kCapturedSubscribeBfIdx0Pkt, bf_len, attr_ofs, kNanFormat,
                                 oui_0017f2, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 217u);
    EXPECT_EQ(value_len, 9u);
    EXPECT_EQ(value_ofs + value_len, bf_len);
}

TEST(ApfTlvTest, TwoByteBigEndianLength) {
    // 1-byte Type, 2-byte big-endian Length.
    const uint8_t two_byte_be = 0x02;
    // [0..4]: Type 0x12, Len 2 (0x00, 0x02), Val [0xAA, 0xBB]
    // [5..7]: Type 0x34, Len 0
    const uint8_t packet[] = {
        0x12, 0x00, 0x02, 0xaa, 0xbb,
        0x34, 0x00, 0x00
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, two_byte_be, 0x12, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 3u);
    EXPECT_EQ(value_len, 2u);

    // An empty value at the very end of the chain.
    EXPECT_EQ(Find(packet, len, 0, len, two_byte_be, 0x34, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 8u);
    EXPECT_EQ(value_len, 0u);

    // Read as little-endian, the first Length is 0x0200: the chain is malformed.
    EXPECT_EQ(Find(packet, len, 0, len, kNanFormat, 0x34, &value_ofs, &value_len),
              error_packet);
}

TEST(ApfTlvTest, LengthMultiplierShift) {
    // Length unit of 2 bytes (length_shift 1)
    const uint8_t shift_1 = 0x08;
    // Type 0x01, Len 2 on wire -> 4-byte value, 1 + 1 + 4 = 6 bytes in total
    // Type 0x02, Len 1 on wire -> 2-byte value, 1 + 1 + 2 = 4 bytes in total
    const uint8_t packet[] = {
        0x01, 0x02, 0x11, 0x22, 0x33, 0x44,
        0x02, 0x01, 0xaa, 0xbb
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, shift_1, 0x01, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 4u);

    EXPECT_EQ(Find(packet, len, 0, len, shift_1, 0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 8u);
    EXPECT_EQ(value_len, 2u);
}

TEST(ApfTlvTest, LengthIncludesHeader) {
    // The Length includes the 2-byte Type and Length fields
    const uint8_t includes_header = 0x20;
    // Len = 5 on wire means 2 bytes header + 3 bytes value
    const uint8_t packet[] = {
        0x01, 0x05, 0xaa, 0xbb, 0xcc,
        0x02, 0x04, 0xdd, 0xee
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, includes_header, 0x01, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 3u);

    EXPECT_EQ(Find(packet, len, 0, len, includes_header, 0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 7u);
    EXPECT_EQ(value_len, 2u);
}

TEST(ApfTlvTest, LengthShorterThanHeaderIsMalformed) {
    const uint8_t includes_header = 0x20;
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // A declared length of 1 is shorter than the 2-byte Type and Length fields.
    const uint8_t len_1[] = {0x01, 0x01, 0xee, 0xee, 0x02, 0x02};
    EXPECT_EQ(Find(len_1, sizeof(len_1), 0, sizeof(len_1), includes_header, 0x01, &value_ofs,
                   &value_len), error_packet);
    // The malformed TLV ends the chain, so the TLV after it is not found either.
    EXPECT_EQ(Find(len_1, sizeof(len_1), 0, sizeof(len_1), includes_header, 0x02, &value_ofs,
                   &value_len), error_packet);

    // A declared length of 0.
    const uint8_t len_0[] = {0x01, 0x00, 0x02, 0x02};
    EXPECT_EQ(Find(len_0, sizeof(len_0), 0, sizeof(len_0), includes_header, 0x01, &value_ofs,
                   &value_len), error_packet);

    // 2-byte big-endian Length (3-byte header): a declared length of 2.
    const uint8_t len_2_of_3[] = {0x01, 0x00, 0x02, 0x02, 0x00, 0x03};
    EXPECT_EQ(Find(len_2_of_3, sizeof(len_2_of_3), 0, sizeof(len_2_of_3), 0x22, 0x02,
                   &value_ofs, &value_len), error_packet);

    // A declared length equal to the header is a TLV with an empty value.
    const uint8_t empty_value[] = {0x01, 0x02, 0x02, 0x03, 0xaa};
    EXPECT_EQ(Find(empty_value, sizeof(empty_value), 0, sizeof(empty_value), includes_header,
                   0x01, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 0u);
    EXPECT_EQ(Find(empty_value, sizeof(empty_value), 0, sizeof(empty_value), includes_header,
                   0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 4u);
    EXPECT_EQ(value_len, 1u);
}

TEST(ApfTlvTest, ZeroLengthElementIsEmptyValue) {
    // 802.11 elements: an empty SSID (the wildcard SSID) followed by Supported Rates.
    const uint8_t elements[] = {
        0x00, 0x00,
        0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24
    };
    const uint32_t len = sizeof(elements);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0x00, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 0u);

    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0x01, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 4u);
    EXPECT_EQ(value_len, 8u);
}

TEST(ApfTlvTest, TrailingBytesShorterThanHeader) {
    // A NAN attribute followed by 2 bytes, fewer than the 3-byte attribute header.
    const uint8_t packet[] = {0x03, 0x02, 0x00, 0xaa, 0xbb, 0x12, 0x04};
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet, len, 0, len, kNanFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 3u);
    EXPECT_EQ(value_len, 2u);

    EXPECT_EQ(Find(packet, len, 0, len, kNanFormat, 0x12, &value_ofs, &value_len), error_packet);
    EXPECT_EQ(Find(packet, len, 0, len, kNanFormat, kNoType, &value_ofs, &value_len),
              error_packet);
}

TEST(ApfTlvTest, BoundsAndMalformedSafety) {
    const uint8_t packet[] = {
        0x01, 0x05, 0xaa, 0xbb // Wire claims 5 bytes, but buffer only has 2 bytes payload
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // A TLV that runs past the end of the buffer is malformed.
    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x01, &value_ofs, &value_len), error_packet);

    // An empty chain (including NULL packet with packet_len == 0, as in APF timer runs).
    EXPECT_EQ(Find(packet, 0, 0, 0, kIeFormat, 0x01, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(nullptr, 0, 0, 0, kIeFormat, 0x01, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(nullptr, 0, 1, 0, kIeFormat, 0x01, &value_ofs, &value_len), error_packet);

    // One byte is fewer than the Type and Length fields.
    EXPECT_EQ(Find(packet, 1, 0, 1, kIeFormat, 0x01, &value_ofs, &value_len), error_packet);

    // start_ofs past the end of the packet, or past limit_ofs: malformed (e.g. packet truncated
    // before a fixed header ends).
    EXPECT_EQ(Find(packet, len, 100, len, kIeFormat, 0x01, &value_ofs, &value_len), error_packet);
    EXPECT_EQ(Find(packet, len, 3, 2, kIeFormat, 0x01, &value_ofs, &value_len), error_packet);

    // limit_ofs cuts off a TLV.
    const uint8_t valid_packet[] = {0x01, 0x02, 0xaa, 0xbb, 0x02, 0x02, 0xcc, 0xdd};
    EXPECT_EQ(Find(valid_packet, sizeof(valid_packet), 0, 3, kIeFormat, 0x01, &value_ofs,
                   &value_len), error_packet);
}

TEST(ApfTlvTest, ChainEndBoundaries) {
    // [0..3]: Type 0x01, Len 2; [4..6]: Type 0x02, Len 1
    const uint8_t packet[] = {0x01, 0x02, 0xaa, 0xbb, 0x02, 0x01, 0xcc};
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // The last TLV ends exactly at the end of the chain.
    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 6u);
    EXPECT_EQ(value_len, 1u);
    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, kNoType, &value_ofs, &value_len), nomatch);

    // One byte short: the last TLV runs past limit_ofs.
    EXPECT_EQ(Find(packet, len, 0, 6, kIeFormat, 0x02, &value_ofs, &value_len), error_packet);

    // A limit_ofs past the end of the packet is clamped to packet_len...
    value_ofs = 0;
    value_len = 0;
    EXPECT_EQ(Find(packet, len, 0, 0xFFFFFFFFu, kIeFormat, 0x02, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 6u);
    EXPECT_EQ(value_len, 1u);
    // ...and a packet_len smaller than limit_ofs ends the chain.
    EXPECT_EQ(Find(packet, 6, 0, len, kIeFormat, 0x02, &value_ofs, &value_len), error_packet);

    // Starting at the last offset where a header still fits: a TLV with an empty value, whose
    // value starts at the end of the chain.
    const uint8_t empty_last[] = {0x01, 0x01, 0xaa, 0x05, 0x00};
    EXPECT_EQ(Find(empty_last, sizeof(empty_last), 3, sizeof(empty_last), kIeFormat, 0x05,
                   &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 5u);
    EXPECT_EQ(value_len, 0u);

    // start_ofs == end is a clean empty chain (nomatch); start_ofs > end, including values near
    // 2^32, is malformed (error_packet).
    EXPECT_EQ(Find(packet, len, len, len, kIeFormat, 0x01, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(packet, len, len, 0xFFFFFFFFu, kIeFormat, kNoType, &value_ofs, &value_len),
              nomatch);
    EXPECT_EQ(Find(packet, len, len + 1, len, kIeFormat, 0x01, &value_ofs, &value_len),
              error_packet);
    EXPECT_EQ(Find(packet, len, 0xFFFFFFF0u, 0xFFFFFFFFu, kIeFormat, 0x01, &value_ofs,
                   &value_len), error_packet);
    EXPECT_EQ(Find(packet, len, 0xFFFFFFFFu, 0xFFFFFFFFu, kIeFormat, kNoType, &value_ofs,
                   &value_len), error_packet);
}

TEST(ApfTlvTest, LargeLengthsDoNotOverflow) {
    // 2-byte Length 0xFFFF in units of 8 bytes is 524280 bytes, far past the end of the buffer.
    const uint8_t packet[] = {0x01, 0xff, 0xff, 0xaa};
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;
    // Big-endian and little-endian, with and without the header included.
    const uint8_t configs[] = {0x1a, 0x1e, 0x3a, 0x3e};
    for (const uint8_t config : configs) {
        EXPECT_EQ(Find(packet, len, 0, len, config, 0x01, &value_ofs, &value_len), error_packet)
                << "config " << static_cast<int>(config);
    }
}

TEST(ApfTlvTest, Icmpv6NeighborDiscoveryOptions) {
    const uint8_t options[] = {
        // Offset 0: Source Link-Layer Address (type 1), length 1 (8 bytes)
        0x01, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        // Offset 8: MTU (type 5), length 1 (8 bytes), MTU 1500
        0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc,
        // Offset 16: Prefix Information (type 3), length 4 (32 bytes), 2001:db8::/64
        0x03, 0x04, 0x40, 0xc0,
        0x00, 0x27, 0x8d, 0x00,             // Valid Lifetime
        0x00, 0x09, 0x3a, 0x80,             // Preferred Lifetime
        0x00, 0x00, 0x00, 0x00,             // Reserved
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    const uint32_t len = sizeof(options);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 18u);
    EXPECT_EQ(value_len, 30u);

    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, 0x05, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 10u);
    EXPECT_EQ(value_len, 6u);

    // A length of 0 is malformed (RFC 4861).
    const uint8_t zero_len[] = {0x01, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    EXPECT_EQ(Find(zero_len, sizeof(zero_len), 0, sizeof(zero_len), kNdFormat, 0x01, &value_ofs,
                   &value_len), error_packet);
}

TEST(ApfTlvTest, FullChainValidationFindsZeroLengthNdOptionAfterMatch) {
    // [PIO][option with length 0][RDNSS]: RFC 4861 section 4.6 says to discard the packet.
    const uint8_t options[] = {
        // Offset 0: Prefix Information (type 3), length 4 (32 bytes)
        0x03, 0x04, 0x40, 0xc0, 0x00, 0x27, 0x8d, 0x00, 0x00, 0x09, 0x3a, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Offset 32: type 1, length 0
        0x01, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        // Offset 40: RDNSS (type 25), length 3 (24 bytes)
        0x19, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x10,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53
    };
    const uint32_t len = sizeof(options);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // The PIO comes before the malformed option, so a search for it alone succeeds...
    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 30u);
    // ...while the RDNSS option after it is unreachable...
    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, 0x19, &value_ofs, &value_len), error_packet);
    // ...and only a walk of the whole chain shows that the packet must be discarded.
    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, kNoType, &value_ofs, &value_len),
              error_packet);
    // Any target that does not fit the Type field walks the whole chain.
    EXPECT_EQ(Find(options, len, 0, len, kNdFormat, 0x100, &value_ofs, &value_len),
              error_packet);

    // Without the zero-length option the chain is well-formed.
    std::vector<uint8_t> fixed(options, options + 32);
    fixed.insert(fixed.end(), options + 40, options + len);
    const uint32_t fixed_len = static_cast<uint32_t>(fixed.size());
    EXPECT_EQ(Find(fixed.data(), fixed_len, 0, fixed_len, kNdFormat, kNoType, &value_ofs,
                   &value_len), nomatch);
    EXPECT_EQ(Find(fixed.data(), fixed_len, 0, fixed_len, kNdFormat, 0x19, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 34u);
    EXPECT_EQ(value_len, 22u);
}

TEST(ApfTlvTest, TargetsThatDoNotFitTheTypeField) {
    // Element ID Extension (255) and an element with ID 3.
    const uint8_t elements[] = {0xff, 0x02, 0x23, 0x11, 0x03, 0x01, 0xaa};
    const uint32_t len = sizeof(elements);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // No truncation to 8 bits: 0x103 is not 0x03, and 0xFFFFFFFF is not 0xFF.
    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0x103, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0x1ff, &value_ofs, &value_len), nomatch);
    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, kNoType, &value_ofs, &value_len), nomatch);

    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0xff, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 2u);
    EXPECT_EQ(Find(elements, len, 0, len, kIeFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 6u);
    EXPECT_EQ(value_len, 1u);
}

TEST(ApfTlvTest, NestedWalkAndMultipleSdas) {
    // NAN attributes (from offset 0): two top-level SDAs, and a NAN Proxy Meta attribute (0x33)
    // whose value is the 6-byte NMI of the original publisher followed by attributes that
    // include a third SDA (as built by wpa_supplicant's nan_de_tx_sdf()).
    const uint8_t attrs[] = {
        // Offset 0: Cluster (0x01), 7 bytes
        0x01, 0x07, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,
        // Offset 10: SDA #1 (0x03), 9 bytes: Service ID, Instance ID 1, Requestor 0, Publish
        0x03, 0x09, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x01, 0x00, 0x00,
        // Offset 22: Proxy Meta (0x33), 6 + 12 + 6 = 24 bytes
        0x33, 0x18, 0x00,
        0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,       // NMI of the original publisher
        // Offset 31: SDA #3 (0x03), 9 bytes, inside the Proxy Meta attribute
        0x03, 0x09, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x03, 0x00, 0x00,
        // Offset 43: SDEA (0x0e), 3 bytes, inside the Proxy Meta attribute
        0x0e, 0x03, 0x00, 0x03, 0x00, 0x00,
        // Offset 49: SDA #2 (0x03), 9 bytes
        0x03, 0x09, 0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x02, 0x00, 0x00,
        // Offset 61: NAN Availability (0x12), 4 bytes
        0x12, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44
    };
    const uint32_t len = sizeof(attrs);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // Walk every top-level SDA: the one inside the Proxy Meta attribute is not top-level.
    std::vector<uint32_t> sdas;
    uint32_t start = 0;
    while (Find(attrs, len, start, len, kNanFormat, 0x03, &value_ofs, &value_len) == match) {
        EXPECT_EQ(value_len, 9u);
        sdas.push_back(value_ofs);
        start = value_ofs + value_len;
    }
    EXPECT_EQ(sdas, (std::vector<uint32_t>{13, 52}));
    EXPECT_EQ(attrs[13], 0x11);
    EXPECT_EQ(attrs[52], 0x22);

    // The nested walk: from the attribute after the NMI to the end of the Proxy Meta value.
    EXPECT_EQ(Find(attrs, len, 0, len, kNanFormat, 0x33, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 25u);
    EXPECT_EQ(value_len, 24u);
    const uint32_t nested_limit = value_ofs + value_len;
    EXPECT_EQ(Find(attrs, len, value_ofs + 6, nested_limit, kNanFormat, 0x03, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 34u);
    EXPECT_EQ(value_len, 9u);
    EXPECT_EQ(attrs[value_ofs], 0x33);
    EXPECT_EQ(Find(attrs, len, value_ofs + value_len, nested_limit, kNanFormat, 0x03, &value_ofs,
                   &value_len), nomatch);
    // The nested chain stops at the end of the Proxy Meta value, before SDA #2.
    EXPECT_EQ(Find(attrs, len, 31, nested_limit, kNanFormat, 0x12, &value_ofs, &value_len),
              nomatch);
    EXPECT_EQ(Find(attrs, len, 31, nested_limit, kNanFormat, kNoType, &value_ofs, &value_len),
              nomatch);
}

TEST(ApfTlvTest, NdOptionsBeforeTrailingBytesAreClampedByTheLimit) {
    // A Neighbor Solicitation with a Source Link-Layer Address option, followed by 8 bytes of
    // trailing zeros (such as a frame trailer or FCS) past the end of the IPv6 payload.
    std::vector<uint8_t> packet = {
        // Ethernet
        0x33, 0x33, 0xff, 0x00, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x86, 0xdd,
        // IPv6: Payload Length 32, Next Header ICMPv6, Hop Limit 255
        0x60, 0x00, 0x00, 0x00, 0x00, 0x20, 0x3a, 0xff,
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // source fe80::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // destination ff02::1:ff00:1
        0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x01,
        // ICMPv6 Neighbor Solicitation: type, code, checksum, reserved, target address
        0x87, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // target fe80::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // Offset 78: Source Link-Layer Address option
        0x01, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        // Offset 86: past the IPv6 payload
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    const uint32_t len = static_cast<uint32_t>(packet.size());
    const uint32_t payload_len = static_cast<uint32_t>((packet[18] << 8) | packet[19]);
    const uint32_t limit = ETH_HLEN + IPV6_HLEN + payload_len;  // ICMPv6 has no length field
    const uint32_t options = ETH_HLEN + IPV6_HLEN + 24;
    ASSERT_EQ(limit, 86u);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    EXPECT_EQ(Find(packet.data(), len, options, limit, kNdFormat, 0x01, &value_ofs, &value_len),
              match);
    EXPECT_EQ(value_ofs, 80u);
    EXPECT_EQ(value_len, 6u);
    EXPECT_EQ(Find(packet.data(), len, options, limit, kNdFormat, 0x02, &value_ofs, &value_len),
              nomatch);
    EXPECT_EQ(Find(packet.data(), len, options, limit, kNdFormat, kNoType, &value_ofs,
                   &value_len), nomatch);

    // With the end of the buffer as the limit, the zeros are an option with length 0.
    EXPECT_EQ(Find(packet.data(), len, options, len, kNdFormat, 0x02, &value_ofs, &value_len),
              error_packet);
    EXPECT_EQ(Find(packet.data(), len, options, len, kNdFormat, kNoType, &value_ofs, &value_len),
              error_packet);
}

TEST(ApfTlvTest, OutputsAreOnlyWrittenOnMatch) {
    const uint8_t packet[] = {0x01, 0x01, 0xaa, 0x02, 0x05, 0xbb};
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0x11111111;
    uint32_t value_len = 0x22222222;

    // nomatch: an empty chain, and a chain that ends cleanly.
    EXPECT_EQ(apf_internal_find_tlv(packet, len, len, len, kIeFormat, 0x01, &value_ofs,
                                    &value_len), nomatch);
    EXPECT_EQ(apf_internal_find_tlv(packet, 3, 0, 3, kIeFormat, 0x02, &value_ofs, &value_len),
              nomatch);
    EXPECT_EQ(value_ofs, 0x11111111u);
    EXPECT_EQ(value_len, 0x22222222u);

    // error_packet: the second TLV runs past the end.
    EXPECT_EQ(apf_internal_find_tlv(packet, len, 0, len, kIeFormat, 0x02, &value_ofs,
                                    &value_len), error_packet);
    EXPECT_EQ(value_ofs, 0x11111111u);
    EXPECT_EQ(value_len, 0x22222222u);

    // error_program: a reserved format bit.
    EXPECT_EQ(apf_internal_find_tlv(packet, len, 0, len, 0x40, 0x01, &value_ofs, &value_len),
              error_program);
    EXPECT_EQ(value_ofs, 0x11111111u);
    EXPECT_EQ(value_len, 0x22222222u);

    // match
    EXPECT_EQ(apf_internal_find_tlv(packet, len, 0, len, kIeFormat, 0x01, &value_ofs,
                                    &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 1u);
}

TEST(ApfTlvTest, ReservedFormatBitsAreProgramErrors) {
    const uint8_t packet[] = {0x01, 0x01, 0xaa};
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    for (uint32_t config = 0; config < 256; config++) {
        const uint8_t format = static_cast<uint8_t>(config);
        const match_result_type found = Find(packet, len, 0, len, format, 0x01, &value_ofs,
                                             &value_len);
        if ((config & 0xC1) || (config & 0x06) == 0x04) {
            // 2-byte Type (bit 0), skip/end item (bits 6-7), or little-endian without 2-byte
            // Length (bit 2 without bit 1): rejected before any read of the packet, even when
            // the chain is empty or start_ofs > end.
            EXPECT_EQ(found, error_program) << "config " << config;
            EXPECT_EQ(Find(packet, len, len, len, format, 0x01, &value_ofs, &value_len),
                      error_program) << "config " << config;
            EXPECT_EQ(Find(nullptr, 0, 0, 0, format, kNoType, &value_ofs, &value_len),
                      error_program) << "config " << config;
            EXPECT_EQ(Find(nullptr, 0, 10, 0, format, kNoType, &value_ofs, &value_len),
                      error_program) << "config " << config;
        } else {
            // Every other format byte (24 total) is valid.
            EXPECT_NE(found, error_program) << "config " << config;
        }
    }
}

TEST(ApfTlvTest, TwoByteLengthOver255) {
    // Exercises 2-byte Length >= 256 (0x0104 = 260 bytes) in both little-endian (NAN, 0x06) and
    // big-endian (0x02), verifying both high-byte decoding and endianness mismatch detection.
    const uint32_t large_len = 0x0104;  // 260 bytes; byte-swapped is 0x0401 = 1025 bytes.
    for (const bool is_le : {true, false}) {
        const uint8_t config = is_le ? kNanFormat : 0x02;
        const uint8_t opposite_config = is_le ? 0x02 : kNanFormat;
        std::vector<uint8_t> packet;
        // TLV #1: Type 0x12, Length 260
        packet.push_back(0x12);
        packet.push_back(is_le ? 0x04 : 0x01);
        packet.push_back(is_le ? 0x01 : 0x04);
        packet.insert(packet.end(), large_len, 0xaa);
        // TLV #2: Type 0x03 (SDA), Length 9, starting at offset 263 (value at 266)
        packet.push_back(0x03);
        packet.push_back(is_le ? 0x09 : 0x00);
        packet.push_back(is_le ? 0x00 : 0x09);
        packet.insert(packet.end(), 9, 0xbb);

        const uint32_t len = static_cast<uint32_t>(packet.size());
        ASSERT_EQ(len, 3u + large_len + 3u + 9u);
        uint32_t value_ofs = 0;
        uint32_t value_len = 0;

        // Match the >= 256-byte TLV itself.
        EXPECT_EQ(Find(packet.data(), len, 0, len, config, 0x12, &value_ofs, &value_len), match)
                << "is_le=" << is_le;
        EXPECT_EQ(value_ofs, 3u);
        EXPECT_EQ(value_len, large_len);

        // Step past the >= 256-byte TLV to match TLV #2.
        EXPECT_EQ(Find(packet.data(), len, 0, len, config, 0x03, &value_ofs, &value_len), match)
                << "is_le=" << is_le;
        EXPECT_EQ(value_ofs, 3u + large_len + 3u);
        EXPECT_EQ(value_len, 9u);

        // Full-chain validation succeeds; 1 byte short fails; opposite endianness sees 1025 -> err.
        EXPECT_EQ(Find(packet.data(), len, 0, len, config, kNoType, &value_ofs, &value_len),
                  nomatch);
        EXPECT_EQ(Find(packet.data(), len - 1, 0, len - 1, config, 0x03, &value_ofs, &value_len),
                  error_packet);
        EXPECT_EQ(Find(packet.data(), len, 0, len, opposite_config, 0x03, &value_ofs, &value_len),
                  error_packet);
    }
}

TEST(ApfTlvTest, AllValidFormatBytes) {
    // Table-driven check across every valid format byte (all 24 combinations of (bit 1, bit 2) in
    // {00, 10, 11}, bits 3-4 shift 0..3, and bit 5 header-inclusive).
    auto append_tlv = [](std::vector<uint8_t>& buf, uint8_t config, uint8_t type,
                         uint32_t wire_len, uint8_t fill) {
        const uint32_t header_size = 2u + ((config >> 1) & 1u);
        const bool is_le = (config & 0x04u) != 0;
        const uint32_t shift = (config >> 3) & 3u;
        const bool includes_hdr = (config & 0x20u) != 0;
        const uint32_t total_bytes = wire_len << shift;
        ASSERT_GE(total_bytes, includes_hdr ? header_size : 0u);
        const uint32_t val_len = includes_hdr ? total_bytes - header_size : total_bytes;
        buf.push_back(type);
        if (header_size == 2u) {
            buf.push_back(static_cast<uint8_t>(wire_len));
        } else if (is_le) {
            buf.push_back(static_cast<uint8_t>(wire_len & 0xffu));
            buf.push_back(static_cast<uint8_t>((wire_len >> 8) & 0xffu));
        } else {
            buf.push_back(static_cast<uint8_t>((wire_len >> 8) & 0xffu));
            buf.push_back(static_cast<uint8_t>(wire_len & 0xffu));
        }
        buf.insert(buf.end(), val_len, fill);
    };

    uint32_t valid_count = 0;
    for (uint32_t cfg = 0; cfg < 256; cfg++) {
        if ((cfg & 0xC1u) || (cfg & 0x06u) == 0x04u) continue;
        valid_count++;
        const uint8_t config = static_cast<uint8_t>(cfg);
        SCOPED_TRACE(testing::Message() << "config=0x" << std::hex << cfg);

        const uint32_t header_size = 2u + ((config >> 1) & 1u);
        const uint32_t shift = (config >> 3) & 3u;
        const bool includes_hdr = (config & 0x20u) != 0;

        // Use a multi-byte wire length (0x0102 = 258, distinct high/low bytes) for 2-byte lengths,
        // and the minimal valid wire length for TLV #3 (0 when !includes_hdr, ceil(hdr/unit) when
        // includes_hdr).
        const uint32_t w1 = (header_size == 3u) ? 0x0102u : 5u;
        const uint32_t w2 = 4u;
        const uint32_t w3 = includes_hdr ? ((header_size + (1u << shift) - 1u) >> shift) : 0u;

        std::vector<uint8_t> buf;
        append_tlv(buf, config, 0x11, w1, 0xa1);
        const uint32_t ofs2 = static_cast<uint32_t>(buf.size());
        append_tlv(buf, config, 0x22, w2, 0xa2);
        const uint32_t ofs3 = static_cast<uint32_t>(buf.size());
        append_tlv(buf, config, 0x33, w3, 0xa3);
        const uint32_t len = static_cast<uint32_t>(buf.size());

        const uint32_t val1_len = (w1 << shift) - (includes_hdr ? header_size : 0u);
        const uint32_t val2_len = (w2 << shift) - (includes_hdr ? header_size : 0u);
        const uint32_t val3_len = (w3 << shift) - (includes_hdr ? header_size : 0u);

        uint32_t value_ofs = 0;
        uint32_t value_len = 0;

        // Match each TLV and validate the full chain.
        EXPECT_EQ(Find(buf.data(), len, 0, len, config, 0x11, &value_ofs, &value_len), match);
        EXPECT_EQ(value_ofs, header_size);
        EXPECT_EQ(value_len, val1_len);

        EXPECT_EQ(Find(buf.data(), len, 0, len, config, 0x22, &value_ofs, &value_len), match);
        EXPECT_EQ(value_ofs, ofs2 + header_size);
        EXPECT_EQ(value_len, val2_len);

        EXPECT_EQ(Find(buf.data(), len, 0, len, config, 0x33, &value_ofs, &value_len), match);
        EXPECT_EQ(value_ofs, ofs3 + header_size);
        EXPECT_EQ(value_len, val3_len);

        EXPECT_EQ(Find(buf.data(), len, 0, len, config, kNoType, &value_ofs, &value_len), nomatch);
        EXPECT_EQ(Find(buf.data(), len, len, len, config, 0x11, &value_ofs, &value_len), nomatch);
        EXPECT_EQ(Find(buf.data(), len, len + 1, len, config, 0x11, &value_ofs, &value_len),
                  error_packet);

        // Truncation: 1 byte short of header or 1 byte short of TLV #2 value.
        EXPECT_EQ(Find(buf.data(), len, ofs2, ofs2 + header_size - 1, config, 0x22, &value_ofs,
                       &value_len), error_packet);
        EXPECT_EQ(Find(buf.data(), len, 0, ofs3 - 1, config, 0x22, &value_ofs, &value_len),
                  error_packet);

        // For 2-byte lengths, flipping endianness turns 0x0102 (258) into 0x0201 (513) -> overrun.
        if (header_size == 3u) {
            EXPECT_EQ(Find(buf.data(), len, 0, len, config ^ 0x04u, 0x22, &value_ofs, &value_len),
                      error_packet);
        }

        // For header-inclusive formats, the largest wire length shorter than header_size fails.
        if (includes_hdr) {
            const uint32_t bad_w = (header_size - 1u) >> shift;
            std::vector<uint8_t> bad;
            bad.push_back(0x11);
            if (header_size == 2u) {
                bad.push_back(static_cast<uint8_t>(bad_w));
            } else if (config & 0x04u) {
                bad.push_back(static_cast<uint8_t>(bad_w & 0xffu));
                bad.push_back(static_cast<uint8_t>((bad_w >> 8) & 0xffu));
            } else {
                bad.push_back(static_cast<uint8_t>((bad_w >> 8) & 0xffu));
                bad.push_back(static_cast<uint8_t>(bad_w & 0xffu));
            }
            bad.insert(bad.end(), 16, 0x00);
            const uint32_t bad_len = static_cast<uint32_t>(bad.size());
            EXPECT_EQ(Find(bad.data(), bad_len, 0, bad_len, config, 0x11, &value_ofs, &value_len),
                      error_packet);
        }
    }
    EXPECT_EQ(valid_count, 24u);
}

// Full Ethernet + IPv6 + ICMPv6 Router Advertisement (type 134) carrying SLLA (1), MTU (5),
// PIO (3, value 88..117), and RDNSS (25, value 120..141), plus 4 trailing bytes past offset 142.
static std::vector<uint8_t> SampleRouterAdvertisementPacket() {
    return {
        // Ethernet header (14 bytes, offsets 0..13)
        0x33, 0x33, 0x00, 0x00, 0x00, 0x01,  // dst 33:33:00:00:00:01 (all-nodes multicast)
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55,  // src router MAC
        0x86, 0xdd,                          // EtherType IPv6

        // IPv6 header (40 bytes, offsets 14..53): Payload Length 88 (0x0058), Next Header ICMPv6
        0x60, 0x00, 0x00, 0x00, 0x00, 0x58, 0x3a, 0xff,
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // src fe80::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // dst ff02::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,

        // ICMPv6 Router Advertisement fixed header (16 bytes, offsets 54..69)
        0x86, 0x00, 0x00, 0x00,              // Type 134 (RA), Code 0, Checksum
        0x40, 0x00, 0x07, 0x08,              // Cur Hop Limit 64, Flags 0, Router Lifetime 1800
        0x00, 0x00, 0x00, 0x00,              // Reachable Time
        0x00, 0x00, 0x00, 0x00,              // Retrans Timer

        // Offset 70: Source Link-Layer Address (type 1), length 1 (8 bytes)
        0x01, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        // Offset 78: MTU (type 5), length 1 (8 bytes), MTU 1500
        0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc,
        // Offset 86: Prefix Information (type 3), length 4 (32 bytes), 2001:db8::/64
        0x03, 0x04, 0x40, 0xc0,
        0x00, 0x27, 0x8d, 0x00,              // Valid Lifetime
        0x00, 0x09, 0x3a, 0x80,              // Preferred Lifetime
        0x00, 0x00, 0x00, 0x00,              // Reserved
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Offset 118: RDNSS (type 25), length 3 (24 bytes), 2001:db8::53
        0x19, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x10,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53,

        // Offset 142: 4 trailing bytes past the IPv6 payload (e.g. trailer/FCS)
        0x00, 0x00, 0x00, 0x00,
    };
}

TEST(ApfTlvTest, Icmpv6RouterAdvertisementPacket) {
    const std::vector<uint8_t> packet = SampleRouterAdvertisementPacket();
    const uint32_t len = static_cast<uint32_t>(packet.size());
    const uint32_t payload_len = static_cast<uint32_t>((packet[18] << 8) | packet[19]);
    const uint32_t options_ofs = ETH_HLEN + IPV6_HLEN + 16;  // 70
    const uint32_t limit = ETH_HLEN + IPV6_HLEN + payload_len;
    ASSERT_EQ(options_ofs, 70u);
    ASSERT_EQ(limit, 142u);

    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // 1. Validate the whole option chain first (RFC 4861 section 4.6).
    EXPECT_EQ(Find(packet.data(), len, options_ofs, limit, kNdFormat, kNoType, &value_ofs,
                   &value_len), nomatch);

    // 2. Locate PIO (0x03) and read the 16-byte prefix at value_ofs + 14.
    EXPECT_EQ(Find(packet.data(), len, options_ofs, limit, kNdFormat, 0x03, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 88u);
    EXPECT_EQ(value_len, 30u);
    const uint8_t expected_prefix[4] = {0x20, 0x01, 0x0d, 0xb8};
    EXPECT_EQ(memcmp(packet.data() + value_ofs + 14, expected_prefix, 4), 0);

    // 3. Locate RDNSS (0x19) and read the first DNS server at value_ofs + 6.
    EXPECT_EQ(Find(packet.data(), len, options_ofs, limit, kNdFormat, 0x19, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 120u);
    EXPECT_EQ(value_len, 22u);
    EXPECT_EQ(packet[value_ofs + 6], 0x20);
    EXPECT_EQ(packet[value_ofs + 21], 0x53);

    // 4. Locate SLLA (0x01) and verify MAC bytes.
    EXPECT_EQ(Find(packet.data(), len, options_ofs, limit, kNdFormat, 0x01, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 72u);
    EXPECT_EQ(value_len, 6u);
    EXPECT_EQ(packet[value_ofs], 0x02);
    EXPECT_EQ(packet[value_ofs + 5], 0x55);

    // 5. Truncated RA shorter than the 16-byte RA header (options_ofs > end) is error_packet.
    EXPECT_EQ(Find(packet.data(), len, options_ofs, ETH_HLEN + IPV6_HLEN + 12, kNdFormat, kNoType,
                   &value_ofs, &value_len), error_packet);
    EXPECT_EQ(Find(packet.data(), 69, options_ofs, limit, kNdFormat, kNoType, &value_ofs,
                   &value_len), error_packet);

    // 6. Corrupted zero-length option between PIO and RDNSS fails full-chain validation.
    std::vector<uint8_t> bad_ra = packet;
    bad_ra[119] = 0x00;  // RDNSS length = 0
    EXPECT_EQ(Find(bad_ra.data(), len, options_ofs, limit, kNdFormat, 0x03, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(Find(bad_ra.data(), len, options_ofs, limit, kNdFormat, kNoType, &value_ofs,
                   &value_len), error_packet);
}

TEST(ApfTlvTest, NestedVendorSpecificNanChain) {
    // IEEE 802.11 elements (0x00): SSID, unrelated Vendor Specific (0xdd, OUI 00:50:f2), and a
    // WFA NAN Vendor Specific element (0xdd, OUI 50:6f:9a, type 0x13) wrapping nested NAN
    // attributes (0x06) containing Cluster (0x01) and SDA (0x03).
    const uint8_t elements[] = {
        // Offset 0: SSID (0x00), len 4
        0x00, 0x04, 't', 'e', 's', 't',
        // Offset 6: Vendor Specific (0xdd), len 5, non-WFA OUI 00:50:f2
        0xdd, 0x05, 0x00, 0x50, 0xf2, 0x01, 0x02,
        // Offset 13: Vendor Specific (0xdd), len 26: WFA NAN OUI+type (4 B) + nested NAN attrs
        0xdd, 0x1a, 0x50, 0x6f, 0x9a, 0x13,
        // Offset 19: nested Cluster (0x01), len 7
        0x01, 0x07, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,
        // Offset 29: nested SDA (0x03), len 9
        0x03, 0x09, 0x00, 0x68, 0x53, 0x1c, 0x27, 0x7d, 0xcf, 0x01, 0x00, 0x00,
        // Offset 41: Supported Rates (0x01), len 2
        0x01, 0x02, 0x82, 0x84,
    };
    const uint32_t len = sizeof(elements);
    const uint8_t wfa_nan_prefix[4] = {0x50, 0x6f, 0x9a, 0x13};
    uint32_t ie_ofs = 0;
    uint32_t ie_len = 0;
    uint32_t start = 0;
    bool found_nan_ie = false;

    while (Find(elements, len, start, len, kIeFormat, 0xdd, &ie_ofs, &ie_len) == match) {
        if (ie_len >= 4 && !memcmp(elements + ie_ofs, wfa_nan_prefix, 4)) {
            found_nan_ie = true;
            break;
        }
        start = ie_ofs + ie_len;
    }
    ASSERT_TRUE(found_nan_ie);
    EXPECT_EQ(ie_ofs, 15u);
    EXPECT_EQ(ie_len, 26u);

    // Walk nested NAN attributes starting at ie_ofs + 4, bounded by ie_ofs + ie_len.
    uint32_t attr_ofs = 0;
    uint32_t attr_len = 0;
    EXPECT_EQ(Find(elements, len, ie_ofs + 4, ie_ofs + ie_len, kNanFormat, 0x03, &attr_ofs,
                   &attr_len), match);
    EXPECT_EQ(attr_ofs, 32u);
    EXPECT_EQ(attr_len, 9u);
    EXPECT_EQ(Find(elements, len, ie_ofs + 4, ie_ofs + ie_len, kNanFormat, kNoType, &attr_ofs,
                   &attr_len), nomatch);
}

TEST(ApfTlvTest, IterationLeapfrog) {
    // Chain with multiple matching TLVs of the same type:
    // [0..3]:   Type 0x03, Len 2, Val [0x11, 0x22]
    // [4..6]:   Type 0x01, Len 1, Val [0x33]
    // [7..12]:  Type 0x03, Len 4, Val [0x44, 0x55, 0x66, 0x77]
    // [13..15]: Type 0x02, Len 1, Val [0x88]
    const uint8_t packet[] = {
        0x03, 0x02, 0x11, 0x22,
        0x01, 0x01, 0x33,
        0x03, 0x04, 0x44, 0x55, 0x66, 0x77,
        0x02, 0x01, 0x88
    };
    const uint32_t len = sizeof(packet);
    uint32_t value_ofs = 0;
    uint32_t value_len = 0;

    // Iteration 1: the first Type 0x03
    EXPECT_EQ(Find(packet, len, 0, len, kIeFormat, 0x03, &value_ofs, &value_len), match);
    EXPECT_EQ(value_ofs, 2u);
    EXPECT_EQ(value_len, 2u);

    // Iteration 2: resume at the next TLV (value_ofs + value_len = 4), the second Type 0x03
    EXPECT_EQ(Find(packet, len, value_ofs + value_len, len, kIeFormat, 0x03, &value_ofs,
                   &value_len), match);
    EXPECT_EQ(value_ofs, 9u);
    EXPECT_EQ(value_len, 4u);

    // Iteration 3: resume at 13, no more Type 0x03
    EXPECT_EQ(Find(packet, len, value_ofs + value_len, len, kIeFormat, 0x03, &value_ofs,
                   &value_len), nomatch);
}

// --- JTLVMATCH opcode tests (run via apf_run_packet() while apf_run_mgmt() is a stub) ---

static std::vector<uint8_t> NanPacket(const std::vector<uint8_t>& attrs) {
    std::vector<uint8_t> pkt(14, 0);  // apf_run_packet() requires >= ETH_HLEN (14) bytes
    pkt.insert(pkt.end(), attrs.begin(), attrs.end());
    return pkt;
}

// Cluster (0x01) @14, SDA (0x03) @24 (val 27..35), Type 0xff @36 (val 39..40); total 41 B.
static const std::vector<uint8_t> kGoodNan = NanPacket({
    0x01, 0x07, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,
    0x03, 0x09, 0x00, 0x68, 0x53, 0x1c, 0x27, 0x7d, 0xcf, 0x01, 0x00, 0x00,
    0xff, 0x02, 0x00, 0xaa, 0xbb,
});
// Cluster (0x01) @14, then a truncated attribute claiming 16 B where 12 remain (hiding 0x03).
static const std::vector<uint8_t> kBadNan = NanPacket({
    0x01, 0x07, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,
    0x12, 0x10, 0x00,
    0x03, 0x09, 0x00, 0x68, 0x53, 0x1c, 0x27, 0x7d, 0xcf, 0x01, 0x00, 0x00,
});

static Program Start() { return Program().Data0().Li(0, 14).Li(1, -1); }

static Seen RunJtlv(const std::vector<uint8_t>& pkt, int32_t r0, int32_t r1, int r, uint8_t config,
                    uint8_t type, bool limit_from_slot = false) {
    Program p;
    p.Data0().Li(0, r0);
    if (limit_from_slot) {
        p.Ldm(1, kPacketSizeSlot);
    } else {
        p.Li(1, r1);
    }
    return RunAndReadBack(p.Jtlv(r, config, type, "jumped")
                                  .Stdw(0, kR0).Stdw(1, kR1).Drop(kFellThrough)
                                  .Label("jumped").Stdw(0, kR0).Stdw(1, kR1).Drop(kJumped)
                                  .Build(),
                          pkt);
}

TEST(ApfTlvOpcodeTest, JumpSensesAndRegisters) {
    const struct {
        const std::vector<uint8_t>* pkt;
        int32_t r0;
        int32_t r1;
        uint8_t type;
        bool found;
        uint32_t exp_r0;
        uint32_t exp_r1;
    } cases[] = {
        {&kGoodNan, 14, -1, 0x03, true, 27, 9},
        {&kGoodNan, 14, -1, 0xff, true, 39, 2},
        {&kGoodNan, 14, 300, 0x05, false, 14, 300},         // miss
        {&kBadNan, 14, 300, 0x03, false, 14, 300},          // malformed -> not found
        {&kGoodNan, 41, -1, 0x03, false, 41, 0xFFFFFFFFu},  // empty at packet end
        {&kGoodNan, 24, 24, 0x03, false, 24, 24},           // empty at limit
        {&kGoodNan, 42, -1, 0x03, false, 42, 0xFFFFFFFFu},  // past packet end
        {&kGoodNan, -1, -1, 0x03, false, 0xFFFFFFFFu, 0xFFFFFFFFu},
        {&kGoodNan, 25, 24, 0x03, false, 25, 24},           // past limit
    };
    for (const auto& c : cases) {
        for (const int r : {0, 1}) {
            const Seen s = RunJtlv(*c.pkt, c.r0, c.r1, r, kNanFormat, c.type);
            EXPECT_EQ(s.jumped, c.found == (r == 1)) << "r0=" << c.r0 << " r=" << r;
            EXPECT_EQ(s.r0, c.exp_r0);
            EXPECT_EQ(s.r1, c.exp_r1);
        }
    }
}

TEST(ApfTlvOpcodeTest, LoopsNestedAndFormats) {
    // Cluster, SDA #1 (27), Proxy Meta (39: NMI + nested SDA #3 at 48), SDA #2 (66).
    const std::vector<uint8_t> pkt = NanPacket({
        0x01, 0x07, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x01,
        0x03, 0x09, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x01, 0x00, 0x00,
        0x33, 0x18, 0x00, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0x03, 0x09, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x03, 0x00, 0x00,
        0x0e, 0x03, 0x00, 0x03, 0x00, 0x00,
        0x03, 0x09, 0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x02, 0x00, 0x00,
        0x12, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44,
    });
    // Forward jtlvne loop and backward jtlveq (4-byte offset) loop return (count=2, last_ofs=66).
    const std::vector<uint8_t> fwd_loop = Start().Stm(1, 1)
            .Label("loop").JtlvNe(kNanFormat, 0x03, "done")
            .Stm(0, 2).Ldm(0, 3).AddImm(0, 1).Stm(0, 3).Ldm(0, 2)
            .Add(0).Ldm(1, 1).Jmp("loop")
            .Label("done").Ldm(0, 3).Ldm(1, 2).Stdw(0, kR0).Stdw(1, kR1).Drop(kJumped).Build();
    const std::vector<uint8_t> bwd_loop = Start().Stm(1, 1).Jmp("check")
            .Label("body").Stm(0, 2).Ldm(0, 3).AddImm(0, 1).Stm(0, 3).Ldm(0, 2)
            .Add(0).Ldm(1, 1)
            .Label("check").Jtlv(1, kNanFormat, 0x03, "body", 4)
            .Ldm(0, 3).Ldm(1, 2).Stdw(0, kR0).Stdw(1, kR1).Drop(kJumped).Build();
    for (const auto& prog : {fwd_loop, bwd_loop}) {
        const Seen s = RunAndReadBack(prog, pkt);
        EXPECT_TRUE(s.jumped);
        EXPECT_EQ(s.r0, 2u);
        EXPECT_EQ(s.r1, 66u);
    }

    // Nested walks: Proxy Meta (0x06->0x06), WFA IE (0x00->0x06), Element Container (0x06->0x00).
    auto run_nested = [](const std::vector<uint8_t>& p, uint8_t outer_cfg, uint8_t outer_t,
                         int8_t skip, uint8_t inner_cfg, uint8_t inner_t) {
        return RunAndReadBack(Start().JtlvNe(outer_cfg, outer_t, "miss")
                                      .Add(1).AddImm(0, skip)
                                      .JtlvNe(inner_cfg, inner_t, "miss")
                                      .Stdw(0, kR0).Stdw(1, kR1).Drop(kFellThrough)
                                      .Label("miss").Drop(kJumped).Build(), p);
    };
    const Seen pm = run_nested(pkt, kNanFormat, 0x33, 6, kNanFormat, 0x03);
    EXPECT_FALSE(pm.jumped);
    EXPECT_EQ(pm.r0, 48u);
    EXPECT_EQ(pm.r1, 9u);

    const std::vector<uint8_t> vendor_ie = NanPacket({
        0x00, 0x02, 'h', 'i', 0xdd, 0x10, 0x50, 0x6f, 0x9a, 0x13,
        0x03, 0x09, 0x00, 0x68, 0x53, 0x1c, 0x27, 0x7d, 0xcf, 0x01, 0x00, 0x00,
    });
    const Seen vie = run_nested(vendor_ie, kIeFormat, 0xdd, 4, kNanFormat, 0x03);
    EXPECT_FALSE(vie.jumped);
    EXPECT_EQ(vie.r0, 27u);
    EXPECT_EQ(vie.r1, 9u);

    const std::vector<uint8_t> elem_cont = NanPacket({
        0x1d, 0x07, 0x00, 0x01, 0xdd, 0x04, 0x50, 0x6f, 0x9a, 0x09,
    });
    const Seen ec = run_nested(elem_cont, kNanFormat, 0x1d, 1, kIeFormat, 0xdd);
    EXPECT_FALSE(ec.jumped);
    EXPECT_EQ(ec.r0, 20u);
    EXPECT_EQ(ec.r1, 4u);

    // 2-byte big-endian length >= 256 (260 B) and zero-length (0 B) both step with 'add r0, r1'.
    std::vector<uint8_t> be16 = NanPacket({0x01, 0x01, 0x04});
    be16.insert(be16.end(), 260, 0x00);
    be16.insert(be16.end(), {0x07, 0x00, 0x03, 0xaa, 0xbb, 0xcc});
    const Seen be_first = RunJtlv(be16, 14, -1, 1, APF_TLV_CONFIG_LEN_2B, 0x01);
    EXPECT_TRUE(be_first.jumped);
    EXPECT_EQ(be_first.r0, 17u);
    EXPECT_EQ(be_first.r1, 260u);
    const Seen be_next = RunAndReadBack(
            Start().JtlvNe(APF_TLV_CONFIG_LEN_2B, 0x01, "miss").Add(0).Li(1, -1)
                    .JtlvNe(APF_TLV_CONFIG_LEN_2B, 0x07, "miss")
                    .Stdw(0, kR0).Stdw(1, kR1).Drop(kFellThrough)
                    .Label("miss").Drop(kJumped).Build(), be16);
    EXPECT_FALSE(be_next.jumped);
    EXPECT_EQ(be_next.r0, 280u);
    EXPECT_EQ(be_next.r1, 3u);

    const std::vector<uint8_t> zero_len = NanPacket({
        0x03, 0x00, 0x00, 0x03, 0x02, 0x00, 0xaa, 0xbb,
    });
    const Seen z_first = RunJtlv(zero_len, 14, -1, 1, kNanFormat, 0x03);
    EXPECT_TRUE(z_first.jumped);
    EXPECT_EQ(z_first.r0, 17u);
    EXPECT_EQ(z_first.r1, 0u);
    const Seen z_next = RunAndReadBack(
            Start().JtlvNe(kNanFormat, 0x03, "miss").Add(0).Li(1, -1)
                    .JtlvNe(kNanFormat, 0x03, "miss")
                    .Stdw(0, kR0).Stdw(1, kR1).Drop(kFellThrough)
                    .Label("miss").Drop(kJumped).Build(), zero_len);
    EXPECT_FALSE(z_next.jumped);
    EXPECT_EQ(z_next.r0, 20u);
    EXPECT_EQ(z_next.r1, 2u);
}

TEST(ApfTlvOpcodeTest, CapturedNanSdfAndRouterAdvertisement) {
    const auto pub158 = Frame(kCapturedPublishSdaOffset158Pkt);
    const auto pub146 = Frame(kCapturedPublishSdaOffset146Pkt);
    const auto sub_mf = Frame(kCapturedActiveSubscribeMfPkt);
    const auto pub_vs = Frame(kCapturedUnsolicitedPublishPkt);
    const auto sub_bf = Frame(kCapturedSubscribeBfIdx0Pkt);
    const std::vector<uint8_t> pub158_cut(pub158.begin(), pub158.end() - 1);
    const struct {
        const std::vector<uint8_t>* pkt;
        uint32_t start;
        uint8_t type;
        match_result_type expected;
        uint32_t ofs;
        uint32_t len;
    } cases[] = {
        {&pub158, 30, 0x03, match, 158, 9},
        {&pub158, 167, 0x03, nomatch, 0, 0},
        {&pub158, 30, 0x33, nomatch, 0, 0},
        {&pub146, 30, 0x03, match, 146, 9},
        {&sub_mf, 30, 0x03, match, 33, 34},
        {&pub_vs, 30, 0x1a, match, 167, 3},
        {&sub_bf, 30, 0x03, match, 33, 17},
        {&pub158_cut, 30, 0x03, match, 158, 9},
        {&pub158_cut, 30, 0x1e, error_packet, 0, 0},  // trailing truncated attr -> not found
    };
    for (const auto& c : cases) {
        const uint32_t n = static_cast<uint32_t>(c.pkt->size());
        uint32_t ofs = 0, len = 0;
        EXPECT_EQ(Find(c.pkt->data(), n, c.start, n, kNanFormat, c.type, &ofs, &len), c.expected);
        const Seen s = RunJtlv(*c.pkt, static_cast<int32_t>(c.start), 0, 1, kNanFormat, c.type,
                               /*limit_from_slot=*/true);
        EXPECT_EQ(s.jumped, c.expected == match);
        EXPECT_EQ(s.r0, c.expected == match ? c.ofs : c.start);
        EXPECT_EQ(s.r1, c.expected == match ? c.len : n);
    }

    // ICMPv6 Router Advertisement option lookup (limit = 54 + ipv6_payload_len at offset 18).
    const std::vector<uint8_t> ra = SampleRouterAdvertisementPacket();
    auto ra_lookup = [](const std::vector<uint8_t>& pkt, uint8_t opt) {
        return RunAndReadBack(Program().Data0().Ldh(1, 18).AddImm(1, 54).Li(0, 70)
                                      .JtlvEq(kNdFormat, opt, "found")
                                      .Stdw(0, kR0).Stdw(1, kR1).Drop(kFellThrough)
                                      .Label("found").Stdw(0, kR0).Stdw(1, kR1).Drop(kJumped)
                                      .Build(), pkt);
    };
    const Seen pio = ra_lookup(ra, 0x03);
    EXPECT_TRUE(pio.jumped);
    EXPECT_EQ(pio.r0, 88u);
    EXPECT_EQ(pio.r1, 30u);
    const Seen rdnss = ra_lookup(ra, 0x19);
    EXPECT_TRUE(rdnss.jumped);
    EXPECT_EQ(rdnss.r0, 120u);
    EXPECT_EQ(rdnss.r1, 22u);
    EXPECT_FALSE(ra_lookup(std::vector<uint8_t>(ra.begin(), ra.begin() + 69), 0x03).jumped);
}

TEST(ApfTlvOpcodeTest, ErrorsAndJumpWidths) {
    // Reserved config bits (0, 6, 7) and LE without L2B abort with EXCEPTION.
    for (const uint8_t cfg : {0x01, 0x04, 0x1c, 0x24, 0x3c, 0x40, 0x80, 0xc7}) {
        const std::vector<uint8_t> prog = Start().JtlvNe(cfg, 0x03, "jumped")
                .Drop(kFellThrough).Label("jumped").Drop(kJumped).Build();
        EXPECT_EQ(Path(prog, kGoodNan), 0) << "config " << +cfg;
    }

    // Truncated instructions abort (checked with exact counters so even overshoots can't pass).
    for (const std::pair<int, size_t> cut : {std::pair<int, size_t>{1, 1}, {1, 2}, {2, 3},
                                             {4, 3}}) {
        std::vector<uint8_t> prog = Start().Jtlv(1, kNanFormat, 0x05, "end", cut.first)
                .Label("end").Build();
        prog.resize(prog.size() - cut.second);
        ExpectAbort(prog, kGoodNan);
    }

    // Complete last instruction (pc == program_len) jumps 1 byte past end (DROP), not EXCEPTION.
    std::vector<uint8_t> last = Start().Build();
    last.insert(last.end(), {0xaa, JTLVMATCH_EXT_OPCODE, 1, kNanFormat, 0x05});
    EXPECT_EQ(RunProgram(last, kGoodNan).verdict, 0);

    // 2- and 4-byte forward jump offsets (backward 4-byte jump is tested in LoopsNestedAndFormats).
    for (const int width : {2, 4}) {
        Program p = Start();
        p.Jtlv(1, kNanFormat, 0x03, "far", width).Drop(kFellThrough);
        for (int i = 0; i < 300; i++) p.Byte(0x01);
        p.Label("far").Drop(kJumped);
        EXPECT_EQ(Path(p.Build(), kGoodNan), kJumped) << width;
    }
}

TEST(ApfTlvOpcodeTest, Disassembly) {
    EXPECT_EQ(Disassemble({0xaa, 61, 0, 0x06, 0x03}),
              "   0: jtlvne      r0, r1, PASS, config=0x06, type=0x03");
    EXPECT_EQ(Disassemble({0xab, 61, 1, 0x00, 0xdd}),
              "   0: jtlveq      r0, r1, DROP, config=0x00, type=0xdd");
    EXPECT_EQ(Disassemble({0xaa, 61, 14, 0x06, 0x03}),
              "   0: jtlvne      r0, r1, cnt_and_pass[cnt=7], config=0x06, type=0x03");
    EXPECT_EQ(Disassemble({0xab, 61, 15, 0x38, 0x03}),
              "   0: jtlveq      r0, r1, cnt_and_drop[cnt=7], config=0x38, type=0x03");
    EXPECT_EQ(Disassemble({0xac, 0, 61, 0, 0, 0x06, 0x12}),
              "   0: jtlvne      r0, r1, PASS, config=0x06, type=0x12");
    EXPECT_EQ(Disassemble({0xaf, 0, 0, 0, 61, 0xff, 0xff, 0xff, 0xf5, 0x06, 0x03}),
              "   0: jtlveq      r0, r1, 0, config=0x06, type=0x03");
    EXPECT_EQ(Disassemble({0xaa, 61, 0, 0x06}),
              "   0: jtlvne      r0, r1, PASS, config=0x06, type=0x00");

    const std::vector<uint8_t> prog = Program()
            .Data0().Ldh(1, 18).AddImm(1, 54).Li(0, 70)
            .JtlvNe(kNdFormat, 0x03, "miss").Drop(kJumped)
            .Label("miss").Drop(kFellThrough).Build();
    EXPECT_EQ(DisassembleAll(prog),
              "   0: data        0, \n"
              "   1: ldh         r1, [18]\n"
              "   3: add         r1, 54\n"
              "   5: li          r0, 70\n"
              "   7: jtlvne      r0, r1, 14, config=0x38, type=0x03\n"
              "  12: drop        counter=11\n"
              "  14: drop        counter=10");
}

}  // namespace apf
