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

#ifndef APF_TLV_H_
#define APF_TLV_H_

/* Requires <stdbool.h> and <stdint.h> (apf_interpreter.h includes both) and apf_defs.h
 * (u8, u32, match_result_type) to be included first. */

/* Bitfield masks and shifts for the apf_internal_find_tlv() config byte. */
#define APF_TLV_CONFIG_LEN_2B_SHIFT    1u    /* bit 1: 2-byte Length (else 1-byte) */
#define APF_TLV_CONFIG_LEN_2B          (1u << APF_TLV_CONFIG_LEN_2B_SHIFT)
#define APF_TLV_CONFIG_LEN_LE          0x04u /* bit 2: little-endian 2-byte Length (else BE) */
#define APF_TLV_CONFIG_UNIT_SHIFT_POS  3u    /* bits 3-4: 2-bit shift n (unit = 1 << n bytes) */
#define APF_TLV_CONFIG_UNIT_SHIFT_MASK 0x03u
#define APF_TLV_CONFIG_INCLUDES_HDR    0x20u /* bit 5: Length includes Type and Length fields */
#define APF_TLV_CONFIG_RESERVED_MASK   0xC1u /* bits 0, 6-7: reserved, must be 0 */

/**
 * Finds the first TLV (Type-Length-Value) of a given type in a chain of TLVs, such as the
 * attributes of a Wi-Fi Aware (NAN) Service Discovery Frame.
 *
 * TLV-parsing config byte (bit 7 = MSB, bit 0 = LSB):
 *
 *   Bit:    7      6      5      4      3      2      1      0
 *        +------+------+------+------+------+------+------+------+
 *        |  Reserved   | Inc  |  UnitShift  |  LE  | L2B  | Res  |
 *        | (must be 0) | Hdr  |  n (0..3)   |      |      | (=0) |
 *        +-------------+------+-------------+------+------+------+
 *   Mask:  0x80   0x40   0x20   0x10   0x08   0x04   0x02   0x01
 *
 * - Res (bit 0, 0x01):         reserved, must be 0 (future 2-byte Type field).
 * - L2B (bit 1, 0x02):         Length field is 2 bytes (else 1 byte). Type is always 1 byte.
 * - LE  (bit 2, 0x04):         2-byte Length is little-endian (else big-endian); requires L2B.
 * - UnitShift (bits 3-4):      2-bit unsigned shift n (0..3); Length counts units of 1 << n bytes
 *                              (0 = 1 B, 1 = 2 B, 2 = 4 B, 3 = 8 B).
 * - Inc Hdr (bit 5, 0x20):     Length includes the 1-byte Type and the Length fields.
 * - Reserved (bits 6-7, 0xC0): reserved, must be 0 (future 1-byte items without a Length field).
 * Reserved bits (0, 6, 7) and LE without L2B return error_program.
 *
 * Examples:
 *   Protocol           | config | start_ofs     | limit_ofs        | target_type
 *   -------------------+--------+---------------+------------------+----------------------------
 *   NAN SDF            | 0x06   | 30 (24+6 hdr) | packet_len       | 0x03 (SDA)
 *     (0x06 = L2B | LE: 2-byte little-endian Length, 1-byte units, value-only)
 *   ICMPv6 RA          | 0x38   | 70 (14+40+16) | 54 + ipv6_paylen | 0xFFFFFFFFu (validate all),
 *                      |        |               |                  | 0x03 (PIO), 0x19 (RDNSS)
 *     (0x38 = Inc Hdr | UnitShift=3: 1-byte Length, 8-byte units, includes Type + Length)
 *   802.11 Vendor IE   | 0x00   | ie_ofs        | packet_len       | 0xdd (WFA NAN 50:6f:9a:13)
 *     (0x00 = all bits 0: 1-byte Length, 1-byte units, value-only)
 *   Nested NAN chain   | 0x06   | value_ofs + N | value_ofs + len  | 0x03 (SDA)
 *     (0x06 = L2B | LE; N = 4 for WFA Vendor IE, N = 6 for NAN Proxy Meta 0x33)
 *   NAN Elem Container | 0x00   | value_ofs + 1 | value_ofs + len  | 802.11 Element ID
 *     (0x00 = all bits 0; N = 1 skips the 1-byte Map ID; inner chain holds 802.11 elements)
 *
 *   How to use the matched output (*value_ofs, *value_len):
 *   - Finding more matches: this function stops at the first matching TLV. To continue searching
 *     (e.g. multiple SDAs in a NAN SDF), call again with start_ofs = *value_ofs + *value_len.
 *   - Nested TLVs: pass start_ofs = *value_ofs + N and limit_ofs = *value_ofs + *value_len,
 *     where N skips any fixed sub-header before the inner TLVs, with the inner chain's config:
 *     config 0x06 for inner NAN attributes (N = 4 for WFA Vendor IE OUI+type, N = 6 for NAN
 *     Proxy Meta 0x33), and config 0x00 for NAN Element Container 0x1d (N = 1 to skip the
 *     1-byte Map ID; its inner chain holds 802.11 elements, not NAN attributes).
 *   - Reading fields: always check *value_len before reading from packet + *value_ofs. For the
 *     examples above: SDA (*value_len >= 9) has Service ID at +0 (6 B) and Service Control at
 *     +8; PIO (*value_len >= 30) has the IPv6 prefix at +14 (16 B); RDNSS (*value_len >= 22)
 *     has the first IPv6 DNS address at +6 (16 B).
 *   - Validating an ICMPv6 RA: set limit_ofs to the end of the IPv6 payload (54 + ipv6_paylen)
 *     to exclude trailing bytes like FCS, and call with target_type = 0xFFFFFFFFu first to
 *     validate all options (RFC 4861 section 4.6) before searching for PIO or RDNSS.
 *
 * @param packet        Start of packet buffer (may be NULL when packet_len == 0, e.g. timer runs).
 * @param packet_len    Length of packet buffer.
 * @param start_ofs     Offset of the first TLV to examine.
 * @param limit_ofs     Exclusive end of the chain; values past packet_len are silently clamped.
 * @param config        TLV-parsing config byte (see above).
 * @param target_type   Type to find; a value > 0xFF (e.g. 0xFFFFFFFFu) validates the whole chain.
 * @param value_ofs     On match: offset of the TLV value (non-NULL).
 * @param value_len     On match: length of the TLV value in bytes, excluding Type and Length
 *                      (non-NULL, may be 0; always check before reading fields from the value).
 * @return match: target found; *value_ofs and *value_len set (untouched otherwise). Trailing TLVs
 *           after the match are not checked.
 *         nomatch: chain ended cleanly (start_ofs == end, or last TLV ended exactly at end).
 *         error_packet: chain malformed (start_ofs > end, truncated header/value, or
 *           header-inclusive Length shorter than header). Nothing after a malformed TLV is read.
 *         error_program: reserved config bit (0, 6, 7) set, or bit 2 set without bit 1.
 */
static match_result_type apf_internal_find_tlv(const u8* const packet,
                                               const u32 packet_len,
                                               const u32 start_ofs,
                                               const u32 limit_ofs,
                                               const u8 config,
                                               const u32 target_type,
                                               u32* const value_ofs,
                                               u32* const value_len) {
    /* Reserved: 2-byte Type (bit 0), skip/end items (bits 6-7), and little-endian without
     * 2-byte Length (bit 2 without bit 1). */
    if ((config & APF_TLV_CONFIG_RESERVED_MASK) ||
        (config & (APF_TLV_CONFIG_LEN_2B | APF_TLV_CONFIG_LEN_LE)) == APF_TLV_CONFIG_LEN_LE) {
        return error_program;
    }

    /* 1-byte Type field, and a 1-byte or 2-byte Length field */
    const u32 header_size = 2u + ((config >> APF_TLV_CONFIG_LEN_2B_SHIFT) & 1u);

    /* The chain ends at the smaller of limit_ofs and packet_len */
    const u32 end = (limit_ofs < packet_len) ? limit_ofs : packet_len;

    /* start_ofs past the end means the packet or container ended before the chain began */
    if (start_ofs > end) return error_packet;

    for (u32 ofs = start_ofs; ofs < end;) {
        const u32 type = packet[ofs];

        /* The Type and Length fields must fit. ofs < end, so end - ofs cannot underflow. */
        if (end - ofs < header_size) return error_packet;

        /* Length, converted to bytes (at most 0xFFFF << 3, so it cannot overflow) */
        u32 length = packet[ofs + 1u];
        if (header_size == 3u) {
            const u32 second = packet[ofs + 2u];
            length = (config & APF_TLV_CONFIG_LEN_LE) ? (second << 8) | length
                                                      : (length << 8) | second;
        }
        length <<= (config >> APF_TLV_CONFIG_UNIT_SHIFT_POS) & APF_TLV_CONFIG_UNIT_SHIFT_MASK;

        /* Length of the value */
        if (config & APF_TLV_CONFIG_INCLUDES_HDR) {
            /* A Length shorter than the Type and Length fields is malformed */
            if (length < header_size) return error_packet;
            length -= header_size;
        }

        /* The value must fit before the end of the chain. end - ofs >= header_size here. */
        if (length > end - ofs - header_size) return error_packet;

        ofs += header_size;
        if (type == target_type) {
            *value_ofs = ofs;
            *value_len = length;
            return match;
        }

        /* The next TLV is at least header_size (2 or 3) bytes further, so the walk ends */
        ofs += length;
    }

    return nomatch;
}

#endif /* APF_TLV_H_ */
