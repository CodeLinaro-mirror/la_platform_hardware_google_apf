/*
 * Copyright 2024, The Android Open Source Project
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

#ifndef ANDROID_APF_APF_H
#define ANDROID_APF_APF_H

/* A brief overview of APF:
 *
 * APF machine is composed of:
 *  1. A read-only program consisting of bytecodes as described below.
 *  2. Two 32-bit registers, called R0 and R1.
 *  3. Sixteen 32-bit temporary memory slots (cleared between packets).
 *  4. A read-only packet.
 *  5. An optional read-write transmit buffer.
 * The program is executed by the interpreter below and parses the packet
 * to determine if the application processor (AP) should be woken up to
 * handle the packet or if it can be dropped.  The program may also choose
 * to allocate/transmit/deallocate the transmit buffer.
 *
 * APF bytecode description:
 *
 * The APF interpreter uses big-endian byte order for loads from the packet
 * and for storing immediates in instructions.
 *
 * Each instruction starts with a byte composed of:
 *  Top 5 bits form "opcode" field, see *_OPCODE defines below.
 *  Next 2 bits form "size field", which indicates the length of an immediate
 *  value which follows the first byte.  Values in this field:
 *                 0 => immediate value is 0 and no bytes follow.
 *                 1 => immediate value is 1 byte big.
 *                 2 => immediate value is 2 bytes big.
 *                 3 => immediate value is 4 bytes big.
 *  Bottom bit forms "register" field, which (usually) indicates which register
 *  this instruction operates on.
 *
 *  There are four main categories of instructions:
 *  Load instructions
 *    These instructions load byte(s) of the packet into a register.
 *    They load either 1, 2 or 4 bytes, as determined by the "opcode" field.
 *    They load into the register specified by the "register" field.
 *    The immediate value that follows the first byte of the instruction is
 *    the byte offset from the beginning of the packet to load from.
 *    There are "indexing" loads which add the value in R1 to the byte offset
 *    to load from. The "opcode" field determines which loads are "indexing".
 *  Arithmetic instructions
 *    These instructions perform simple operations, like addition, on register
 *    values. In APFv2/v4, the result of these instructions is always written
 *    into R0, one argument of the arithmetic operation is R0's value, and the
 *    other argument of the arithmetic operation is determined by the "register"
 *    field:
 *            If the "register" field is 0 then the immediate value following
 *            the first byte of the instruction is used as the other argument
 *            to the arithmetic operation.
 *            If the "register" field is 1 then R1's value is used as the other
 *            argument to the arithmetic operation.
 *    In APFv6+, the "register" field selects the destination register (R0 or
 *    R1); if the "length" field is 0 then the other register is used as the
 *    other argument, otherwise the immediate value is used as the other
 *    argument.
 *  Conditional jump instructions
 *    These instructions compare register R0's value with another value, and if
 *    the comparison succeeds, jump (i.e. adjust the program counter). The
 *    immediate value that follows the first byte of the instruction
 *    represents the jump target offset, i.e. the value added to the program
 *    counter if the comparison succeeds. The other value compared is
 *    determined by the "register" field:
 *            If the "register" field is 0 then another immediate value
 *            follows the jump target offset. This immediate value is of the
 *            same size as the jump target offset, and represents the value
 *            to compare against.
 *            If the "register" field is 1 then register R1's value is
 *            compared against.
 *    The type of comparison (e.g. equal to, greater than etc) is determined
 *    by the "opcode" field. The comparison interprets both values being
 *    compared as unsigned values.
 *  Miscellaneous instructions
 *    Instructions for:
 *      - allocating/transmitting/deallocating transmit buffer
 *      - building the transmit packet (copying bytes into it)
 *      - read/writing data section
 *
 *  Miscellaneous details:
 *
 *  Pre-filled temporary memory slot values
 *    When the APF program begins execution, ten of the sixteen memory slots
 *    are pre-filled by the interpreter with values that may be useful for
 *    programs:
 *      #0 to #5 are zero initialized.
 *      Slot #6  (APFv8) is filled with the current time in 1/16384ths of a second
 *               (apf_get_time_in_ticks()). Unlike slot #9, it does not reset on
 *               program install. Wraps every ~72.8 hours.
 *      Slot #7  is reserved for internal state bitmask:
 *               bit 0 (1): APF_INTERNAL_STATE_SUSPENDED
 *               bit 1 (2): APF_INTERNAL_STATE_TIMER (timer run, there is no packet)
 *      Slot #8  is initialized with apf version (on APF >4).
 *      Slot #9  this is slot #15 with greater resolution (1/16384ths of a second)
 *      Slot #10 starts at zero, implicitly used as tx buffer output pointer.
 *      Slot #11 contains the size (in bytes) of the APF program.
 *      Slot #12 contains the total size of the APF program + data.
 *      Slot #13 is filled with the IPv4 header length. This value is calculated
 *               by loading the first byte of the IPv4 header and taking the
 *               bottom 4 bits and multiplying their value by 4. This value is
 *               set to zero if the first 4 bits after the link layer header are
 *               not 4, indicating not IPv4.
 *      Slot #14 is filled with size of the packet in bytes, including the
 *               ethernet link-layer header.
 *      Slot #15 is filled with the filter age in seconds. This is the number of
 *               seconds since the host installed the program. This may
 *               be used by filters that should have a particular lifetime. For
 *               example, it can be used to rate-limit particular packets to one
 *               every N seconds.
 *  Special jump targets (pre-APFv6; APFv6+ uses PASSDROP_OPCODE instead):
 *    When an APF program executes a jump to the byte immediately after the last
 *      byte of the program (i.e., one byte past the end of the program), this
 *      signals the program has completed and determined the packet should be
 *      passed to the AP.
 *    When an APF program executes a jump two bytes past the end of the program,
 *      this signals the program has completed and determined the packet should
 *      be dropped.
 *  Jump if byte sequence doesn't match (or matches in APFv6+):
 *    This is a special instruction to facilitate matching long sequences of
 *    bytes in the packet. Initially it is encoded like a conditional jump
 *    instruction with two exceptions:
 *      The first byte of the instruction is always followed by two immediate
 *        fields: The first immediate field is the jump target offset like other
 *        conditional jump instructions. The second immediate field specifies the
 *        number of bytes to compare (and in APFv6+, an optional count of byte
 *        sequences).
 *      These two immediate fields are followed by a sequence of bytes. These
 *        bytes are compared with the bytes in the packet starting from the
 *        position specified by the value of R0 (or, pre-APFv6, the register
 *        specified by the "register" field of the instruction; in APFv6+, the
 *        "register" field selects between not-equal and equal matching).
 */

// Number of temporary memory slots, see ldm/stm instructions.
#define MEMORY_ITEMS 16
// Bitmask flags for slot #7 (internal_state):
#define APF_INTERNAL_STATE_SUSPENDED 1
#define APF_INTERNAL_STATE_TIMER 2
// Upon program execution, some temporary memory slots are prefilled:

typedef union {
  struct {
    u32 pad[6];                 // 0..5
    u32 current_time_16384ths;  // 6:  Current time in 1/16384 seconds.
    u32 internal_state;         // 7:  Internal state bitmask (see APF_INTERNAL_STATE_*).
    u32 apf_version;            // 8:  Initialized with APF_VERSION
    u32 filter_age_16384ths;    // 9:  Age since filter installed in 1/16384 seconds.
    u32 tx_buf_offset;          // 10: Offset in tx_buf where next byte will be written
    u32 program_size;           // 11: Size of program (in bytes)
    u32 ram_len;                // 12: Total size of program + data, ie. ram_len
    u32 ipv4_header_size;       // 13: 4*([ETH_HLEN]&15)
    u32 packet_size;            // 14: Size of packet in bytes.
    u32 filter_age;             // 15: Age since filter installed in seconds.
  } named;
  u32 slot[MEMORY_ITEMS];
} memory_type;

/* ---------------------------------------------------------------------------------------------- */

// Standard opcodes.

/* Unconditionally pass (if R=0) or drop (if R=1) packet and optionally increment counter.
 * An optional non-zero unsigned immediate value can be provided to encode the counter number.
 * The counter is located (-4 * counter number) bytes from the end of the data region.
 * It is a U32 firmware native endian value and is always incremented by 1.
 * This is more or less equivalent to: lddw R0, -4*N; add R0, 1; stdw R0, -4*N; {pass,drop}
 * e.g. "pass", "pass 1", "drop", "drop 1"
 */
#define PASSDROP_OPCODE 0

#define LDB_OPCODE 1    // Load 1 byte  from immediate offset, e.g. "ldb R0, [5]"
#define LDH_OPCODE 2    // Load 2 bytes from immediate offset, e.g. "ldh R0, [5]"
#define LDW_OPCODE 3    // Load 4 bytes from immediate offset, e.g. "ldw R0, [5]"
#define LDBX_OPCODE 4   // Load 1 byte  from immediate offset plus register, e.g. "ldbx R0, [5+R1]"
#define LDHX_OPCODE 5   // Load 2 bytes from immediate offset plus register, e.g. "ldhx R0, [5+R1]"
#define LDWX_OPCODE 6   // Load 4 bytes from immediate offset plus register, e.g. "ldwx R0, [5+R1]"
#define ADD_OPCODE 7    // Add, e.g. "add R0,5"
#define MUL_OPCODE 8    // Multiply, e.g. "mul R0,5"
#define DIV_OPCODE 9    // Divide, e.g. "div R0,5"
#define AND_OPCODE 10   // And, e.g. "and R0,5"
#define OR_OPCODE 11    // Or, e.g. "or R0,5"
#define SH_OPCODE 12    // Left shift, e.g. "sh R0, 5" or "sh R0, -5" (shifts right)
#define LI_OPCODE 13    // Load signed immediate, e.g. "li R0,5"
#define JMP_OPCODE 14   // Unconditional jump, e.g. "jmp label"
#define JEQ_OPCODE 15   // Compare equal and branch, e.g. "jeq R0,5,label"
#define JNE_OPCODE 16   // Compare not equal and branch, e.g. "jne R0,5,label"
#define JGT_OPCODE 17   // Compare greater than and branch, e.g. "jgt R0,5,label"
#define JLT_OPCODE 18   // Compare less than and branch, e.g. "jlt R0,5,label"
#define JSET_OPCODE 19  // Compare any bits set and branch, e.g. "jset R0,5,label"
#define JBSMATCH_OPCODE 20 // Compare byte sequence [R=0 not] equal, e.g. "jbsne R0,2,label,0x1122"
                           // NOTE: Only APFv6+ implements R=1 'jbseq' version and multi match
                           // imm1 is jmp target, imm2 is (cnt - 1) * 2048 + compare_len,
                           // which is followed by cnt * compare_len bytes to compare against.
                           // Warning: do not specify the same byte sequence multiple times.
#define EXT_OPCODE 21   // Immediate value is one of *_EXT_OPCODE
#define LDDW_OPCODE 22  // Load 4 bytes from data address (register + signed imm): "lddw R0, [5+R1]"
                        // LDDW/STDW in APFv6+ *mode* load/store from counter specified in imm.
#define STDW_OPCODE 23  // Store 4 bytes to data address (register + signed imm): "stdw R0, [5+R1]"

/* Write 1, 2 or 4 byte immediate to the output buffer and auto-increment the output buffer pointer.
 * Immediate length field specifies size of write.  R must be 0.  imm_len != 0.
 * e.g. "write 5"
 */
#define WRITE_OPCODE 24

/* Copy bytes from input packet/APF program/data region to output buffer and
 * auto-increment the output buffer pointer.
 * Register bit is used to specify the source of data copy.
 * R=0 means copy from packet.
 * R=1 means copy from APF program/data region.
 * The source offset is stored in imm1, copy length is stored in u8 imm2.
 * APFv6.1: if u8 imm2 is 0 then copy length is 256 + extra u8 imm3
 * e.g. "pktcopy 0, 16" or "datacopy 0, 16"
 */
#define PKTDATACOPY_OPCODE 25

#define JNSET_OPCODE 26 // JSET with reverse condition (jump if no bits set)

/* APFv6.1: Compare byte sequence [R=0 not] equal, e.g. "jbsptrne 22,16,label,<dataptr>"
 * imm1 is jmp target
 * imm2(u8) is offset [0..255] into packet
 * imm3(u8) is (count - 1) * 16 + (compare_len - 1), thus both count & compare_len are in [1..16]
 * which is followed by count u8 'even offset' ptrs into max 526 byte data section to compare
 * against - ie. they are multiplied by 2 and have 3 added to them (to skip over 'datajmp u16')
 * Warning: do not specify the same byte sequence multiple times.
 */
#define JBSPTRMATCH_OPCODE 27

/* APFv6.1: Bytecode optimized allocate | transmit instruction.
 * R=1 -> allocate(266 + imm * 8)
 * R=0 -> transmit
 *   immlen=0 -> no checksum offload (transmit ip_ofs=255)
 *   immlen>0 -> with checksum offload (transmit(udp) ip_ofs=14 ...)
 *     imm & 7 | type of offload      | ip_ofs | udp | csum_start  | csum_ofs      | partial_csum |
 *         0   | ip4/udp              |   14   |  X  | 14+20-8 =26 | 14+20   +6=40 |   imm >> 3   |
 *         1   | ip4/tcp              |   14   |     | 14+20-8 =26 | 14+20  +16=50 |     --"--    |
 *         2   | ip4/icmp             |   14   |     | 14+20   =34 | 14+20   +2=36 |     --"--    |
 *         3   | ip4/routeralert/icmp |   14   |     | 14+20+4 =38 | 14+20+4 +2=40 |     --"--    |
 *         4   | ip6/udp              |   14   |  X  | 14+40-32=22 | 14+40   +6=60 |     --"--    |
 *         5   | ip6/tcp              |   14   |     | 14+40-32=22 | 14+40  +16=70 |     --"--    |
 *         6   | ip6/icmp             |   14   |     | 14+40-32=22 | 14+40   +2=56 |     --"--    |
 *         7   | ip6/routeralert/icmp |   14   |     | 14+40-32=22 | 14+40+8 +2=64 |     --"--    |
 */
#define ALLOC_XMIT_OPCODE 28

/* APFv8: Test a single bit in temporary memory slot m[0..7] and branch.
 * Preserves R0 and R1.
 *   Encoding: [JMBIT_OPCODE<<3 | jump_lf<<1 | R] [jump_offs (jump_lf B)] [u8 sb]
 *   sb = (slot << 5) | bit   (slot in 0..7, bit in 0..31)
 *   R=0: jump if bit is 0 (jnmbit);  R=1: jump if bit is 1 (jmbit).
 *   3 bytes for near jumps (<= 255 B), 4 bytes for far jumps (<= 65535 B).
 * e.g. "jmbit m[7], 1, label", "jnmbit m[0], 31, label"
 */
#define JMBIT_OPCODE 29

/* APFv8: Compare temporary memory slot m[0..15] against R0 or a u8/be16/be32
 * immediate and branch. Preserves R0 and R1.
 *   Encoding: [JMEM_OPCODE<<3 | jump_lf<<1 | R] [jump_offs (jump_lf B)] [u8 ctrl] [y (val_lf B)]
 *   ctrl = (slot << 4) | (op << 2) | val_lf
 *     slot   (bits 4..7): m[0..15]
 *     val_lf (bits 0..1): APF_JMEM_VAL_R0   (0: y = R0,   0 B)
 *                         APF_JMEM_VAL_U8   (1: y = u8,   1 B)
 *                         APF_JMEM_VAL_BE16 (2: y = be16, 2 B)
 *                         APF_JMEM_VAL_BE32 (3: y = be32, 4 B)
 *     op     (bits 2..3): APF_JMEM_EQ     (0: v == y;       R=1 jmeq,  R=0 jmne)
 *                         APF_JMEM_GT     (1: v > y;        R=1 jmgt,  R=0 jmle)
 *                         APF_JMEM_ANY    (2: (v & y) != 0; R=1 jmany, R=0 jmnone)
 *                         APF_JMEM_LT_ALL (3: val_lf == 0 -> v < R0;       R=1 jmlt,  R=0 jmge
 *                                             val_lf != 0 -> (v & y) == y; R=1 jmall, R=0 jmnall)
 * e.g. "jmeq m[0], 0, label", "jmlt m[14], r0, label", "jmany m[5], 0x7000, label",
 *      "jmnall m[7], 0x3, label"
 */
#define JMEM_OPCODE       30
#define APF_JMEM_EQ       0
#define APF_JMEM_GT       1
#define APF_JMEM_ANY      2
#define APF_JMEM_LT_ALL   3
#define APF_JMEM_VAL_R0   0
#define APF_JMEM_VAL_U8   1
#define APF_JMEM_VAL_BE16 2
#define APF_JMEM_VAL_BE32 3

/* ---------------------------------------------------------------------------------------------- */

// Extended opcodes.
// These all have an opcode of EXT_OPCODE and specify the actual opcode in the immediate field.

#define LDM_EXT_OPCODE 0   // Load from temporary memory, e.g. "ldm R0,5"
  // Values 0-15 represent loading the different temporary memory slots.
#define STM_EXT_OPCODE 16  // Store to temporary memory, e.g. "stm R0,5"
  // Values 16-31 represent storing to the different temporary memory slots.
#define NOT_EXT_OPCODE 32  // Not, e.g. "not R0"
#define NEG_EXT_OPCODE 33  // Negate, e.g. "neg R0"
#define SWAP_EXT_OPCODE 34 // Swap, e.g. "swap R0,R1"
#define MOV_EXT_OPCODE 35  // Move, e.g. "move R0,R1"

/* Allocate writable output buffer.
 * R=0: register R0 specifies the length
 * R=1: length provided in u16 imm2
 * e.g. "allocate R0" or "allocate 123"
 * On failure automatically executes 'pass 3'
 */
#define ALLOCATE_EXT_OPCODE 36

/* Transmit and deallocate the buffer (transmission can be delayed until the program
 * terminates).  Length of buffer is the output buffer pointer (0 means discard).
 * R=1 iff udp style L4 checksum
 * u8 imm2 - ip header offset from start of buffer (255 for non-ip packets)
 * u8 imm3 - offset from start of buffer to store L4 checksum (255 for no L4 checksum)
 * u8 imm4 - offset from start of buffer to begin L4 checksum calculation (present iff imm3 != 255)
 * u16 imm5 - partial checksum value to include in L4 checksum (present iff imm3 != 255)
 * e.g. "transmit"
 */
#define TRANSMIT_EXT_OPCODE 37

/* Write 1, 2 or 4 byte value from register to the output buffer and auto-increment the
 * output buffer pointer.
 * e.g. "ewrite1 r0" or "ewrite2 r1"
 */
#define EWRITE1_EXT_OPCODE 38
#define EWRITE2_EXT_OPCODE 39
#define EWRITE4_EXT_OPCODE 40

/* Copy bytes from input packet/APF program/data region to output buffer and
 * auto-increment the output buffer pointer.
 * Register bit is used to specify the source of data copy.
 * R=0 means copy from packet.
 * R=1 means copy from APF program/data region.
 * The source offset is stored in R0, copy length is stored in u8 imm2 or R1.
 * APFv6.1: if u8 imm2 is 0 then copy length is 256 + extra u8 imm3.
 * e.g. "epktcopy r0, 16", "edatacopy r0, 16", "epktcopy r0, r1", "edatacopy r0, r1"
 */
#define EPKTDATACOPYIMM_EXT_OPCODE 41
#define EPKTDATACOPYR1_EXT_OPCODE 42

/* Jumps if the UDP payload content (starting at R0) does [not] match one
 * of the specified QNAMEs in question records, applying case insensitivity.
 * SAFE version PASSES corrupt packets, while the other one DROPS.
 * R=0/1 meaning 'does not match'/'matches'
 * R0: Offset to UDP payload content
 * imm1: Extended opcode
 * imm2: Jump label offset
 * imm3(u8): Question type (PTR/SRV/TXT/A/AAAA)
 *   note: imm3 is instead u16 in '1' version
 * imm4(bytes): null terminated list of null terminated LV-encoded QNAMEs (uppercase ASCII,
 *   0xFF serves as a single-label wildcard)
 * e.g.: "jdnsqeq R0,label,0xc,\002AA\005LOCAL\0\0", "jdnsqne R0,label,0xc,\002AA\005LOCAL\0\0"
 */
#define JDNSQMATCH_EXT_OPCODE 43
#define JDNSQMATCHSAFE_EXT_OPCODE 45
#define JDNSQMATCH1_EXT_OPCODE 55
#define JDNSQMATCHSAFE1_EXT_OPCODE 57

/* Jumps if the UDP payload content (starting at R0) does [not] match one
 * of the specified NAMEs in answers/authority/additional records, applying
 * case insensitivity.
 * SAFE version PASSES corrupt packets, while the other one DROPS.
 * R=0/1 meaning 'does not match'/'matches'
 * R0: Offset to UDP payload content
 * imm1: Extended opcode
 * imm2: Jump label offset
 * imm3(bytes): null terminated list of null terminated LV-encoded NAMEs (uppercase ASCII,
 *   0xFF serves as a single-label wildcard)
 * e.g.: "jdnsaeq R0,label,\002AA\005LOCAL\0\0", "jdnsane R0,label,\002AA\005LOCAL\0\0"
 */
#define JDNSAMATCH_EXT_OPCODE 44
#define JDNSAMATCHSAFE_EXT_OPCODE 46

/* Jumps if the UDP payload content (starting at R0) does [not] match one
 * of the specified QNAMEs in question records, applying case insensitivity.
 * The qtypes in the input packet can match either of the two supplied qtypes.
 * SAFE version PASSES corrupt packets, while the other one DROPS.
 * R=0/1 meaning 'does not match'/'matches'
 * R0: Offset to UDP payload content
 * imm1: Extended opcode
 * imm2: Jump label offset
 * imm3(u8): Question type1 (PTR/SRV/TXT/A/AAAA)
 * imm4(u8): Question type2 (PTR/SRV/TXT/A/AAAA)
 * imm5(bytes): null terminated list of null terminated LV-encoded QNAMEs (uppercase ASCII,
 *   0xFF serves as a single-label wildcard)
 * e.g.: "jdnsqeq2 R0,label,A,AAAA,\002AA\005LOCAL\0\0",
 *       "jdnsqne2 R0,label,A,AAAA,\002AA\005LOCAL\0\0"
 */
#define JDNSQMATCH2_EXT_OPCODE 51
#define JDNSQMATCHSAFE2_EXT_OPCODE 53

/* Jump if register is [not] one of the list of values
 * R bit - specifies the register (R0/R1) to test
 * imm1: Extended opcode
 * imm2: Jump label offset
 * imm3(u8): top 5 bits - number 'n' of following u8/be16/be24/be32 values - 2
 *        middle 2 bits - 1..4 length of immediates - 1
 *        bottom 1 bit  - =0 jmp if in set, =1 if not in set
 * imm4(n * 1/2/3/4 bytes): the *UNIQUE* values to compare against (must be
 *        strictly non-duplicate, as the interpreter toggles match state on
 *        each match without early exit).
 */
#define JONEOF_EXT_OPCODE 47

/* Specify length of exception buffer, which is populated on abnormal program termination
 * (except in timer runs, which have no packet).
 * imm1: Extended opcode
 * imm2(u16): Length of exception buffer (located *immediately* after the program itself)
 */
#define EXCEPTIONBUFFER_EXT_OPCODE 48

// Note: 51, 53, 55, 57 used up above for DNS matching. 52, 54, 56, 58 are kept for future 'A'
// variety DNS matching: the JDNS opcodes are 43 plus flag bits (see the JDNS*MATCH decode).

/* APFv8: Allocate a writable output buffer, like ALLOCATE, but for a packet to the host:
 * the buffer comes from apf_allocate_rx_buffer(), and TRANSMIT (or the transmit form of
 * ALLOC_XMIT) hands it to apf_transmit_rx_buffer(), which injects it into the host's receive
 * path as if it was received on this interface. Filling the buffer and the checksum options
 * work as for a transmitted packet.
 * R=0: register R0 specifies the length
 * R=1: length provided in u16 imm2
 * e.g. "allocate_rx R0" or "allocate_rx 54"
 * On failure automatically executes 'pass 3'
 */
#define ALLOCATE_RX_EXT_OPCODE 59

/* APFv8: Arm or clear this interface's one-shot timer for a future packet-less
 * timer run (APF_INTERNAL_STATE_TIMER set in m[7]). Valid in both packet and
 * timer runs.
 *
 * R=0 (settimer): fire in [now + R0 .. now + R0 + R1].
 *   R0: delay in ticks [APF_TICKS_PER_SECOND .. APF_TICKS_PER_DAY] (1 s .. 1 day).
 *   R1: allowed lateness (precision) in ticks [0 .. 6 * APF_TICKS_PER_HOUR].
 *   Out-of-range inputs abort the run.
 *   If a timer is already armed, pulls in the start and deadline separately
 *   (min start, min deadline); never pushes either later.
 * R=1 (cleartimer): cancel this interface's pending timer (R0/R1 ignored),
 *   including any pending timer from other tasks or apf_write().
 *
 * To overwrite an armed timer (e.g. push it out), run cleartimer then settimer.
 * Arm the timer before allocate/transmit, since a failed send aborts the run.
 * Timer runs must recompute all logical deadlines, since the timer may fire
 * for whichever task was earliest.
 * e.g. "settimer delay=r0, precision=r1", "cleartimer"
 */
#define SETTIMER_EXT_OPCODE 60

/* next-nan only: next/ treats 61 as an unknown extended opcode.
 * Searches TLV chain [R0, min(R1, packet_len)) for the first TLV of type imm4.
 * R=0 (jtlvne): jump if not found or malformed; R=1 (jtlveq): jump if found.
 * On hit, sets R0 = value offset, R1 = value length (unchanged otherwise).
 * imm1: Extended opcode (1/2/4 B per len_field); imm2: Jump offset (same width; 4 B backward).
 * imm3(u8): TLV config byte (reserved bits or LE without L2B -> EXCEPTION; see apf_tlv.h):
 *   Bit:    7     6     5     4     3     2     1     0
 *        +-----------+-----+-----------+-----+-----+-----+
 *        | Res (=0)  | Inc | UnitShift | LE  | L2B | =0  |
 *        +-----------+-----+-----------+-----+-----+-----+
 *   L2B (0x02): 2B Length (else 1B); LE (0x04): little-endian (requires L2B);
 *   UnitShift (bits 3-4): unit = 1 << n B (0..3); Inc (0x20): Length includes Type + Length.
 *   Common: 0x00 (802.11 IE), 0x06 (NAN attr), 0x38 (ICMPv6 ND option).
 * imm4(u8): Type to find.
 * e.g.: "jtlvne r0, r1, done, config=0x06, type=0x03"
 *       ('add r0, r1' + reload R1 limit: next TLV; 'add r1, r0; add r0, N': nested chain)
 */
#define JTLVMATCH_EXT_OPCODE 61

/* APFv8: Register <-> memory-slot ALU operations across all 16 temporary slots m[0..15].
 * Each operation occupies a 16-opcode block: imm = BASE + slot (slot in 0..15).
 * R selects the register operand (R0 or R1) and preserves the other register.
 *
 * 2-byte encoding (len_field = 1, imm in 128..255):
 *   ADD_R_M_EXT_OPCODE_BASE    (128..143): REG += m[slot]        ("add r0, m[6]")
 *   ADD_M_R_EXT_OPCODE_BASE    (144..159): m[slot] += REG        ("add m[10], r0")
 *   SUB_R_M_EXT_OPCODE_BASE    (160..175): REG -= m[slot]        ("sub r0, m[6]")
 *   SUB_M_R_EXT_OPCODE_BASE    (176..191): m[slot] -= REG        ("sub m[0], r0")
 *   OR_R_M_EXT_OPCODE_BASE     (192..207): REG |= m[slot]        ("or r0, m[1]")
 *   OR_M_R_EXT_OPCODE_BASE     (208..223): m[slot] |= REG        ("or m[1], r0")
 *   ANDNOT_R_M_EXT_OPCODE_BASE (224..239): REG &= ~m[slot]       ("andnot r0, m[1]")
 *   ANDNOT_M_R_EXT_OPCODE_BASE (240..255): m[slot] &= ~REG       ("andnot m[1], r0")
 *
 * 3-byte encoding (len_field = 2, imm in 256..319):
 *   MIN_R_M_EXT_OPCODE_BASE    (256..271): REG = min(REG, m[s])  ("min r0, m[0]")   (unsigned)
 *   MIN_M_R_EXT_OPCODE_BASE    (272..287): m[s] = min(m[s], REG) ("min m[0], r0")   (unsigned)
 *   MAX_R_M_EXT_OPCODE_BASE    (288..303): REG = max(REG, m[s])  ("max r0, m[0]")   (unsigned)
 *   MAX_M_R_EXT_OPCODE_BASE    (304..319): m[s] = max(m[s], REG) ("max m[0], r0")   (unsigned)
 */
#define MEM_ALU_EXT_OPCODE_BASE    128
#define ADD_R_M_EXT_OPCODE_BASE    128
#define ADD_M_R_EXT_OPCODE_BASE    144
#define SUB_R_M_EXT_OPCODE_BASE    160
#define SUB_M_R_EXT_OPCODE_BASE    176
#define OR_R_M_EXT_OPCODE_BASE     192
#define OR_M_R_EXT_OPCODE_BASE     208
#define ANDNOT_R_M_EXT_OPCODE_BASE 224
#define ANDNOT_M_R_EXT_OPCODE_BASE 240
#define MIN_R_M_EXT_OPCODE_BASE    256
#define MIN_M_R_EXT_OPCODE_BASE    272
#define MAX_R_M_EXT_OPCODE_BASE    288
#define MAX_M_R_EXT_OPCODE_BASE    304
#define MEM_ALU_EXT_OPCODE_END     320

/* APFv8: Set or clear a single bit in temporary memory slot m[0..15].
 * Preserves R0 and R1.
 *   Encoding: [EXT_OPCODE<<3 | 2<<1 | R] [be16 imm]  (3 bytes)
 *   imm = MEMBIT_EXT_OPCODE_BASE + (slot << 5) + bit  (512..1023)
 *     slot in 0..15, bit in 0..31
 *   R=0 (setbit): m[slot] |=  (1u << bit)
 *   R=1 (clrbit): m[slot] &= ~(1u << bit)
 * e.g. "setbit m[0], 5", "clrbit m[7], 1", "setbit m[15], 31"
 */
#define MEMBIT_EXT_OPCODE_BASE 512
#define MEMBIT_EXT_OPCODE_END  1024

// This extended opcode is used to implement PKTDATACOPY_OPCODE
#define PKTDATACOPYIMM_EXT_OPCODE 65536

#define EXTRACT_OPCODE(i) (((i) >> 3) & 31)
#define EXTRACT_REGISTER(i) ((i) & 1)
#define EXTRACT_IMM_LENGTH(i) (((i) >> 1) & 3)

#endif  // ANDROID_APF_APF_H
