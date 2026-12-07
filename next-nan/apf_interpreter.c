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

#ifdef __KERNEL__
  #include <linux/stddef.h>  // For offsetof
  #include <linux/string.h>  // For memcmp, memcpy, memset
  #include <linux/compiler.h>
#else
  #include <stddef.h>  // For offsetof
  #include <string.h>  // For memcmp, memcpy, memset
#endif

#include "apf_interpreter.h"

#ifndef APF_LOCK
static inline void apf_global_lock(void) {}
static inline void apf_global_unlock(void) {}
#endif

// C99 static assert, replace with _Static_assert() when we switch to C11.
#define APF_STATIC_ASSERT_CONCAT_INNER(a, b) a##b
#define APF_STATIC_ASSERT_CONCAT(a, b) APF_STATIC_ASSERT_CONCAT_INNER(a, b)
#define APF_STATIC_ASSERT(cond) \
    typedef char APF_STATIC_ASSERT_CONCAT(static_assertion_, __LINE__)[(cond) ? 1 : -1]

// Verify requirements of apf_interpreter.h
#ifndef APF_MEMORY_ALLOCATION_GRANULARITY
#error "APF_MEMORY_ALLOCATION_GRANULARITY undefined"
#endif

#if APF_MEMORY_ALLOCATION_GRANULARITY < 4
#error "APF_MEMORY_ALLOCATION_GRANULARITY must be at least 4"
#endif

#if APF_MEMORY_ALLOCATION_GRANULARITY > 256
#error "APF_MEMORY_ALLOCATION_GRANULARITY must be at most 256"
#endif

#if APF_MEMORY_ALLOCATION_GRANULARITY & (APF_MEMORY_ALLOCATION_GRANULARITY - 1)
#error "APF_MEMORY_ALLOCATION_GRANULARITY must be a power of two"
#endif

// Verify APF_MEMORY_ALLOCATION_GRANULARITY is a multiple of alignof(uint64_t) via offsetof trick
struct apf_u64_align_check { char c; uint64_t v; };
APF_STATIC_ASSERT(!(APF_MEMORY_ALLOCATION_GRANULARITY % offsetof(struct apf_u64_align_check, v)));

// Verify APF_MEMORY_ALLOCATION_GRANULARITY is a multiple of alignof(void*) via offsetof trick
struct apf_ptr_align_check { char c; void *v; };
APF_STATIC_ASSERT(!(APF_MEMORY_ALLOCATION_GRANULARITY % offsetof(struct apf_ptr_align_check, v)));

#ifndef APF_STATE_MEMORY_TOTAL_LIMIT
#error "APF_STATE_MEMORY_TOTAL_LIMIT undefined"
#endif

#if APF_STATE_MEMORY_TOTAL_LIMIT < 8192
#error "APF_STATE_MEMORY_TOTAL_LIMIT must be at least 8192"
#endif

#if APF_STATE_MEMORY_TOTAL_LIMIT > 1048576
#error "APF_STATE_MEMORY_TOTAL_LIMIT must be at most 1048576"
#endif

#if APF_DEBUG == 0
#undef APF_DEBUG
#endif

#if APF_TICKS_PER_SECOND_LOG2 != 14
#error "APF_TICKS_PER_SECOND_LOG2 must be 14"
#endif

#if APF_TICKS_PER_SECOND != 16384
#error "APF_TICKS_PER_SECOND must be 16384"
#endif

#ifdef __KERNEL__
  #define FOR_KERNEL(v) EXPORT_SYMBOL(v);
  #define FALLTHROUGH fallthrough
#else
  #define FOR_KERNEL(v)
  #if __GNUC__ >= 7 || __clang__
    #define FALLTHROUGH __attribute__((fallthrough))
  #else
    #define FALLTHROUGH
  #endif
#endif

// Begin include of apf_defs.h
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

typedef enum {
  error_program = -2,
  error_packet = -1,
  nomatch = false,
  match = true
} match_result_type;

#define ETH_P_IP	0x0800
#define ETH_P_IPV6	0x86DD

#define ETH_HLEN	14
#define IPV4_HLEN	20
#define IPV6_HLEN	40
#define TCP_HLEN	20
#define UDP_HLEN	8
// End include of apf_defs.h
// Begin include of apf.h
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
// End include of apf.h
// Begin include of apf_utils.h
static u32 read_be16(const u8* buf) {
    return buf[0] * 256u + buf[1];
}

static void store_be16(u8* const buf, const u16 v) {
    buf[0] = (u8)(v >> 8);
    buf[1] = (u8)v;
}

static u8 uppercase(u8 c) {
    return (c >= 'a') && (c <= 'z') ? c - ('a' - 'A') : c;
}
// End include of apf_utils.h
// Begin include of apf_dns.h
/**
 * Compares a (Q)NAME starting at udp[*ofs] with the target name.
 *
 * @param needle - non-NULL - pointer to DNS encoded target name to match against.
 *   NOTE: target labels MUST be uppercase ASCII (packet bytes are converted to uppercase).
 *   example: [11]_GOOGLECAST[4]_TCP[5]LOCAL[0]  (where [11] is a byte with value 11)
 *   A label length of 0xFF serves as a single-label wildcard matching any label (e.g. [0xFF]).
 * @param needle_bound - non-NULL - points at first invalid byte past needle.
 * @param udp - non-NULL - pointer to the start of the UDP payload (DNS header).
 * @param udp_len - length of the UDP payload.
 * @param ofs - non-NULL - pointer to the offset of the beginning of the (Q)NAME.
 *   On non-error return will be updated to point to the first unread offset,
 *   ie. the next position after the (Q)NAME.
 *
 * @return 1 if matched, 0 if not matched, -1 if error in packet, -2 if error in program.
 */
static match_result_type match_single_name(const u8* needle,
                                           const u8* const needle_bound,
                                           const u8* const udp,
                                           const u32 udp_len,
                                           u32* const ofs) {
    u32 first_unread_offset = *ofs;
    bool is_qname_match = true;
    int lvl;

    /* DNS names are <= 255 characters including terminating 0, since >= 1 char + '.' per level => max. 127 levels */
    for (lvl = 1; lvl <= 127; ++lvl) {
        u8 v;
        if (*ofs >= udp_len) return error_packet;
        v = udp[(*ofs)++];
        if (v >= 0xC0) { /* RFC 1035 4.1.4 - handle message compression */
            u8 w;
            u32 new_ofs;
            if (*ofs >= udp_len) return error_packet;
            w = udp[(*ofs)++];
            if (*ofs > first_unread_offset) first_unread_offset = *ofs;
            new_ofs = (v - 0xC0) * 256u + w;
            if (new_ofs >= *ofs - 2) return error_packet;  /* RFC 1035 4.1.4 allows only backward pointers */
            *ofs = new_ofs;
        } else if (v > 63) {
            return error_packet;  /* RFC 1035 2.3.4 - label size is 1..63. */
        } else if (v) {
            u8 label_size = v;
            if (*ofs + label_size > udp_len) return error_packet;
            if (is_qname_match) {
                if (needle >= needle_bound) return error_program;
                u8 len = *needle++;
                if (len == label_size) {
                    if (needle + label_size > needle_bound) return error_program;
                    while (label_size--) {
                        u8 w = udp[(*ofs)++];
                        is_qname_match &= (uppercase(w) == *needle++);
                    }
                } else {
                    if (len != 0xFF) is_qname_match = false;
                    *ofs += label_size;
                }
            } else {
                *ofs += label_size;
            }
        } else { /* reached the end of the name */
            if (first_unread_offset > *ofs) *ofs = first_unread_offset;
            if (!is_qname_match) return nomatch;
            if (needle >= needle_bound) return error_program;
            return (*needle == 0) ? match : nomatch;
        }
    }
    return error_packet;  /* too many dns domain name levels */
}

/**
 * Check if DNS packet contains any of the target names with the provided
 * question_types.
 *
 * @param needles - non-NULL - pointer to DNS encoded target nameS to match against.
 *   NOTE: target labels MUST be uppercase ASCII (packet bytes are converted to uppercase).
 *   example: [3]FOO[3]COM[0][3]BAR[3]NET[0][0]  -- note ends with an extra NULL byte.
 *   A label length of 0xFF serves as a single-label wildcard matching any label (e.g. [0xFF]).
 * @param needle_bound - non-NULL - points at first invalid byte past needles.
 * @param udp - non-NULL - pointer to the start of the UDP payload (DNS header).
 * @param udp_len - length of the UDP payload.
 * @param question_type1 - question type to match against or -1 to match all resource records
 *                         (answers, authority, additional). If question_type1 is -1,
 *                         we won't check question_type2.
 * @param question_type2 - question type to match against or -1 to match all resource records.
 *
 * @return 1 if matched, 0 if not matched, -1 if error in packet, -2 if error in program.
 */
static match_result_type match_names(const u8* needles,
                                     const u8* const needle_bound,
                                     const u8* const udp,
                                     const u32 udp_len,
                                     const int question_type1,
                                     const int question_type2) {
    u32 num_questions, num_answers;
    if (udp_len < 12) return error_packet;  /* lack of dns header */

    /* dns header: be16 tid, flags, num_{questions,answers,authority,additional} */
    num_questions = read_be16(udp + 4);
    num_answers = read_be16(udp + 6) + read_be16(udp + 8) + read_be16(udp + 10);

    /* loop until we hit final needle, which is a null byte */
    while (true) {
        u32 i, ofs = 12;  /* dns header is 12 bytes */
        if (needles >= needle_bound) return error_program;
        if (!*needles) return nomatch;  /* we've run out of needles without finding a match */
        /* match questions */
        for (i = 0; i < num_questions; ++i) {
            match_result_type m = match_single_name(needles, needle_bound, udp, udp_len, &ofs);
            int qtype;
            if (m < nomatch) return m;
            if (ofs + 4 > udp_len) return error_packet;
            qtype = (int)read_be16(udp + ofs);
            ofs += 4; /* skip be16 qtype & qclass */
            if (question_type1 == -1) continue;
            if (m == nomatch) continue;
            if (qtype == 0xFF /* QTYPE_ANY */ || qtype == question_type1 || qtype == question_type2)
              return match;
        }
        /* match answers */
        if (question_type1 == -1) for (i = 0; i < num_answers; ++i) {
            match_result_type m = match_single_name(needles, needle_bound, udp, udp_len, &ofs);
            if (m < nomatch) return m;
            ofs += 8; /* skip be16 type, class & be32 ttl */
            if (ofs + 2 > udp_len) return error_packet;
            ofs += 2 + read_be16(udp + ofs);  /* skip be16 rdata length field, plus length bytes */
            if (ofs > udp_len) return error_packet;
            if (m == match) return match;
        }
        /* move needles pointer to the next needle. */
        do {
            u8 len = *needles++;
            if (len != 0xFF) {
                if (len > 63) return error_program;
                needles += len;
            }
            if (needles >= needle_bound) return error_program;
        } while (*needles);
        needles++;  /* skip the NULL byte at the end of *a* DNS name */
    }
}
// End include of apf_dns.h
// Begin include of apf_checksum.h
/**
 * Calculate big endian 16-bit sum of a buffer (max 128kB),
 * then fold and negate it, producing a 16-bit result in [0..FFFE].
 * Note: 'sum' on input should not be 0; in 1's complement arithmetic,
 * 0xFFFF should be used instead to avoid returning 0xFFFF on an empty
 * or all-zero buffer.
 */
static u16 calc_csum(u32 sum, const u8* const buf, const s32 len) {
    u16 csum;
    s32 i;
    for (i = 0; i < len; ++i) sum += buf[i] * ((i & 1) ? 1u : 256u);

    sum = (sum & 0xFFFF) + (sum >> 16);  /* max after this is 1FFFE */
    csum = sum + (sum >> 16);
    return ~csum;  /* assuming sum > 0 on input, this is in [0..FFFE] */
}

static inline u16 fix_udp_csum(u16 csum) {
    return csum ? csum : 0xFFFF;
}

/**
 * Calculate and store packet checksums and return dscp.
 *
 * @param pkt - pointer to the very start of the to-be-transmitted packet,
 *              ie. the start of the ethernet header (if one is present)
 *     WARNING: at minimum 274 bytes of buffer pointed to by 'pkt' pointer
 *              *MUST* be writable.
 * (IPv4 header checksum is a 2 byte value, 10 bytes after ip_ofs,
 * which has a maximum value of 254, but calculating it reads the full
 * 20-byte IPv4 header.  Thus 254[ip_ofs] + 20[IPV4_HLEN] = 274)
 *
 * @param len - length of the packet (this may be < 274).
 *              For valid packets, len is assumed to be >= ip_ofs + IPV4_HLEN
 *              when ip_ofs != 255.
 * @param ip_ofs - offset from beginning of pkt to IPv4 or IPv6 header:
 *                 IP version detected based on top nibble of this byte,
 *                 for IPv4 we will calculate and store IP header checksum,
 *                 but only for the first 20 bytes of the header,
 *                 prior to calling this the IPv4 header checksum field
 *                 must be initialized to the partial checksum of the IPv4
 *                 options (0 if none)
 *                 255 means there is no IP header (for example ARP)
 *                 DSCP will be retrieved from this IP header (0 if none).
 * @param partial_csum - additional value to include in L4 checksum
 * @param csum_start - offset from beginning of pkt to begin L4 checksum
 *                     calculation (until end of pkt specified by len)
 * @param csum_ofs - offset from beginning of pkt to store L4 checksum
 *                   255 means do not calculate/store L4 checksum
 * @param udp - true iff we should generate a UDP style L4 checksum (0 -> 0xFFFF)
 *
 * @return 6-bit DSCP value [0..63], garbage on parse error.
 */
static int csum_and_return_dscp(u8* const pkt,
                                const s32 len,
                                const u8 ip_ofs,
                                const u16 partial_csum,
                                const u8 csum_start,
                                const u8 csum_ofs,
                                const bool udp) {
    if (csum_ofs < 255) {
        // note that calc_csum() treats negative lengths as zero
        u32 csum = calc_csum(partial_csum, pkt + csum_start, len - csum_start);
        if (udp) csum = fix_udp_csum(csum);
        store_be16(pkt + csum_ofs, csum);
    }
    if (ip_ofs < 255) {
        u8 ip = pkt[ip_ofs] >> 4;
        if (ip == 4) {
            store_be16(pkt + ip_ofs + 10, calc_csum(0, pkt + ip_ofs, IPV4_HLEN));
            return pkt[ip_ofs + 1] >> 2;  /* DSCP */
        } else if (ip == 6) {
            return (read_be16(pkt + ip_ofs) >> 6) & 0x3F;  /* DSCP */
        }
    }
    return 0;
}
// End include of apf_checksum.h
#include "apf_tlv.h"

#define APF_VERSION 20261204

// User hook for interpreter debug tracing.
#ifdef APF_TRACE_HOOK
extern void APF_TRACE_HOOK(u32 pc, const u32* regs, const u8* program,
                           u32 program_len, const u8 *packet, u32 packet_len,
                           const u32* memory, u32 ram_len);
#else
#define APF_TRACE_HOOK(pc, regs, program, program_len, packet, packet_len, memory, ram_len) \
    do { /* nop*/                                                                           \
    } while (0)
#endif

// Return code indicating "packet" should be accepted.
#define PASS 1
// Return code indicating "packet" should be accepted (and something unexpected happened).
#define EXCEPTION 2
// Return code indicating "packet" should be dropped.
#define DROP 0
// Verify an internal condition and accept packet if it fails.
#define ASSERT_RETURN(c) if (!(c)) return EXCEPTION
// If "c" is of a signed type, generate a compile warning that gets promoted to an error.
// This makes bounds checking simpler because ">= 0" can be avoided. Otherwise adding
// superfluous ">= 0" with unsigned expressions generates compile warnings.
#define ENFORCE_UNSIGNED(c) ((c)==(u32)(c))

static u32 apf_id = 0;
static u32 apf_used_ram = 0;

static struct apf_state *apf_state_list_head = NULL;

struct apf_state {
    struct apf_state *next;
    struct apf_state *prev;
    struct apf_fw_ctx *ctx;
    u32 ram_size;
    u32 next_timer_abs;
    u32 timer_precision;
    u32 program_len;
    u32 program_install_time;
    bool suspended;
    bool timer_set;
    u8 pad[2];
    u8 ram[];
};

// The APF ram section immediately follows the apf_state struct.
// These static asserts ensure that the ram section is u32 aligned.
APF_STATIC_ASSERT(!(offsetof(struct apf_state, ram) % sizeof(u32)));
APF_STATIC_ASSERT(!(sizeof(struct apf_state) % sizeof(u32)));

typedef struct {
    // Note: the following 4 fields take up exactly 8 bytes.
    u16 except_buf_sz; // Length of the exception buffer (at program_len offset)
    u8 ptr_size;       // sizeof(void*)
    u8 v6;             // Set to 1 by first jmpdata (APFv6+) instruction
    u32 pc;            // Program counter.
    // All the pointers should be next to each other for better struct packing.
    // We are at offset 8, so even 64-bit pointers will not need extra padding.
    struct apf_fw_ctx *caller_ctx; // Passed in to interpreter, passed through to alloc/transmit.
    u8* tx_buf;        // The output buffer pointer
    u8* program;       // Pointer to program/data buffer
    const u8* packet;  // Pointer to input packet buffer
    // Order fields in order of decreasing size
    u32 tx_buf_len;    // The length of the output buffer
    u32 program_len;   // Length of the program
    u32 ram_len;       // Length of the entire apf program/data region
    u32 packet_len;    // Length of the input packet buffer
    u32 R[2];          // Register values.
    memory_type mem;   // Memory slot values.  (array of u32s)
    // Note: any extra u16s go here, then u8s
    u8 tx_to_host;     // tx_buf is for the host (ALLOCATE_RX), not for transmit
} apf_context;

void apf_get_info(struct apf_info *info) {
    if (!info) return;
    apf_global_lock();
    info->apf_version = APF_VERSION;
    info->apf_id = apf_id;
    info->total_ram = APF_STATE_MEMORY_TOTAL_LIMIT;
    info->used_ram = apf_used_ram;
    info->overhead = sizeof(struct apf_state);
    info->granularity = APF_MEMORY_ALLOCATION_GRANULARITY;
    apf_global_unlock();
}
FOR_KERNEL(apf_get_info)

void apf_set_id(u32 id) {
    apf_global_lock();
    apf_id = id;
    apf_global_unlock();
}
FOR_KERNEL(apf_set_id)

struct apf_state *apf_enable(struct apf_fw_ctx *ctx, u32 ram_size) {
    if (ram_size > 65535) return NULL;

    u32 total_size = sizeof(struct apf_state) + ram_size;

    // Round up total_size to a multiple of APF_MEMORY_ALLOCATION_GRANULARITY.
    // This is required by apf_allocate_state() and ensures we use all allocated memory.
    total_size += APF_MEMORY_ALLOCATION_GRANULARITY - 1;
    total_size &= ~(u32)(APF_MEMORY_ALLOCATION_GRANULARITY - 1);

    // We recalculate how much actual space we'll have for ram post round-up.
    ram_size = total_size - sizeof(struct apf_state);

    apf_global_lock();
    if (apf_used_ram + total_size > APF_STATE_MEMORY_TOTAL_LIMIT) {
        apf_global_unlock();
        return NULL;
    }
    apf_used_ram += total_size;
    apf_global_unlock();

    struct apf_state *state = apf_allocate_state(ctx, total_size);

    // Reject incorrectly aligned pointer
    if (3 & (uintptr_t)state) {
        apf_free_state(ctx, state, total_size);
        state = NULL;
    }

    if (!state) {
        apf_global_lock();
        apf_used_ram -= total_size;
        apf_global_unlock();
        return NULL;
    }

    memset(state, 0, total_size);

    state->ctx = ctx;
    state->ram_size = ram_size;
    // state->suspended = false;
    // state->timer_set = false;
    // state->next_timer_abs = 0;
    // state->timer_precision = 0;
    // state->program_len = 0;
    // memset(state->ram, 0, state->ram_size);

    apf_global_lock();
    // state->prev = NULL;
    state->next = apf_state_list_head;
    if (apf_state_list_head) apf_state_list_head->prev = state;
    apf_state_list_head = state;
    apf_global_unlock();

    return state;
}
FOR_KERNEL(apf_enable)

uint32_t apf_get_ram_size(const struct apf_state *state) {
    return state ? state->ram_size : 0;
}
FOR_KERNEL(apf_get_ram_size)

// TODO - think about what this should return
int apf_read(const struct apf_state *state, u32 offset, u8 *buf, u32 length) {
    if (!state) return -1;
    if (!buf) return -1;
    if (offset + length < offset) return -1;
    if (offset + length > state->ram_size) return -1;
    memcpy(buf, &state->ram[offset], length);
    return 0;
}
FOR_KERNEL(apf_read)

static void apf_recalculate_global_timer(bool force);

// TODO - think about what this should return
int apf_write(struct apf_state *state, s32 offset, const u8 *buf, u32 length) {
    if (!state) return -1;
    if (!buf) return -1;
    if (offset < -1) return -1;  // not yet handled
    if (offset == -1) {
        if (length > state->ram_size) return -1;
        state->program_len = 0;  // TODO maybe only ifdef APF_LOCK
        // Note: memory past length (counters and data region) is intentionally
        // preserved across program reinstallation and not zeroed out.
        memcpy(state->ram, buf, length);
        state->program_install_time = apf_get_time_in_ticks();
        state->program_len = length;
        // Replace the old program's timer with one that fires right away, so the new program
        // runs and can arm its own timer.
        state->next_timer_abs = state->program_install_time;
        state->timer_precision = 0;
        state->timer_set = true;
        apf_recalculate_global_timer(false);
        return 0;
    }
    if ((u32)offset + length < (u32)offset) return -1;
    if ((u32)offset + length > state->ram_size) return -1;
    memcpy(&state->ram[offset], buf, length);
    return 0;
}
FOR_KERNEL(apf_write)

static bool apf_global_timer_set = false;
static u32 apf_global_next_timer_abs = 0;
static u32 apf_global_timer_precision = 0;

static u32 do_apf_ticks_until_next_timer_event(u32 *precision) {
    if (!apf_global_timer_set) {
        if (precision) *precision = 0;
        return 0xFFFFFFFF;
    }

    u32 current_time = apf_get_time_in_ticks();
    s32 diff = (s32)(apf_global_next_timer_abs - current_time);
    u32 prec = apf_global_timer_precision;

    if (diff < 0) {
        u32 overdue = -(u32)diff;
        prec = (overdue < prec) ? prec - overdue : 0;
        diff = 0;
    }

    if (precision) *precision = prec;
    return (u32)diff;
}

u32 apf_ticks_until_next_timer_event(u32 *precision) {
    apf_global_lock();
    u32 ret = do_apf_ticks_until_next_timer_event(precision);
    apf_global_unlock();
    return ret;
}
FOR_KERNEL(apf_ticks_until_next_timer_event)

// Assumes times a and b are not too far (~1.51 days) apart
static bool before(u32 a, u32 b) {
    return (s32)(a - b) < 0;
}

// 'force' arms the firmware timer even if unchanged, eg. because the armed one already fired.
static void apf_recalculate_global_timer(bool force) {
    bool any_timer_set = false;
    u32 timer_abs = 0;
    u32 timer_end = 0;

    apf_global_lock();
    // before() below needs all timer starts and deadlines to be within 2^31 ticks (~1.51 days)
    // of each other. That is fine: timers are for wakeups, and none needs to be more than about
    // a day out, since the APF program is reloaded at least once a day anyway (eg. for DHCP
    // renewal, RA processing, IPv6 privacy address rotation).
    for (struct apf_state *state = apf_state_list_head; state; state = state->next) {
        if (!state->timer_set) continue;

        u32 end = state->next_timer_abs + state->timer_precision;
        if (!any_timer_set) {
            any_timer_set = true;
            timer_abs = state->next_timer_abs;
            timer_end = end;
        } else {
            if (before(state->next_timer_abs, timer_abs)) timer_abs = state->next_timer_abs;
            if (before(end, timer_end)) timer_end = end;
        }
    }

    if (any_timer_set) {
        u32 precision = timer_end - timer_abs;
        bool need_to_arm = force
            || !apf_global_timer_set
            || (apf_global_next_timer_abs != timer_abs)
            || (apf_global_timer_precision != precision);

        apf_global_timer_set = any_timer_set;
        apf_global_next_timer_abs = timer_abs;
        apf_global_timer_precision = precision;

        if (need_to_arm) {
            u32 diff = do_apf_ticks_until_next_timer_event(&precision);

            // Arm after dropping the lock (also below), so that apf_set_timer() may be slow or
            // take firmware locks. See apf_set_timer() in apf_interpreter.h.
            apf_global_unlock();
            apf_set_timer(diff, precision);
            return;
        }
    } else {
        if (apf_global_timer_set) {
            apf_global_timer_set = false;
            apf_global_unlock();
            // TODO: maybe don't call just store to global or return this?
            // then this function can be called with lock held
            apf_set_timer(0xFFFFFFFF, 0);
            return;
        }
    }
    apf_global_unlock();
}

void apf_disable(struct apf_state *state) {
    if (!state) return;

    u32 total_size = sizeof(struct apf_state) + state->ram_size;
    struct apf_fw_ctx *ctx = state->ctx;

    apf_global_lock();
    if (state->prev) {
        state->prev->next = state->next;
    } else {
        apf_state_list_head = state->next;
    }
    if (state->next) state->next->prev = state->prev;

    apf_used_ram -= total_size;
    apf_global_unlock();

    apf_free_state(ctx, state, total_size);

    apf_recalculate_global_timer(false);
}
FOR_KERNEL(apf_disable)

void apf_suspend(struct apf_state *state) {
    if (!state) return;
    if (state->suspended) return;
    state->suspended = true;
    // TODO: may need to call into bytecode and/or recalculate timers
}
FOR_KERNEL(apf_suspend)

void apf_resume(struct apf_state *state) {
    if (!state) return;
    if (!state->suspended) return;
    state->suspended = false;
    // TODO: may need to call into bytecode and/or recalculate timers
}
FOR_KERNEL(apf_resume)

static int apf_run_program(struct apf_state *state, const u8 *const packet, const u32 packet_len,
                           const u32 internal_state);

// TODO: require lock to be held when called
static bool do_apf_process_timer_event(u32 current_time) {
    apf_global_lock();
    for (struct apf_state *state = apf_state_list_head; state; state = state->next) {
        if (!state->timer_set) continue;

        // If the next timer is in the future (accounting for wrap-around), skip this state.
        if (before(current_time, state->next_timer_abs)) continue;

        // Clear the timer for this state to prevent an infinite loop.
        // The APF program is responsible for setting a new timer if needed.
        state->timer_set = false;
        apf_global_unlock();

        apf_run_program(state, NULL, 0, APF_INTERNAL_STATE_TIMER
                        | (state->suspended ? APF_INTERNAL_STATE_SUSPENDED : 0));
        return true;
    }
    apf_global_unlock();
    // The firmware timer which started this round has fired, so arm the next one (if any).
    apf_recalculate_global_timer(true);
    return false;
}

bool apf_process_timer_event(void) {
    u32 current_time = apf_get_time_in_ticks();
    // TODO: apf_global_lock();
    bool v = do_apf_process_timer_event(current_time);
    // TODO: apf_global_unlock();
    return v;
}
FOR_KERNEL(apf_process_timer_event)

static inline int do_transmit_buffer(apf_context *ctx, u32 pkt_len, u8 dscp) {
    int ret;
    if (ctx->tx_to_host) {
        ret = apf_transmit_rx_buffer(ctx->caller_ctx, ctx->tx_buf, pkt_len, dscp);
    } else {
        // Timer runs have no packet to reply to, so send to the destination MAC (unicast or
        // group).
        const apf_transmit_type type = ctx->packet ? UNICAST_RETURN
                                     : (ctx->tx_buf[0] & 1) ? MULTICAST : UNICAST_OTHER;
        ret = apf_transmit_tx_buffer(ctx->caller_ctx, ctx->tx_buf, pkt_len, dscp, type);
    }
    ctx->tx_buf = NULL;
    ctx->tx_buf_len = 0;
    ctx->tx_to_host = 0;
    return ret;
}

static inline int do_discard_buffer(apf_context *ctx) {
    return do_transmit_buffer(ctx, 0 /* pkt_len */, 0 /* dscp */);
}

#define DECODE_U8() (ctx->program[ctx->pc++])

static inline u16 decode_be16(apf_context *ctx) {
    u16 v = DECODE_U8();
    v <<= 8;
    v |= DECODE_U8();
    return v;
}

// Decode an immediate, lengths [0..4] all work, does not do range checking.
// But note that program is at least 24 bytes shorter than ram, so first few
// immediates can always be safely decoded without exceeding ram buffer.
static inline u32 decode_imm(apf_context *ctx, u32 length) {
    u32 v = 0;
    for (u32 i = 0; i < length; ++i) v = (v << 8) | DECODE_U8();
    return v;
}

// Warning: 'ofs' should be validated by caller!
static inline u8 read_packet_u8(apf_context *ctx, u32 ofs) {
    return ctx->packet[ofs];
}

APF_STATIC_ASSERT(APF_JMEM_EQ == 0 && APF_JMEM_GT == 1 &&
                  APF_JMEM_ANY == 2 && APF_JMEM_LT_ALL == 3 &&
                  APF_JMEM_VAL_R0 == 0 && APF_JMEM_VAL_U8 == 1 &&
                  APF_JMEM_VAL_BE16 == 2 && APF_JMEM_VAL_BE32 == 3);
APF_STATIC_ASSERT(LDM_EXT_OPCODE == 0 && STM_EXT_OPCODE == 16 && MEMORY_ITEMS == 16 &&
                  MEM_ALU_EXT_OPCODE_BASE == 128 &&
                  ADD_R_M_EXT_OPCODE_BASE == 128 && ADD_M_R_EXT_OPCODE_BASE == 144 &&
                  SUB_R_M_EXT_OPCODE_BASE == 160 && SUB_M_R_EXT_OPCODE_BASE == 176 &&
                  OR_R_M_EXT_OPCODE_BASE == 192 && OR_M_R_EXT_OPCODE_BASE == 208 &&
                  ANDNOT_R_M_EXT_OPCODE_BASE == 224 && ANDNOT_M_R_EXT_OPCODE_BASE == 240 &&
                  MIN_R_M_EXT_OPCODE_BASE == 256 && MIN_M_R_EXT_OPCODE_BASE == 272 &&
                  MAX_R_M_EXT_OPCODE_BASE == 288 && MAX_M_R_EXT_OPCODE_BASE == 304 &&
                  MEM_ALU_EXT_OPCODE_END == 320 &&
                  MEMBIT_EXT_OPCODE_BASE == 512 && MEMBIT_EXT_OPCODE_END == 1024);

static int do_apf_run(apf_context *ctx, struct apf_state *state) {
// Is offset within ram bounds?
#define IN_RAM_BOUNDS(p) (ENFORCE_UNSIGNED(p) && (p) < ctx->ram_len)
// Is offset within packet bounds?
#define IN_PACKET_BOUNDS(p) (ENFORCE_UNSIGNED(p) && (p) < ctx->packet_len)
// Is access to offset |p| length |size| within data bounds?
#define IN_DATA_BOUNDS(p, size) (ENFORCE_UNSIGNED(p) && \
                                 ENFORCE_UNSIGNED(size) && \
                                 (p) + (size) <= ctx->ram_len && \
                                 (p) + (size) >= (p))  // catch wraparounds
// Accept packet if not within ram bounds
#define ASSERT_IN_RAM_BOUNDS(p) ASSERT_RETURN(IN_RAM_BOUNDS(p))
// Accept packet if not within packet bounds
#define ASSERT_IN_PACKET_BOUNDS(p) ASSERT_RETURN(IN_PACKET_BOUNDS(p))
// Accept packet if not within data bounds
#define ASSERT_IN_DATA_BOUNDS(p, size) ASSERT_RETURN(IN_DATA_BOUNDS(p, size))

    // Counters start at end of RAM and count *backwards* so this array takes negative integers.
    u32 *counter = (u32*)(ctx->program + ctx->ram_len);

    // Count of instructions remaining to execute. This is done to ensure an
    // upper bound on execution time. It should never be hit and is only for
    // safety. Initialize to the number of bytes in the program which is an
    // upper bound on the number of instructions in the program.
    u32 instructions_remaining = ctx->program_len;

    // APFv6.1 requires at least 6 u32 counters at the end of ram, this makes counter[-6]++ valid
    // This cannot wrap due to previous check, that enforced program_len & ram_len < 2GiB.
    if (ctx->program_len + 24 > ctx->ram_len) return EXCEPTION;

    // Only populate if packet long enough, and IP version is IPv4.
    // Note: this doesn't actually check the ethertype...
    if ((ctx->packet_len >= ETH_HLEN + IPV4_HLEN)
        && ((read_packet_u8(ctx, ETH_HLEN) & 0xf0) == 0x40)) {
        ctx->mem.named.ipv4_header_size = (read_packet_u8(ctx, ETH_HLEN) & 15) * 4;
    }

// Is access to offset |p| length |size| within output buffer bounds?
#define IN_OUTPUT_BOUNDS(p, size) (ENFORCE_UNSIGNED(p) && \
                                 ENFORCE_UNSIGNED(size) && \
                                 (p) + (size) <= ctx->tx_buf_len && \
                                 (p) + (size) >= (p))
// Accept packet if write not within allocated output buffer
#define ASSERT_IN_OUTPUT_BOUNDS(p, size) ASSERT_RETURN(IN_OUTPUT_BOUNDS(p, size))

    do {
      APF_TRACE_HOOK(ctx->pc, ctx->R, ctx->program, ctx->program_len,
                     ctx->packet, ctx->packet_len, ctx->mem.slot, ctx->ram_len);
      if (ctx->pc >= ctx->program_len) {
          u32 ofs = ctx->pc - ctx->program_len;
          u32 imm = ofs >> 1;
          if (imm > 0xFFFF) return EXCEPTION;
          if (imm) {
              if (4 * imm > ctx->ram_len) return EXCEPTION;
              counter[-(s32)imm]++;
          }
          return (ofs & 1) ? DROP : PASS;
      }

      {  // half indent to avoid needless line length...

        const u8 bytecode = DECODE_U8();
        const u8 opcode = EXTRACT_OPCODE(bytecode);
        const u8 reg_num = EXTRACT_REGISTER(bytecode);
#define REG (ctx->R[reg_num])
#define OTHER_REG (ctx->R[reg_num ^ 1])
        // All instructions have immediate fields, so load them now.
        const u8 len_field = EXTRACT_IMM_LENGTH(bytecode);
        const u8 imm_len = ((len_field + 1u) >> 2) + len_field; // 0,1,2,3 -> 0,1,2,4
        u32 pktcopy_src_offset = 0;  // used for various pktdatacopy opcodes
        u32 imm = 0;
        s32 signed_imm = 0;
        u32 arith_imm;
        s32 arith_signed_imm;
        if (len_field != 0) {
            imm = decode_imm(ctx, imm_len); // 1st imm, at worst bytes 1-4 past opcode/program_len
            // Sign extend imm into signed_imm.
            signed_imm = (s32)(imm << ((4 - imm_len) * 8));
            signed_imm >>= (4 - imm_len) * 8;
        }

        // See comment at ADD_OPCODE for the reason for ARITH_REG/arith_imm/arith_signed_imm.
#define ARITH_REG (ctx->R[reg_num & ctx->v6])
        arith_imm = (ctx->v6) ? (len_field ? imm : OTHER_REG) : (reg_num ? ctx->R[1] : imm);
        arith_signed_imm = (ctx->v6) ? (len_field ? signed_imm : (s32)OTHER_REG) : (reg_num ? (s32)ctx->R[1] : signed_imm);

        switch (opcode) {
          case PASSDROP_OPCODE: {  // APFv6+
            if (len_field > 2) return EXCEPTION;  // max 64K counters (ie. imm < 64K)
            if (imm) {
                if (4 * imm > ctx->ram_len) return EXCEPTION;
                counter[-(s32)imm]++;
            }
            return reg_num ? DROP : PASS;
          }
          case LDB_OPCODE:
          case LDH_OPCODE:
          case LDW_OPCODE:
          case LDBX_OPCODE:
          case LDHX_OPCODE:
          case LDWX_OPCODE: {
            u32 load_size = 0;
            u32 offs = imm;
            // Note: this can overflow and actually decrease offs.
            if (opcode >= LDBX_OPCODE) offs += ctx->R[1];
            switch (opcode) {
              case LDB_OPCODE:
              case LDBX_OPCODE:
                load_size = 1;
                break;
              case LDH_OPCODE:
              case LDHX_OPCODE:
                load_size = 2;
                break;
              case LDW_OPCODE:
              case LDWX_OPCODE:
                load_size = 4;
                break;
              // Immediately enclosing switch statement guarantees
              // opcode cannot be any other value.
            }
            const u32 end_offs = offs + (load_size - 1);
            u32 val = 0;
            // Catch overflow/wrap-around.
            ASSERT_RETURN(end_offs >= offs);
            ASSERT_IN_PACKET_BOUNDS(end_offs);
            // load_size underflow on final iteration not an issue as not used after loop.
            while (load_size--) val = (val << 8) | read_packet_u8(ctx, offs++);
            REG = val;
            break;
          }
          case JMP_OPCODE:
            if (reg_num && !ctx->v6) {  // APFv6+
                // First invocation of APFv6 jmpdata instruction
                counter[-1] = 0x12345678;  // endianness marker
                if (ctx->packet) counter[-2]++;  // total packets ++ (timer runs have no packet)
                ctx->v6 = (u8)true;
            }
            // This can jump backwards. Infinite looping prevented by instructions_remaining.
            ctx->pc += imm;
            break;
          case JEQ_OPCODE:
          case JNE_OPCODE:
          case JGT_OPCODE:
          case JLT_OPCODE:
          case JSET_OPCODE:
          case JNSET_OPCODE: {
            u32 cmp_imm = 0;
            // Load second immediate field.
            if (reg_num == 1) {
                cmp_imm = ctx->R[1];
            } else {
                cmp_imm = decode_imm(ctx, imm_len); // 2nd imm, at worst 8 bytes past prog_len
            }
            switch (opcode) {
              case JEQ_OPCODE:   if (  ctx->R[0] == cmp_imm ) ctx->pc += imm; break;
              case JNE_OPCODE:   if (  ctx->R[0] != cmp_imm ) ctx->pc += imm; break;
              case JGT_OPCODE:   if (  ctx->R[0] >  cmp_imm ) ctx->pc += imm; break;
              case JLT_OPCODE:   if (  ctx->R[0] <  cmp_imm ) ctx->pc += imm; break;
              case JSET_OPCODE:  if (  ctx->R[0] &  cmp_imm ) ctx->pc += imm; break;
              case JNSET_OPCODE: if (!(ctx->R[0] &  cmp_imm)) ctx->pc += imm; break;
            }
            break;
          }
          case JBSMATCH_OPCODE: {
            // Load second immediate field.
            u32 cmp_imm = decode_imm(ctx, imm_len); // 2nd imm, at worst 8 bytes past prog_len
            u32 cnt = (cmp_imm >> 11) + 1; // 1+, up to 32 fits in u16
            u32 len = cmp_imm & 2047; // 0..2047
            u32 bytes = cnt * len;
            const u32 last_packet_offs = ctx->R[0] + len - 1;
            bool matched = false;
            // bytes = cnt * len is size in bytes of data to compare.
            // pc is offset of program bytes to compare.
            // imm is jump target offset.
            // R0 is offset of packet bytes to compare.
            if (bytes > 0xFFFF) return EXCEPTION;
            // pc < program_len < ram_len < 2GiB, thus pc + bytes cannot wrap
            if (!IN_RAM_BOUNDS(ctx->pc + bytes - 1)) return EXCEPTION;
            ASSERT_IN_PACKET_BOUNDS(ctx->R[0]);
            // Note: this will return EXCEPTION (due to wrap) if compare length (len) is 0
            // (e.g. when imm_len is 0)
            ASSERT_RETURN(last_packet_offs >= ctx->R[0]);
            ASSERT_IN_PACKET_BOUNDS(last_packet_offs);
            // cnt underflow on final iteration not an issue as not used after loop.
            while (cnt--) {
                matched |= !memcmp(ctx->program + ctx->pc, ctx->packet + ctx->R[0], len);
                // skip past comparison bytes
                ctx->pc += len;
            }
            if (matched ^ !reg_num) ctx->pc += imm;
            break;
          }
          case JBSPTRMATCH_OPCODE: {
            u32 ofs = DECODE_U8();    // 2nd imm, at worst 5 bytes past prog_len
            u8 cmp_imm = DECODE_U8(); // 3rd imm, at worst 6 bytes past prog_len
            u8 cnt = (cmp_imm >> 4) + 1; // 1..16 bytestrings to match
            u8 len = (cmp_imm & 15) + 1; // 1..16 bytestring length
            const u32 last_packet_offs = ofs + len - 1;  // min 0+1-1=0, max 255+16-1=270
            bool matched = false;
            // imm is jump target offset.
            // [ofs..last_packet_offs] are packet bytes to compare.
            ASSERT_IN_PACKET_BOUNDS(last_packet_offs);
            // cnt underflow on final iteration not an issue as not used after loop.
            // 4th (through max 19th) u8 immediates, this reaches at most 22 bytes past prog_len
            // This assumes min ram size of 529 bytes, where APFv6.1 has min ram size of 3000.
            // In the data section, the +3 skips over the APFv6 'datajmp' instruction, while
            // the 2* multiplier indexes 16-bit aligned offsets into the first 526 bytes of the
            // data section (primarily used for 6-byte MAC and 16-byte IPv6 addresses).
            while (cnt--) matched |= !memcmp(ctx->program + 3 + 2 * DECODE_U8(), ctx->packet + ofs, len);
            if (matched ^ !reg_num) ctx->pc += imm;
            break;
          }
          // There is a difference in APFv4 and APFv6 arithmetic behaviour!
          // APFv4:  R[0] op= Rbit ? R[1] : imm;  (and it thus doesn't make sense to have R=1 && len_field>0)
          // APFv6+: REG  op= len_field ? imm : OTHER_REG;  (note: this is *DIFFERENT* with R=1 len_field==0)
          // Furthermore APFv4 uses unsigned imm (except SH), while APFv6 uses signed_imm for ADD/AND/SH.
          case ADD_OPCODE: ARITH_REG += (ctx->v6) ? (u32)arith_signed_imm : arith_imm; break;
          case MUL_OPCODE: ARITH_REG *= arith_imm; break;
          case AND_OPCODE: ARITH_REG &= (ctx->v6) ? (u32)arith_signed_imm : arith_imm; break;
          case OR_OPCODE:  ARITH_REG |= arith_imm; break;
          case DIV_OPCODE: {  // see above comment!
            const u32 div_operand = arith_imm;
            ASSERT_RETURN(div_operand);
            ARITH_REG /= div_operand;
            break;
          }
          case SH_OPCODE: {  // see above comment!
            if (arith_signed_imm >= 32 || arith_signed_imm <= -32)
                ARITH_REG = 0;
            else if (arith_signed_imm >= 0)
                ARITH_REG <<= arith_signed_imm;
            else
                ARITH_REG >>= -arith_signed_imm;
            break;
          }
          case LI_OPCODE:
            REG = (u32)signed_imm;
            break;
          case PKTDATACOPY_OPCODE:
            pktcopy_src_offset = imm;
            imm = PKTDATACOPYIMM_EXT_OPCODE;
            FALLTHROUGH;
          case EXT_OPCODE:
            if (imm < (STM_EXT_OPCODE + MEMORY_ITEMS) ||
                (imm >= MEM_ALU_EXT_OPCODE_BASE && imm < MEM_ALU_EXT_OPCODE_END) ||
                (imm >> 9) == 1u) {
                const bool is_bit = (imm >= MEMBIT_EXT_OPCODE_BASE);
                u32 *const slot = &ctx->mem.slot[is_bit ? ((imm >> 5) & 15u) : (imm & 15u)];
                const u32 to_mem = is_bit || ((imm >> 4) & 1u);
                u32 *const dst = to_mem ? slot : &REG;
                const u32 src = is_bit ? (1u << (imm & 31u)) : (to_mem ? REG : *slot);
                u32 v = *dst;
                if (imm < (STM_EXT_OPCODE + MEMORY_ITEMS)) {
                    v = src;
                } else {
                    const u32 k = is_bit ? (2u + reg_num) : ((imm - MEM_ALU_EXT_OPCODE_BASE) >> 5);
                    if (k == 0) v += src;
                    else if (k == 1) v -= src;
                    else if (k == 2) v |= src;
                    else if (k == 3) v &= ~src;
                    else if (k == 4) { if (src < v) v = src; }
                    else { if (src > v) v = src; }
                }
                *dst = v;
            } else switch (imm) {
              case NOT_EXT_OPCODE: REG = ~REG;      break;
              case NEG_EXT_OPCODE: REG = -REG;      break;
              case MOV_EXT_OPCODE: REG = OTHER_REG; break;
              case SWAP_EXT_OPCODE: {
                u32 tmp = ctx->R[0];
                ctx->R[0] = ctx->R[1];
                ctx->R[1] = tmp;
                break;
              }
              case ALLOCATE_EXT_OPCODE:
              case ALLOCATE_RX_EXT_OPCODE:
              do_allocate:
                ASSERT_RETURN(ctx->tx_buf == NULL);
                if (opcode == ALLOC_XMIT_OPCODE) {
                    ctx->tx_buf_len = 266 + 8 * imm;
                } else if (reg_num == 0) {
                    ctx->tx_buf_len = REG;
                } else {
                    ctx->tx_buf_len = decode_be16(ctx); // 2nd imm, at worst 6 B past prog_len
                }
                // checksumming functions require minimum 274 byte buffer for correctness
                if (ctx->tx_buf_len < 274) ctx->tx_buf_len = 274;
                // ALLOC_XMIT reaches here with its own imm, so check the opcode too.
                ctx->tx_to_host = (opcode != ALLOC_XMIT_OPCODE && imm == ALLOCATE_RX_EXT_OPCODE);
                ctx->tx_buf = ctx->tx_to_host
                        ? apf_allocate_rx_buffer(ctx->caller_ctx, ctx->tx_buf_len)
                        : apf_allocate_tx_buffer(ctx->caller_ctx, ctx->tx_buf_len);
                if (!ctx->tx_buf) {  // allocate failure
                    ctx->tx_buf_len = 0;
                    ctx->tx_to_host = 0;
                    counter[-3]++;
                    return EXCEPTION;
                }
                memset(ctx->tx_buf, 0, ctx->tx_buf_len);
                ctx->mem.named.tx_buf_offset = 0;
                break;
              case TRANSMIT_EXT_OPCODE:
              do_transmit: {
                u8 ip_ofs;
                u8 csum_ofs;
                u8 csum_start = 0;
                u16 partial_csum = 0;
                bool udp = reg_num;
                u32 pkt_len = ctx->mem.named.tx_buf_offset;
                if (opcode != ALLOC_XMIT_OPCODE) {
                    // parse TRANSMIT_EXT_OPCODE arguments
                    ip_ofs = DECODE_U8();                 // 2nd imm, at worst 5 B past prog_len
                    csum_ofs = DECODE_U8();               // 3rd imm, at worst 6 B past prog_len
                    if (csum_ofs < 255) {
                        csum_start = DECODE_U8();         // 4th imm, at worst 7 B past prog_len
                        partial_csum = decode_be16(ctx);  // 5th imm, at worst 9 B past prog_len
                    }
                } else if (imm_len) {
                    // parse ALLOC_XMIT_OPCODE (R=0) immediate
                    static const u8 auto_csum_start[8] = { 26, 26, 34, 38, 22, 22, 22, 22 };
                    static const u8 auto_csum_ofs[8] =   { 40, 50, 36, 40, 60, 70, 56, 64 };
                    ip_ofs = 14;
                    csum_ofs = auto_csum_ofs[imm & 7];
                    csum_start = auto_csum_start[imm & 7];
                    partial_csum = imm >> 3;
                    udp = !(imm & 3);
                } else {
                    // ALLOC_XMIT_OPCODE (R=0) with no immediate
                    ip_ofs = csum_ofs = 255;
                }
                ASSERT_RETURN(ctx->tx_buf);
                // If pkt_len > ctx->tx_buf_len, it means sth. wrong
                // happened and the tx_buf should be deallocated.
                if (pkt_len > ctx->tx_buf_len) {
                    do_discard_buffer(ctx);
                    return EXCEPTION;
                }
                // tx_buf_len cannot be large because we'd run out of RAM,
                // so the above unsigned comparison effectively guarantees casting pkt_len
                // to a signed value does not result in it going negative.
                {
                    int dscp = csum_and_return_dscp(ctx->tx_buf, (s32)pkt_len, ip_ofs,
                                                    partial_csum, csum_start, csum_ofs, udp);
                    int ret = do_transmit_buffer(ctx, pkt_len, dscp);
                    if (ret) { counter[-4]++; return EXCEPTION; } // transmit failure
                }
                break;
              }
              case EPKTDATACOPYIMM_EXT_OPCODE:  // 41
              case EPKTDATACOPYR1_EXT_OPCODE:   // 42
                pktcopy_src_offset = ctx->R[0];
                FALLTHROUGH;
              case PKTDATACOPYIMM_EXT_OPCODE: { // 65536
                u32 dst_offs = ctx->mem.named.tx_buf_offset;
                u32 copy_len = ctx->R[1];
                if (imm != EPKTDATACOPYR1_EXT_OPCODE) {
                    copy_len = DECODE_U8();  // 2nd imm, at worst 8 bytes past prog_len
                    if (!copy_len) copy_len = 256 + DECODE_U8(); // at worst 9 bytes past prog_len
                }
                ASSERT_RETURN(ctx->tx_buf);
                ASSERT_IN_OUTPUT_BOUNDS(dst_offs, copy_len);
                if (reg_num == 0) {  // copy from packet
                    ASSERT_RETURN(ctx->packet);
                    ASSERT_RETURN(pktcopy_src_offset + copy_len <= ctx->packet_len &&
                                  pktcopy_src_offset + copy_len >= pktcopy_src_offset);
                    memcpy(ctx->tx_buf + dst_offs, ctx->packet + pktcopy_src_offset, copy_len);
                } else {  // copy from data
                    ASSERT_IN_DATA_BOUNDS(pktcopy_src_offset, copy_len);
                    memcpy(ctx->tx_buf + dst_offs, ctx->program + pktcopy_src_offset, copy_len);
                }
                dst_offs += copy_len;
                ctx->mem.named.tx_buf_offset = dst_offs;
                break;
              }
              case JDNSQMATCH_EXT_OPCODE:        // 43 - 43 =  0 = 0b0000, u8
              case JDNSAMATCH_EXT_OPCODE:        // 44 - 43 =  1 = 0b0001,
              case JDNSQMATCHSAFE_EXT_OPCODE:    // 45 - 43 =  2 = 0b0010, u8
              case JDNSAMATCHSAFE_EXT_OPCODE:    // 46 - 43 =  3 = 0b0011,
              case JDNSQMATCH2_EXT_OPCODE:       // 51 - 43 =  8 = 0b1000, u8 u8
              case JDNSQMATCHSAFE2_EXT_OPCODE:   // 53 - 43 = 10 = 0b1010, u8 u8
              case JDNSQMATCH1_EXT_OPCODE:       // 55 - 43 = 12 = 0b1100, u16
              case JDNSQMATCHSAFE1_EXT_OPCODE: { // 57 - 43 = 14 = 0b1110, u16
                u32 jump_offs = decode_imm(ctx, imm_len); // 2nd imm, at worst 8 B past prog_len
                int qtype1 = -1;
                int qtype2;
                imm -= JDNSQMATCH_EXT_OPCODE;  // Correction for easier opcode handling
                // Now, we have:
                //   imm & 1 --> no following u8
                //   imm & 2 --> 'SAFE'
                //   imm & 4 --> join two u8s into a be16
                //   imm & 8 --> second u8
                // bit 0 clear means we need to parse a u8, set means 'A' opcode variety
                if (!(imm & 1)) qtype1 = DECODE_U8();  // 3rd imm, at worst 9 bytes past prog_len
                // bit 3 set means we need to parse another u8
                if (imm & 8) {
                    qtype2 = DECODE_U8();  // 4th imm, at worst 10 bytes past prog_len
                } else {
                    qtype2 = qtype1;
                }
                // bit 2 set means we need to join the two u8s into a be16
                if (imm & 4) qtype2 = qtype1 = (qtype1 << 8) | qtype2;
                {
                    u32 udp_payload_offset = ctx->R[0];
                    ASSERT_IN_PACKET_BOUNDS(udp_payload_offset);
                    match_result_type match_rst = match_names(ctx->program + ctx->pc,
                                                              ctx->program + ctx->program_len,
                                                              ctx->packet + udp_payload_offset,
                                                              ctx->packet_len - udp_payload_offset,
                                                              qtype1,
                                                              qtype2);
                    if (match_rst == error_program) return EXCEPTION;
                    if (match_rst == error_packet) {
                        counter[-5]++; // increment error dns packet counter
                        return (imm & 2) ? PASS : DROP;  // imm & 2 detects SAFE opcodes
                    }
                    while (ctx->pc + 1 < ctx->program_len &&
                           (ctx->program[ctx->pc] || ctx->program[ctx->pc + 1])) {
                        ctx->pc++;
                    }
                    ctx->pc += 2;  // skip the final double 0 needle end
                    if (ctx->pc > ctx->program_len) return EXCEPTION;
                    // relies on reg_num in {0,1} and match_rst being {false=0, true=1}
                    if (!(reg_num ^ (u32)match_rst)) ctx->pc += jump_offs;
                }
                break;
              }
              case EWRITE1_EXT_OPCODE:
              case EWRITE2_EXT_OPCODE:
              case EWRITE4_EXT_OPCODE: {
                const u32 write_len = 1 << (imm - EWRITE1_EXT_OPCODE);
                ASSERT_RETURN(ctx->tx_buf);
                ASSERT_IN_OUTPUT_BOUNDS(ctx->mem.named.tx_buf_offset, write_len);
                for (u32 i = 0; i < write_len; ++i) {
                    ctx->tx_buf[ctx->mem.named.tx_buf_offset++] =
                        (u8)(REG >> (write_len - 1 - i) * 8);
                }
                break;
              }
              case JONEOF_EXT_OPCODE: {
                u32 jump_offs = decode_imm(ctx, imm_len); // 2nd imm, at worst 8 B past prog_len
                u8 imm3 = DECODE_U8();  // 3rd imm, at worst 9 bytes past prog_len
                bool jmp = imm3 & 1;  // =0 jmp on match, =1 jmp on no match
                u8 len = ((imm3 >> 1) & 3) + 1;  // size [1..4] in bytes of an element
                u8 cnt = (imm3 >> 3) + 2;  // number [2..33] of elements in set
                if (ctx->pc + cnt * len > ctx->program_len) return EXCEPTION;
                // cnt underflow on final iteration not an issue as not used after loop.
                // Note: elements in imm4 must be strictly unique because matching toggles
                // jmp ^= true without early break to ensure pc advances past all immediates.
                while (cnt--) {
                    u32 v = 0;
                    for (int i = 0; i < len; ++i) v = (v << 8) | DECODE_U8();
                    if (REG == v) jmp ^= true;
                }
                if (jmp) ctx->pc += jump_offs;
                break;
              }
              case EXCEPTIONBUFFER_EXT_OPCODE: {
                ctx->except_buf_sz = decode_be16(ctx);
                break;
              }
              case SETTIMER_EXT_OPCODE: {
                if (reg_num) {
                    // R=1: cleartimer (cancel this interface's pending timer).
                    state->timer_set = false;
                    break;
                }

                const u32 delay = ctx->R[0];
                const u32 precision = ctx->R[1];
                // 1 s floor ensures apf_process_timer_event() loops end.
                // 1 day delay + 6 h precision <= 30 h, within before()'s ~1.51 day range.
                const u32 min_delay = APF_TICKS_PER_SECOND;
                const u32 max_delay = APF_TICKS_PER_DAY;
                const u32 max_precision = 6u * APF_TICKS_PER_HOUR;
                if (delay < min_delay || delay > max_delay) return EXCEPTION;
                if (precision > max_precision) return EXCEPTION;

                const u32 new_abs = apf_get_time_in_ticks() + delay;
                if (!state->timer_set) {
                    state->next_timer_abs = new_abs;
                    state->timer_precision = precision;
                    state->timer_set = true;
                } else {
                    // Pull in start and deadline if the new window is earlier
                    // (same rule as apf_recalculate_global_timer()).
                    const u32 new_end = new_abs + precision;
                    u32 abs = state->next_timer_abs;
                    u32 end = abs + state->timer_precision;
                    if (before(new_abs, abs)) abs = new_abs;
                    if (before(new_end, end)) end = new_end;
                    state->next_timer_abs = abs;
                    state->timer_precision = end - abs;
                }
                break;
              }
              case JTLVMATCH_EXT_OPCODE: {  // 61
                const u32 jump_offs = decode_imm(ctx, imm_len);  // at worst 8 B past prog_len
                const u8 config = DECODE_U8();                   // at worst 9 B past prog_len
                const u8 target_type = DECODE_U8();              // at worst 10 B past prog_len
                if (ctx->pc > ctx->program_len) return EXCEPTION;
                // Helper reads R0/R1 by value and writes outputs only on match.
                const match_result_type rst = apf_internal_find_tlv(
                        ctx->packet, ctx->packet_len, ctx->R[0], ctx->R[1], config, target_type,
                        &ctx->R[0], &ctx->R[1]);
                if (rst == error_program) return EXCEPTION;
                if ((rst == match) == reg_num) ctx->pc += jump_offs;
                break;
              }
              default:  // Unknown extended opcode
                return EXCEPTION;  // Bail out
            }
            break;
          case LDDW_OPCODE:
          case STDW_OPCODE:
            if (ctx->v6) {
                if (!imm) return EXCEPTION;
                if (imm > 0xFFFF) return EXCEPTION;
                if (imm * 4 > ctx->ram_len) return EXCEPTION;
                if (opcode == LDDW_OPCODE) {
                    REG = counter[-(s32)imm];
                } else {
                    counter[-(s32)imm] = REG;
                }
            } else {
                u32 size = 4;
                u32 offs = OTHER_REG + (u32)signed_imm;
                // Negative offsets wrap around the end of the address space.
                // This allows us to efficiently access the end of the
                // address space with one-byte immediates without using %=.
                if (offs & 0x80000000) offs += ctx->ram_len;  // unsigned overflow intended
                ASSERT_IN_DATA_BOUNDS(offs, size);
                if (opcode == LDDW_OPCODE) {
                    u32 val = 0;
                    // size underflow on final iteration not an issue as not used after loop.
                    while (size--) val = (val << 8) | ctx->program[offs++];
                    REG = val;
                } else {
                    u32 val = REG;
                    // size underflow on final iteration not an issue as not used after loop.
                    while (size--) {
                        ctx->program[offs++] = (val >> 24);
                        val <<= 8;
                    }
                }
            }
            break;
          case WRITE_OPCODE: {
            ASSERT_RETURN(ctx->tx_buf);
            ASSERT_RETURN(len_field);
            const u32 write_len = 1 << (len_field - 1);
            ASSERT_IN_OUTPUT_BOUNDS(ctx->mem.named.tx_buf_offset, write_len);
            for (u32 i = 0; i < write_len; ++i) {
                ctx->tx_buf[ctx->mem.named.tx_buf_offset++] =
                    (u8)(imm >> (write_len - 1 - i) * 8);
            }
            break;
          }
          case ALLOC_XMIT_OPCODE:
            if (reg_num) goto do_allocate; else goto do_transmit;
            break;
          case JMBIT_OPCODE:
          case JMEM_OPCODE: {
            const u8 ctrl = DECODE_U8();  // at worst 5 bytes past prog_len
            const bool is_bit = (opcode == JMBIT_OPCODE);
            u32 v = ctx->mem.slot[ctrl >> (is_bit ? 5 : 4)];
            u32 y, op;
            bool cond;
            if (is_bit) {
                y = 1u << (ctrl & 31);
                op = APF_JMEM_ANY;
            } else {
                const u32 vlf = ctrl & 3u;
                op = (ctrl >> 2) & 3u;
                // 0 -> R0, 1 -> u8, 2 -> be16, 3 -> be32 (at worst 9 bytes past prog_len)
                if (vlf) {
                    y = decode_imm(ctx, ((vlf + 1u) >> 2) + vlf);
                } else {
                    y = ctx->R[0];
                    if (op == APF_JMEM_LT_ALL) {
                        u32 t = v;
                        v = y;
                        y = t;
                        op = APF_JMEM_GT;
                    }
                }
            }
            if (ctx->pc > ctx->program_len) return EXCEPTION;
            if (op >= APF_JMEM_ANY) v &= y;
            cond = op == APF_JMEM_GT  ? (v > y)
                 : op == APF_JMEM_ANY ? (v != 0)
                                      : (v == y);
            if (cond == (reg_num != 0)) ctx->pc += imm;
            break;
          }
          default:  // Unknown opcode
            return EXCEPTION;  // Bail out
        }
      }
    // instructions_remaining underflow on final iteration not an issue as not used after loop.
    } while (instructions_remaining--);
    return EXCEPTION;
}

// Runs the program of 'state' over 'packet' (NULL and length 0 for timer runs).
static int apf_run_program(struct apf_state *state, const u8 *const packet, const u32 packet_len,
                           const u32 internal_state) {
    // Due to direct 32-bit read/write access to counters at end of ram
    // APFv6 interpreter requires program & ram_len to be 4 byte aligned.
    if (3 & (uintptr_t)state->ram) return EXCEPTION;
    if (3 & state->ram_size) return EXCEPTION;
    if (state->ram_size < 1024) return EXCEPTION; // due to JBSPTR

    // We rely on ram_len + 65536 not overflowing, so require ram_len < 2GiB
    // Similarly LDDW/STDW have special meaning for negative ram offsets.
    // We also don't want garbage like program_len == 0xFFFFFFFF
    if ((state->program_len | state->ram_size) >> 31) return EXCEPTION;

    // Read the clock once, so slots #6 and #9 agree.
    const u32 now = apf_get_time_in_ticks();
    const u32 filter_age_16384ths = now - state->program_install_time;

    apf_context apf_ctx = {
        .ptr_size = (u8)sizeof(void*),
        .caller_ctx = state->ctx,
        .program = state->ram,
        .program_len = state->program_len,
        .ram_len = state->ram_size,
        .packet = packet,
        .packet_len = packet_len,
        .mem.named = {
            .current_time_16384ths = now,
            .internal_state = internal_state,
            .apf_version = APF_VERSION,
            .filter_age_16384ths = filter_age_16384ths,
            .program_size = state->program_len,
            .ram_len = state->ram_size,
            .packet_size = packet_len,
            .filter_age = filter_age_16384ths >> 14,
        }
    };

    const bool orig_timer_set = state->timer_set;
    const u32 orig_next_timer_abs = state->next_timer_abs;
    const u32 orig_timer_precision = state->timer_precision;

    int ret = do_apf_run(&apf_ctx, state);
    if (apf_ctx.tx_buf) do_discard_buffer(&apf_ctx);
    // Convert any exceptions internal to the program to just normal 'PASS'
    if (ret >= EXCEPTION) {
        u16 buf_size = apf_ctx.except_buf_sz;
        // Timer runs (NULL packet) do not write the exception dump, so that it keeps the dump
        // of the last real packet:
        // - Installing a program fires its timer, so every install causes one timer run.
        // - Programs that do not check APF_INTERNAL_STATE_TIMER (eg. all programs before
        //   APFv8) read the packet first, so that run aborts at its first packet load.
        // - Writing the dump there would replace the real packet's dump on every install.
        // - Programs cannot be trusted to check the bit: NetworkStack and the firmware update
        //   separately, so a new interpreter can still run programs from an old NetworkStack.
        if (packet && buf_size >= sizeof(apf_ctx)
                && apf_ctx.program_len + buf_size <= apf_ctx.ram_len) {
            u8* buf = apf_ctx.program + apf_ctx.program_len;
            memcpy(buf, &apf_ctx, sizeof(apf_ctx));
            buf_size -= sizeof(apf_ctx);
            buf += sizeof(apf_ctx);
            if (buf_size > apf_ctx.packet_len) buf_size = apf_ctx.packet_len;
            if (buf_size) memcpy(buf, apf_ctx.packet, buf_size);
        }
        ret = PASS;
    }
    // Timer runs recalculate at the end of apf_process_timer_event(); packet runs
    // must recalculate here if settimer/cleartimer changed this interface's timer.
    if (packet && (state->timer_set != orig_timer_set ||
                   (state->timer_set && (state->next_timer_abs != orig_next_timer_abs ||
                                         state->timer_precision != orig_timer_precision)))) {
        apf_recalculate_global_timer(false);
    }
    return ret;
}

int apf_run_packet(struct apf_state *state, const u8 *const packet, const u32 packet_len) {
    if (!state) return EXCEPTION;

    // Any valid ethernet packet should be at least ETH_HLEN long...
    if (!packet) return EXCEPTION;
    if (packet_len < ETH_HLEN) return EXCEPTION;

    return apf_run_program(state, packet, packet_len,
                           state->suspended ? APF_INTERNAL_STATE_SUSPENDED : 0);
}
FOR_KERNEL(apf_run_packet)

int apf_run_full_data_packet(struct apf_state *state, const u8 *const packet,
                             const u32 packet_len) {
    return apf_run_packet(state, packet, packet_len);
}
FOR_KERNEL(apf_run_full_data_packet)

int apf_run_mgmt(struct apf_state *state, const u8 *const frame, const u32 frame_len,
                 const u32 freq_mhz, const s8 rssi_dbm) {
    // TODO: implement
    (void)state;
    (void)frame;
    (void)frame_len;
    (void)freq_mhz;
    (void)rssi_dbm;
    return PASS;
}
FOR_KERNEL(apf_run_mgmt)

int apf_run_dw(struct apf_state *state, const u32 freq_mhz) {
    // TODO: implement
    (void)state;
    (void)freq_mhz;
    return 0;
}
FOR_KERNEL(apf_run_dw)
