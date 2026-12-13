#!/usr/bin/env python3
#
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import contextlib
import io
import sys
import unittest
from unittest import mock

import apf_counter_decoder


class ApfCounterDecoderTest(unittest.TestCase):

  def test_decode_big_endian_truncated_buffer_no_wraparound(self):
    # Counter slots from end: -4 = ENDIANNESS (0x12345678 BE), -8 = TOTAL_PACKETS (5)
    data = bytes.fromhex("0000000512345678")
    self.assertEqual(
        apf_counter_decoder.decode_counters(data),
        [("ENDIANNESS", 0x12345678), ("TOTAL_PACKETS", 5)],
    )

  def test_decode_little_endian_counter(self):
    # Matches ApfGeneratorTest#testGetCounterValue vector:
    # -4 = ENDIANNESS (0x78563412 LE), -8 = TOTAL_PACKETS (0xff = 255 LE)
    data = bytes.fromhex("ff00000078563412")
    self.assertEqual(
        apf_counter_decoder.decode_counters(data),
        [("ENDIANNESS", 0x12345678), ("TOTAL_PACKETS", 255)],
    )

  def test_decode_little_endian_multibyte_counter(self):
    data = bytes.fromhex("0403020178563412")
    self.assertEqual(
        apf_counter_decoder.decode_counters(data),
        [("ENDIANNESS", 0x12345678), ("TOTAL_PACKETS", 0x01020304)],
    )

  def test_decode_zero_endianness_defaults_to_big_endian(self):
    data = bytes.fromhex("0000000700000000")
    self.assertEqual(
        apf_counter_decoder.decode_counters(data),
        [("TOTAL_PACKETS", 7)],
    )

  def test_decode_short_buffer_returns_empty(self):
    self.assertEqual(apf_counter_decoder.decode_counters(b""), [])
    self.assertEqual(apf_counter_decoder.decode_counters(b"\x01\x02\x03"), [])

  def test_decode_unaligned_length_ignores_leading_bytes(self):
    data = bytes.fromhex("aabb" + "0000000512345678")
    self.assertEqual(
        apf_counter_decoder.decode_counters(data),
        [("ENDIANNESS", 0x12345678), ("TOTAL_PACKETS", 5)],
    )

  def test_decode_unknown_endianness_warns_and_defaults_to_big_endian(self):
    data = bytes.fromhex("00000003deadbeef")
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
      res = apf_counter_decoder.decode_counters(data)
    self.assertIn("Unknown endianness: 0xdeadbeef", stderr.getvalue())
    self.assertEqual(
        res,
        [("ENDIANNESS", 0xDEADBEEF), ("TOTAL_PACKETS", 3)],
    )

  def test_decode_full_table_bounds(self):
    # Slot N (1-based) maps to Counter[N] at offset -4 * N.
    total_slots = len(apf_counter_decoder.Counter) - 1
    buf = bytearray(total_slots * 4)
    # ENDIANNESS (slot 1) = BE 0x12345678
    buf[-4:] = (0x12345678).to_bytes(4, "big")
    # PASSED_RA (last slot) = 42
    buf[:4] = (42).to_bytes(4, "big")
    self.assertEqual(
        apf_counter_decoder.decode_counters(bytes(buf)),
        [("ENDIANNESS", 0x12345678), ("PASSED_RA", 42)],
    )

  def test_decode_oversized_buffer_ignores_prefix_bytecode(self):
    total_slots = len(apf_counter_decoder.Counter) - 1
    # Non-zero leading bytecode bytes before the counter region must be ignored.
    prefix = b"\xff\xfe\xfd\xfc" * 4
    buf = bytearray(prefix + b"\x00" * (total_slots * 4))
    buf[-4:] = (0x12345678).to_bytes(4, "big")
    buf[-8:-4] = (9).to_bytes(4, "big")
    buf[len(prefix) : len(prefix) + 4] = (42).to_bytes(4, "big")
    self.assertEqual(
        apf_counter_decoder.decode_counters(bytes(buf)),
        [("ENDIANNESS", 0x12345678), ("TOTAL_PACKETS", 9), ("PASSED_RA", 42)],
    )

  def test_main_prints_decoded_counters(self):
    stdout = io.StringIO()
    with mock.patch.object(sys, "argv", ["apf_counter_decoder.py", "0403020178563412"]):
      with contextlib.redirect_stdout(stdout):
        apf_counter_decoder.main()
    self.assertEqual(
        stdout.getvalue(),
        "ENDIANNESS : 305419896\nTOTAL_PACKETS : 16909060\n",
    )


if __name__ == "__main__":
  unittest.main()
