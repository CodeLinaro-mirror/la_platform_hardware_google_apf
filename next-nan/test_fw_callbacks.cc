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

// Firmware callbacks that the next-nan interpreter (libapf_nan) calls in host tests.

#include <stdint.h>
#include <stdlib.h>

#include "apf_interpreter.h"

extern "C" {
void apf_global_lock(void) {}
void apf_global_unlock(void) {}
uint32_t apf_get_time_in_ticks(void) { return 0; }
void apf_set_timer(uint32_t, uint32_t) {}
void* apf_allocate_state(struct apf_fw_ctx*, uint32_t size) { return malloc(size); }
void apf_free_state(struct apf_fw_ctx*, void* ptr, uint32_t) { free(ptr); }
uint8_t* apf_allocate_tx_buffer(struct apf_fw_ctx*, uint32_t) { return nullptr; }
int apf_transmit_tx_buffer(struct apf_fw_ctx*, uint8_t*, uint32_t, uint8_t, apf_transmit_type) {
    return -1;
}
uint8_t* apf_allocate_rx_buffer(struct apf_fw_ctx*, uint32_t) { return nullptr; }
int apf_transmit_rx_buffer(struct apf_fw_ctx*, uint8_t*, uint32_t, uint8_t) { return -1; }
}  // extern "C"
