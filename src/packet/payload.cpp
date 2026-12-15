/*
 * Copyright 2020 nPrint
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at https://www.apache.org/licenses/LICENSE-2.0
 */

#include "payload.hpp"

void *Payload::get_raw() {
    return raw;
}

void Payload::set_raw(void *raw) {
    this->raw = raw;
}

void Payload::print_header(FILE *out) {
    fprintf(out, "Payload: length: %d\n", n_bytes);
}
uint32_t Payload::get_header_len() {
    return n_bytes;
}

void Payload::get_bitstring(std::vector<int8_t> &to_fill, int8_t fill_with) {
        get_bitstring(to_fill, fill_with, 0);
}

void Payload::get_bitstring(std::vector<int8_t> &to_fill, int8_t fill_with,
                            uint32_t skip) {
    if (skip > n_bytes) skip = n_bytes;
    uint8_t *start = (uint8_t *)raw + skip;
    uint32_t remaining = n_bytes - skip;
    int32_t zero_byte_width = max_payload_len - remaining;

    if (remaining == 0) {
        make_bitstring(max_payload_len, NULL, to_fill, fill_with);
    } else if (zero_byte_width > 0) {
        make_bitstring(remaining, start, to_fill, fill_with);
        make_bitstring(zero_byte_width, NULL, to_fill, fill_with);
    } else {
        make_bitstring(max_payload_len, start, to_fill, fill_with);
    }
}

void Payload::get_bitstring_header(std::vector<std::string> &to_fill) {
    std::vector<std::tuple<std::string, uint32_t>> v;

    if (max_payload_len == 0)
        return;

    v.push_back(std::make_tuple("payload_bit", max_payload_len * 8));
    PacketHeader::make_bitstring_header(v, to_fill);
}

/* Specific to Payload */

void Payload::set_info(uint32_t n_bytes, uint32_t max_payload_len) {
    this->n_bytes = n_bytes;
    this->max_payload_len = max_payload_len;
}
