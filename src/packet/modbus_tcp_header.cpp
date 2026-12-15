#include "modbus_tcp_header.hpp"
#include <algorithm>

/*WORK IN PROGRESS -SOFIA */

/* Required Functions */
void *ModbusTCPHeader::get_raw() {
    return (void *)raw;
}

void ModbusTCPHeader::set_raw(void *raw) {
    this->raw = (uint8_t *)raw;
}

void ModbusTCPHeader::print_header(FILE *out) {
    if (raw == NULL) {
        fprintf(out, "ModbusTCPHeader:: raw data not set\n");
        return;
    } 

    uint16_t trans_id = (raw[0] << 8) | raw[1];
    uint16_t protocol_id = (raw[2] << 8) | raw[3];
    uint16_t length = (raw[4] << 8) | raw[5];
    uint8_t unit_id = raw[6];
    uint8_t func_code = raw[7];
    fprintf(out, "Modbus TCP header: transID: %u, protocolID: %u, length: %u, unitID: %u, exception: %u, func code: %u\n",
        trans_id, protocol_id, length, unit_id, (func_code >> 7), func_code);
}

uint32_t ModbusTCPHeader::get_header_len() {
    if (raw == NULL){
        return 0;
    }
    return (((uint32_t)raw[4] << 8) | raw[5]) + 6;
}

uint32_t ModbusTCPHeader::get_bytes_represented() {
    if (raw == NULL) return 0;
    uint32_t adu_len = (((uint32_t)raw[4] << 8) | raw[5]) + 6;
    return std::min({modbus_tcp_bytes, adu_len,
                     (uint32_t)SIZE_MODBUS_TCP_HEADER_BITSTRING});
}

void ModbusTCPHeader::get_bitstring(std::vector<int8_t> &to_fill, int8_t fill_with) {
    if (raw == NULL){
        make_bitstring(SIZE_MODBUS_TCP_HEADER_BITSTRING, NULL, to_fill, fill_with);
    } else{
        uint32_t n = get_bytes_represented();
        make_bitstring(n, raw, to_fill, fill_with);
        make_bitstring(SIZE_MODBUS_TCP_HEADER_BITSTRING - n, NULL, to_fill, fill_with);

    }
}

void ModbusTCPHeader::get_bitstring_header(std::vector<std::string> &to_fill) {
    std::vector<std::tuple<std::string, uint32_t>> v;
    v.push_back(std::make_tuple("modbus_tcp_trans_id", 16));
    v.push_back(std::make_tuple("modbus_tcp_proto_id", 16));
    v.push_back(std::make_tuple("modbus_tcp_length", 16));
    v.push_back(std::make_tuple("modbus_tcp_unit_id", 8));
    v.push_back(std::make_tuple("modbus_tcp_exception", 1));
    v.push_back(std::make_tuple("modbus_tcp_func_code", 7));

    //data
    v.push_back(std::make_tuple("modbus_tcp_data_0", 16));
    v.push_back(std::make_tuple("modbus_tcp_data_1", 16));

    PacketHeader::make_bitstring_header(v, to_fill);
}

void ModbusTCPHeader::set_info(uint32_t modbus_tcp_bytes) {
    this->modbus_tcp_bytes = modbus_tcp_bytes;
}
