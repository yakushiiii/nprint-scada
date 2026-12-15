#include "modbus_tcp_header.hpp"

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

    //change
    if (!(raw[2] & 0x01) && modbus_tcp_bytes >= 9) {
        fprintf(out, "IEC104 header: length: %u, ctrl1: %u, typeID: %u, COT: %u\n",
        raw[1], raw[2], raw[6], raw[8]);
    } else {
        fprintf(out, "IEC104 header: length: %u, ctrl1: %u\n",
           raw[1], raw[2]);
    }

}

uint32_t ModbusTCPHeader::get_header_len() {
    if (raw == NULL){
        return 0;
    }
    return raw[1] + 2; // because the length is explicitly stated in iec104 as the second byte, then add 2 for the inital byte that marks the packet as iec104 and the length byte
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
    } else if (!(raw[2] & 0x01) && modbus_tcp_bytes >= 15){ //change
        make_bitstring(SIZE_MODBUS_TCP_HEADER_BITSTRING, raw, to_fill, fill_with);
    } else{
        make_bitstring(6, raw, to_fill, fill_with);
        make_bitstring(9, NULL, to_fill, fill_with);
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
