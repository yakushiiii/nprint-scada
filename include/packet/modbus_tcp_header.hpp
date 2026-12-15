#ifndef MODBUS_TCP_HEADER
#define MODBUS_TCP_HEADER

#include "packet_header.hpp"

#define SIZE_MODBUS_TCP_HEADER_BITSTRING 12

class ModbusTCPHeader : public PacketHeader {
  public:
    /* Required Functions */
    void *get_raw();
    void set_raw(void *raw);
    void print_header(FILE *out);
    uint32_t get_header_len();
    uint32_t get_bytes_represented();
    void get_bitstring(std::vector<int8_t> &to_fill, int8_t fill_with);
    void get_bitstring_header(std::vector<std::string> &to_fill);
    
    /* Header Specific */
    void set_info(uint32_t modbus_tcp_bytes);

  private:
    uint8_t *raw = NULL;
    uint32_t modbus_tcp_bytes = 0;
};

#endif