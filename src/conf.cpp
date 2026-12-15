/*
 * Copyright 2020 nPrint
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at https://www.apache.org/licenses/LICENSE-2.0
 */
#include "conf.hpp"

Config::Config() {
    this->radiotap = 0;
    this->wlan = 1;
    this->eth = 1;
    this->ipv4 = 1;
    this->ipv6 = 1;
    this->tcp = 1;
    this->udp = 1;
    this->icmp = 1;
    this->iec104 = 1;
    this->c37118 = 1;
    this->payload = 250;
    this->fill_with = -1;
    this->num_packets = 0;
    this->absolute_timestamps = 0;
    this->relative_timestamps = 0;
    this->pcap = 0;
    this->csv = 0;
    this->stats = 0;
    this->nprint = 0;
    this->verbose = 0;
    this->live_capture = 0;
    this->output_index = 0;
    this->regex = NULL;
    this->infile = NULL;
    this->filter = NULL;
    this->ip_file = NULL;
    this->outfile = NULL;
    this->device = NULL;
}
