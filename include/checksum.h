#ifndef GGDPI_CHECKSUM_H
#define GGDPI_CHECKSUM_H

#include <stddef.h>
#include <stdint.h>

uint16_t checksum_ip4_header(const uint8_t *ip_hdr, size_t ihl);
uint16_t checksum_tcp_ip4(const uint8_t *ip_hdr, const uint8_t *tcp_seg, size_t tcp_len);
uint16_t checksum_tcp_ip6(const uint8_t *ip6_hdr, const uint8_t *tcp_seg, size_t tcp_len);
uint16_t checksum_corrupt(uint16_t valid_csum);

#endif /* GGDPI_CHECKSUM_H */
