#include "checksum.h"

#include <arpa/inet.h>
#include <netinet/in.h>

static uint64_t sum_bytes_be(const uint8_t *data, size_t len) {
    uint64_t sum = 0;
    size_t i = 0;

    while (i + 1 < len) {
        uint16_t word = (uint16_t)(((uint16_t)data[i] << 8) | data[i + 1]);
        sum += word;
        i += 2;
    }

    if (i < len) {
        sum += (uint16_t)((uint16_t)data[i] << 8);
    }

    return sum;
}

static uint16_t fold_checksum(uint64_t sum) {
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return htons((uint16_t)(~sum & 0xFFFFU));
}

uint16_t checksum_ip4_header(const uint8_t *ip_hdr, size_t ihl) {
    if (ip_hdr == NULL || ihl < 20) {
        return 0;
    }

    uint64_t sum = sum_bytes_be(ip_hdr, 10);
    sum += sum_bytes_be(ip_hdr + 12, ihl - 12);

    return fold_checksum(sum);
}

uint16_t checksum_tcp_ip4(const uint8_t *ip_hdr, const uint8_t *tcp_seg, size_t tcp_len) {
    if (ip_hdr == NULL || tcp_seg == NULL || tcp_len < 20) {
        return 0;
    }

    uint64_t sum = 0;

    sum += sum_bytes_be(ip_hdr + 12, 8);
    sum += (uint16_t)IPPROTO_TCP;
    sum += (uint16_t)tcp_len;

    sum += sum_bytes_be(tcp_seg, 16);
    sum += sum_bytes_be(tcp_seg + 18, tcp_len - 18);

    return fold_checksum(sum);
}

uint16_t checksum_tcp_ip6(const uint8_t *ip6_hdr, const uint8_t *tcp_seg, size_t tcp_len) {
    if (ip6_hdr == NULL || tcp_seg == NULL || tcp_len < 20) {
        return 0;
    }

    uint64_t sum = 0;

    sum += sum_bytes_be(ip6_hdr + 8, 32);
    sum += (uint16_t)((tcp_len >> 16) & 0xFFFFU);
    sum += (uint16_t)(tcp_len & 0xFFFFU);
    sum += (uint16_t)IPPROTO_TCP;

    sum += sum_bytes_be(tcp_seg, 16);
    sum += sum_bytes_be(tcp_seg + 18, tcp_len - 18);

    return fold_checksum(sum);
}

uint16_t checksum_corrupt(uint16_t valid_csum) {
    uint16_t host = ntohs(valid_csum);
    host ^= 0x5A5AU;
    return htons(host);
}
