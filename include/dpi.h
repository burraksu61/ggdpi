#ifndef GGDPI_DPI_H
#define GGDPI_DPI_H

#include "config.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GGDPI_MAX_PACKET_SIZE 65535

struct parsed_tcp_pkt {
    uint8_t  ip_version;
    size_t   ip_hdr_len;
    size_t   tcp_hdr_len;
    size_t   payload_offset;
    size_t   payload_len;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t tcp_seq;
    uint8_t  tcp_flags;
};

struct dpi_stats {
    uint64_t packets_seen;
    uint64_t tls_client_hellos;
    uint64_t http_requests;
    uint64_t fake_packets_sent;
    uint64_t split_packets_sent;
    uint64_t http_mangled;
    uint64_t inject_errors;
};

enum dpi_action {
    DPI_ACTION_ACCEPT = 0,
    DPI_ACTION_ACCEPT_MODIFIED,
    DPI_ACTION_DROP
};

typedef int (*dpi_inject_fn)(void *ctx, const uint8_t *pkt, size_t len);

int  dpi_parse_tcp_packet(const uint8_t *pkt, size_t len, struct parsed_tcp_pkt *out);
bool dpi_is_tls_client_hello(const uint8_t *payload, size_t len);
bool dpi_find_tls_sni(const uint8_t *payload, size_t len,
                      size_t *sni_offset, size_t *sni_len);

bool dpi_is_http_request(const uint8_t *payload, size_t len);
bool dpi_find_http_host(const uint8_t *payload, size_t len,
                        size_t *hdr_offset, size_t *val_offset, size_t *val_len);

bool dpi_mangle_http_host(uint8_t *payload, size_t len,
                          bool host_case, bool host_space, bool host_rmspace);

size_t dpi_build_fake_tls_client_hello(uint8_t *buf, size_t buf_cap, const char *sni);
size_t dpi_build_fake_http_request(uint8_t *buf, size_t buf_cap, const char *host);

int dpi_build_tcp_packet(const uint8_t *orig_pkt, size_t orig_len,
                         const struct parsed_tcp_pkt *info,
                         const uint8_t *new_payload, size_t new_payload_len,
                         uint32_t seq_delta, uint16_t ip_id_delta,
                         uint8_t override_ttl, bool clear_psh,
                         bool wrong_checksum,
                         uint8_t *out_buf, size_t out_cap, size_t *out_len);

enum dpi_action dpi_process_packet(const struct ggdpi_config *cfg,
                                   struct dpi_stats *stats,
                                   const uint8_t *pkt, size_t pkt_len,
                                   uint8_t *mod_buf, size_t mod_cap,
                                   size_t *mod_len,
                                   dpi_inject_fn inject_fn, void *inject_ctx);

#endif /* GGDPI_DPI_H */
