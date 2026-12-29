#include "dpi.h"
#include "checksum.h"
#include "log.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

int dpi_parse_tcp_packet(const uint8_t *pkt, size_t len, struct parsed_tcp_pkt *out) {
    if (pkt == NULL || out == NULL || len < 20) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    uint8_t version = (uint8_t)(pkt[0] >> 4);
    size_t ip_hdr_len = 0;
    size_t effective_len = 0;

    if (version == 4) {
        size_t ihl = (size_t)(pkt[0] & 0x0FU) * 4U;
        if (ihl < 20 || ihl > len) {
            return -1;
        }
        uint16_t tot_len = read_be16(pkt + 2);
        if (tot_len < ihl || tot_len > len) {
            return -1;
        }
        if (pkt[9] != IPPROTO_TCP) {
            return -1;
        }
        uint16_t frag_off = (uint16_t)(read_be16(pkt + 6) & 0x1FFFU);
        if (frag_off != 0) {
            return -1;
        }
        ip_hdr_len = ihl;
        effective_len = tot_len;
    } else if (version == 6) {
        if (len < 40) {
            return -1;
        }
        uint16_t v6_plen = read_be16(pkt + 4);
        effective_len = 40U + (size_t)v6_plen;
        if (effective_len > len) {
            return -1;
        }

        uint8_t next_hdr = pkt[6];
        size_t off = 40;

        for (int depth = 0; depth < 8; depth++) {
            if (next_hdr == IPPROTO_TCP) {
                break;
            }
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                if (off + 2 > effective_len) {
                    return -1;
                }
                size_t ext_len = ((size_t)pkt[off + 1] + 1U) * 8U;
                if (off + ext_len > effective_len) {
                    return -1;
                }
                next_hdr = pkt[off];
                off += ext_len;
            } else if (next_hdr == 44) {
                if (off + 8 > effective_len) {
                    return -1;
                }
                uint16_t frag_field = read_be16(pkt + off + 2);
                if ((frag_field >> 3) != 0) {
                    return -1;
                }
                next_hdr = pkt[off];
                off += 8;
            } else {
                return -1;
            }
        }

        if (next_hdr != IPPROTO_TCP) {
            return -1;
        }
        ip_hdr_len = off;
    } else {
        return -1;
    }

    if (ip_hdr_len + 20 > effective_len) {
        return -1;
    }

    const uint8_t *tcp = pkt + ip_hdr_len;
    size_t tcp_hdr_len = (size_t)((tcp[12] >> 4) & 0x0FU) * 4U;
    if (tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len > effective_len) {
        return -1;
    }

    out->ip_version = version;
    out->ip_hdr_len = ip_hdr_len;
    out->tcp_hdr_len = tcp_hdr_len;
    out->payload_offset = ip_hdr_len + tcp_hdr_len;
    out->payload_len = effective_len - out->payload_offset;
    out->src_port = read_be16(tcp);
    out->dst_port = read_be16(tcp + 2);
    out->tcp_seq = read_be32(tcp + 4);
    out->tcp_flags = tcp[13];

    return 0;
}

bool dpi_is_tls_client_hello(const uint8_t *payload, size_t len) {
    if (payload == NULL || len < 6) {
        return false;
    }

    if (payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04) {
        return false;
    }

    uint16_t rec_len = read_be16(payload + 3);
    if (rec_len == 0) {
        return false;
    }

    return payload[5] == 0x01;
}

bool dpi_find_tls_sni(const uint8_t *payload, size_t len,
                      size_t *sni_offset, size_t *sni_len) {
    if (!dpi_is_tls_client_hello(payload, len) || len < 43) {
        return false;
    }

    size_t off = 43;

    if (off + 1 > len) {
        return false;
    }
    size_t sid_len = payload[off];
    off += 1;
    if (off + sid_len > len) {
        return false;
    }
    off += sid_len;

    if (off + 2 > len) {
        return false;
    }
    size_t cs_len = read_be16(payload + off);
    off += 2;
    if (off + cs_len > len) {
        return false;
    }
    off += cs_len;

    if (off + 1 > len) {
        return false;
    }
    size_t cm_len = payload[off];
    off += 1;
    if (off + cm_len > len) {
        return false;
    }
    off += cm_len;

    if (off + 2 > len) {
        return false;
    }
    size_t ext_total = read_be16(payload + off);
    off += 2;

    size_t ext_end = off + ext_total;
    if (ext_end > len) {
        ext_end = len;
    }

    while (off + 4 <= ext_end) {
        uint16_t ext_type = read_be16(payload + off);
        uint16_t ext_len = read_be16(payload + off + 2);
        off += 4;

        if (off + ext_len > ext_end) {
            break;
        }

        if (ext_type == 0x0000 && ext_len >= 5) {
            uint16_t list_len = read_be16(payload + off);
            size_t list_pos = off + 2;
            size_t list_end = list_pos + list_len;
            if (list_end > off + ext_len) {
                list_end = off + ext_len;
            }

            while (list_pos + 3 <= list_end) {
                uint8_t name_type = payload[list_pos];
                uint16_t name_len = read_be16(payload + list_pos + 1);
                list_pos += 3;

                if (list_pos + name_len > list_end) {
                    break;
                }

                if (name_type == 0x00 && name_len > 0) {
                    if (sni_offset != NULL) {
                        *sni_offset = list_pos;
                    }
                    if (sni_len != NULL) {
                        *sni_len = name_len;
                    }
                    return true;
                }
                list_pos += name_len;
            }
        }

        off += ext_len;
    }

    return false;
}

bool dpi_is_http_request(const uint8_t *payload, size_t len) {
    if (payload == NULL || len < 16) {
        return false;
    }

    static const char *const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
        "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };

    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t mlen = strlen(methods[i]);
        if (len >= mlen && memcmp(payload, methods[i], mlen) == 0) {
            return true;
        }
    }

    return false;
}

static bool ascii_ieq(const uint8_t *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static size_t find_http_headers_end(const uint8_t *payload, size_t len) {
    for (size_t i = 0; i + 3 < len; i++) {
        if (payload[i] == '\r' && payload[i + 1] == '\n' &&
            payload[i + 2] == '\r' && payload[i + 3] == '\n') {
            return i + 2;
        }
    }
    return len;
}

bool dpi_find_http_host(const uint8_t *payload, size_t len,
                        size_t *hdr_offset, size_t *val_offset, size_t *val_len) {
    if (payload == NULL || len < 12) {
        return false;
    }

    size_t headers_end = find_http_headers_end(payload, len);
    size_t pos = 0;

    while (pos + 1 < headers_end) {
        if (payload[pos] == '\r' && payload[pos + 1] == '\n') {
            pos += 2;
            break;
        }
        pos++;
    }

    while (pos < headers_end) {
        size_t line_start = pos;
        size_t line_end = pos;
        while (line_end + 1 < headers_end &&
               !(payload[line_end] == '\r' && payload[line_end + 1] == '\n')) {
            line_end++;
        }
        if (line_end + 1 >= headers_end) {
            line_end = headers_end;
        }

        if (line_end - line_start >= 5 && ascii_ieq(payload + line_start, "host:", 5)) {
            size_t vstart = line_start + 5;
            while (vstart < line_end &&
                   (payload[vstart] == ' ' || payload[vstart] == '\t')) {
                vstart++;
            }
            size_t vend = line_end;
            while (vend > vstart &&
                   (payload[vend - 1] == ' ' || payload[vend - 1] == '\t')) {
                vend--;
            }

            if (hdr_offset != NULL) {
                *hdr_offset = line_start;
            }
            if (val_offset != NULL) {
                *val_offset = vstart;
            }
            if (val_len != NULL) {
                *val_len = vend - vstart;
            }
            return true;
        }

        if (line_end + 2 <= headers_end) {
            pos = line_end + 2;
        } else {
            break;
        }
    }

    return false;
}

static bool find_line_end(const uint8_t *payload, size_t len, size_t start, size_t *out_end) {
    for (size_t i = start; i + 1 < len; i++) {
        if (payload[i] == '\r' && payload[i + 1] == '\n') {
            *out_end = i;
            return true;
        }
    }
    return false;
}

bool dpi_mangle_http_host(uint8_t *payload, size_t len,
                          bool host_case, bool host_space, bool host_rmspace) {
    size_t hdr_off = 0, val_off = 0, val_len = 0;
    if (!dpi_find_http_host(payload, len, &hdr_off, &val_off, &val_len)) {
        return false;
    }

    size_t line_end = 0;
    if (!find_line_end(payload, len, hdr_off, &line_end)) {
        return false;
    }

    bool modified = false;

    if (host_case) {
        memcpy(payload + hdr_off, "hOsT", 4);
        modified = true;
    }

    if (host_rmspace) {
        if (hdr_off + 6 < line_end && payload[hdr_off + 5] == ' ') {
            size_t move_len = line_end - (hdr_off + 6);
            memmove(payload + hdr_off + 5, payload + hdr_off + 6, move_len);
            payload[line_end - 1] = ' ';
            modified = true;
        }
    } else if (host_space) {
        size_t headers_end = find_http_headers_end(payload, len);
        size_t req_line_end = 0;
        if (!find_line_end(payload, headers_end, 0, &req_line_end)) {
            req_line_end = 0;
        } else {
            req_line_end += 2;
        }

        size_t borrow_pos = 0;
        bool found_borrow = false;

        for (size_t i = req_line_end; i + 1 < headers_end; i++) {
            if (i >= hdr_off && i < line_end + 2) {
                continue;
            }
            if (payload[i] == ',' && payload[i + 1] == ' ') {
                borrow_pos = i + 1;
                found_borrow = true;
                break;
            }
        }

        if (found_borrow) {
            size_t insert_pos = hdr_off + 5;
            if (borrow_pos > insert_pos) {
                memmove(payload + insert_pos + 1,
                        payload + insert_pos,
                        borrow_pos - insert_pos);
                payload[insert_pos] = ' ';
            } else {
                memmove(payload + borrow_pos,
                        payload + borrow_pos + 1,
                        insert_pos - borrow_pos - 1);
                payload[insert_pos - 1] = ' ';
            }
            modified = true;
        } else if (hdr_off + 6 < line_end && payload[hdr_off + 5] == ' ') {
            size_t move_len = line_end - (hdr_off + 6);
            memmove(payload + hdr_off + 5, payload + hdr_off + 6, move_len);
            payload[line_end - 1] = ' ';
            modified = true;
        }
    }

    return modified;
}

size_t dpi_build_fake_tls_client_hello(uint8_t *buf, size_t buf_cap, const char *sni) {
    if (buf == NULL || buf_cap < 160) {
        return 0;
    }

    if (sni == NULL || sni[0] == '\0') {
        sni = GGDPI_DEFAULT_FAKE_SNI;
    }

    size_t sni_len = strlen(sni);
    if (sni_len > 250) {
        sni_len = 250;
    }

    static const uint8_t static_exts[] = {
        0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01
    };

    static const uint8_t cipher_suites[] = {
        0x13, 0x01,
        0x13, 0x02,
        0x13, 0x03,
        0xc0, 0x2b,
        0xc0, 0x2f,
        0xcc, 0xa9,
        0xcc, 0xa8
    };

    size_t sni_ext_data_len = 2 + 1 + 2 + sni_len;
    size_t sni_ext_total_len = 4 + sni_ext_data_len;
    size_t all_exts_len = sni_ext_total_len + sizeof(static_exts);

    size_t ch_body_len = 2 + 32 + 1 + 32 + 2 + sizeof(cipher_suites) + 1 + 1 + 2 + all_exts_len;
    size_t hs_total_len = 4 + ch_body_len;
    size_t rec_total_len = 5 + hs_total_len;

    if (rec_total_len > buf_cap) {
        return 0;
    }

    size_t off = 0;

    buf[off++] = 0x16;
    buf[off++] = 0x03;
    buf[off++] = 0x01;
    write_be16(buf + off, (uint16_t)hs_total_len);
    off += 2;

    buf[off++] = 0x01;
    buf[off++] = (uint8_t)((ch_body_len >> 16) & 0xFFU);
    buf[off++] = (uint8_t)((ch_body_len >> 8) & 0xFFU);
    buf[off++] = (uint8_t)(ch_body_len & 0xFFU);

    buf[off++] = 0x03;
    buf[off++] = 0x03;

    for (size_t i = 0; i < 32; i++) {
        buf[off++] = (uint8_t)(0x41U + ((i * 13U) & 0x3FU));
    }

    buf[off++] = 32;
    for (size_t i = 0; i < 32; i++) {
        buf[off++] = (uint8_t)(0xA0U + ((i * 7U) & 0x1FU));
    }

    write_be16(buf + off, (uint16_t)sizeof(cipher_suites));
    off += 2;
    memcpy(buf + off, cipher_suites, sizeof(cipher_suites));
    off += sizeof(cipher_suites);

    buf[off++] = 0x01;
    buf[off++] = 0x00;

    write_be16(buf + off, (uint16_t)all_exts_len);
    off += 2;

    write_be16(buf + off, 0x0000);
    off += 2;
    write_be16(buf + off, (uint16_t)sni_ext_data_len);
    off += 2;
    write_be16(buf + off, (uint16_t)(1 + 2 + sni_len));
    off += 2;
    buf[off++] = 0x00;
    write_be16(buf + off, (uint16_t)sni_len);
    off += 2;
    memcpy(buf + off, sni, sni_len);
    off += sni_len;

    memcpy(buf + off, static_exts, sizeof(static_exts));
    off += sizeof(static_exts);

    return off;
}

size_t dpi_build_fake_http_request(uint8_t *buf, size_t buf_cap, const char *host) {
    if (buf == NULL || buf_cap < 64) {
        return 0;
    }

    if (host == NULL || host[0] == '\0') {
        host = GGDPI_DEFAULT_FAKE_SNI;
    }

    int n = snprintf((char *)buf, buf_cap,
                     "GET / HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "User-Agent: Mozilla/5.0\r\n"
                     "Accept: */*\r\n"
                     "Connection: close\r\n\r\n",
                     host);
    if (n <= 0 || (size_t)n >= buf_cap) {
        return 0;
    }
    return (size_t)n;
}

int dpi_build_tcp_packet(const uint8_t *orig_pkt, size_t orig_len,
                         const struct parsed_tcp_pkt *info,
                         const uint8_t *new_payload, size_t new_payload_len,
                         uint32_t seq_delta, uint16_t ip_id_delta,
                         uint8_t override_ttl, bool clear_psh,
                         bool wrong_checksum,
                         uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (orig_pkt == NULL || info == NULL || out_buf == NULL || out_len == NULL) {
        return -1;
    }
    if (info->payload_offset > orig_len) {
        return -1;
    }

    size_t total_len = info->payload_offset + new_payload_len;
    if (total_len > out_cap || total_len > GGDPI_MAX_PACKET_SIZE) {
        return -1;
    }

    memcpy(out_buf, orig_pkt, info->payload_offset);
    if (new_payload_len > 0 && new_payload != NULL) {
        memcpy(out_buf + info->payload_offset, new_payload, new_payload_len);
    }

    size_t tcp_seg_len = info->tcp_hdr_len + new_payload_len;
    uint8_t *tcp = out_buf + info->ip_hdr_len;

    write_be32(tcp + 4, info->tcp_seq + seq_delta);
    if (clear_psh) {
        tcp[13] &= (uint8_t)~0x08U;
    }

    uint16_t tcp_csum = 0;

    if (info->ip_version == 4) {
        write_be16(out_buf + 2, (uint16_t)total_len);

        uint16_t orig_id = read_be16(out_buf + 4);
        write_be16(out_buf + 4, (uint16_t)(orig_id + ip_id_delta));

        if (override_ttl > 0) {
            out_buf[8] = override_ttl;
        }

        uint16_t ip_csum = checksum_ip4_header(out_buf, info->ip_hdr_len);
        memcpy(out_buf + 10, &ip_csum, sizeof(ip_csum));

        tcp_csum = checksum_tcp_ip4(out_buf, tcp, tcp_seg_len);
    } else if (info->ip_version == 6) {
        size_t v6_plen = total_len - 40U;
        if (v6_plen > UINT16_MAX) {
            return -1;
        }
        write_be16(out_buf + 4, (uint16_t)v6_plen);

        if (override_ttl > 0) {
            out_buf[7] = override_ttl;
        }

        tcp_csum = checksum_tcp_ip6(out_buf, tcp, tcp_seg_len);
    } else {
        return -1;
    }

    if (wrong_checksum) {
        tcp_csum = checksum_corrupt(tcp_csum);
    }
    memcpy(tcp + 16, &tcp_csum, sizeof(tcp_csum));

    *out_len = total_len;
    return 0;
}

static bool port_is_monitored(const struct ggdpi_config *cfg, uint16_t dport) {
    if (cfg->port_count == 0) {
        return true;
    }
    for (size_t i = 0; i < cfg->port_count; i++) {
        if (cfg->ports[i] == dport) {
            return true;
        }
    }
    return false;
}

static size_t resolve_split_offset(const struct ggdpi_config *cfg,
                                   const uint8_t *payload, size_t payload_len,
                                   bool is_tls, bool is_http) {
    size_t fallback = cfg->split_pos > 0 ? cfg->split_pos : GGDPI_DEFAULT_SPLIT_POS;

    if (cfg->split_mode == SPLIT_MODE_FIXED) {
        return fallback;
    }

    if (is_tls) {
        size_t sni_off = 0, sni_len = 0;
        if (dpi_find_tls_sni(payload, payload_len, &sni_off, &sni_len)) {
            if (cfg->split_mode == SPLIT_MODE_MIDSNI && sni_len >= 2) {
                return sni_off + (sni_len / 2U);
            }
            return sni_off + 1U;
        }
    } else if (is_http) {
        size_t hdr_off = 0, val_off = 0, val_len = 0;
        if (dpi_find_http_host(payload, payload_len, &hdr_off, &val_off, &val_len)) {
            if (cfg->split_mode == SPLIT_MODE_MIDSNI && val_len >= 2) {
                return val_off + (val_len / 2U);
            }
            return val_off + 1U;
        }
    }

    return fallback;
}

enum dpi_action dpi_process_packet(const struct ggdpi_config *cfg,
                                   struct dpi_stats *stats,
                                   const uint8_t *pkt, size_t pkt_len,
                                   uint8_t *mod_buf, size_t mod_cap,
                                   size_t *mod_len,
                                   dpi_inject_fn inject_fn, void *inject_ctx) {
    if (cfg == NULL || pkt == NULL || pkt_len == 0) {
        return DPI_ACTION_ACCEPT;
    }

    if (stats != NULL) {
        stats->packets_seen++;
    }

    struct parsed_tcp_pkt info;
    if (dpi_parse_tcp_packet(pkt, pkt_len, &info) < 0) {
        return DPI_ACTION_ACCEPT;
    }

    if (info.payload_len == 0 || !port_is_monitored(cfg, info.dst_port)) {
        return DPI_ACTION_ACCEPT;
    }

    const uint8_t *payload = pkt + info.payload_offset;
    bool is_tls = dpi_is_tls_client_hello(payload, info.payload_len);
    bool is_http = !is_tls && dpi_is_http_request(payload, info.payload_len);

    if (!is_tls && !is_http) {
        return DPI_ACTION_ACCEPT;
    }

    if (is_tls) {
        if (stats != NULL) {
            stats->tls_client_hellos++;
        }
        size_t sni_off = 0, sni_len = 0;
        if (dpi_find_tls_sni(payload, info.payload_len, &sni_off, &sni_len)) {
            LOG_DBG("TLS ClientHello (IPv%u :%u -> :%u, %zuB) SNI=%.*s",
                    info.ip_version, info.src_port, info.dst_port,
                    info.payload_len, (int)sni_len, (const char *)(payload + sni_off));
        } else {
            LOG_DBG("TLS ClientHello (IPv%u :%u -> :%u, %zuB) [no SNI in segment]",
                    info.ip_version, info.src_port, info.dst_port, info.payload_len);
        }
    } else {
        if (stats != NULL) {
            stats->http_requests++;
        }
        size_t hdr_off = 0, val_off = 0, val_len = 0;
        if (dpi_find_http_host(payload, info.payload_len, &hdr_off, &val_off, &val_len)) {
            LOG_DBG("HTTP Request (IPv%u :%u -> :%u, %zuB) Host=%.*s",
                    info.ip_version, info.src_port, info.dst_port,
                    info.payload_len, (int)val_len, (const char *)(payload + val_off));
        }
    }

    const uint8_t *work_pkt = pkt;
    size_t work_len = info.payload_offset + info.payload_len;
    bool http_modified = false;

    if (is_http &&
        (cfg->http_host_case || cfg->http_host_space || cfg->http_host_rmspace) &&
        mod_buf != NULL && mod_cap >= work_len) {
        memcpy(mod_buf, pkt, work_len);
        if (dpi_mangle_http_host(mod_buf + info.payload_offset, info.payload_len,
                                 cfg->http_host_case, cfg->http_host_space,
                                 cfg->http_host_rmspace)) {
            uint8_t *tcp = mod_buf + info.ip_hdr_len;
            size_t tcp_seg_len = info.tcp_hdr_len + info.payload_len;
            uint16_t tcp_csum = 0;

            if (info.ip_version == 4) {
                uint16_t ip_csum = checksum_ip4_header(mod_buf, info.ip_hdr_len);
                memcpy(mod_buf + 10, &ip_csum, sizeof(ip_csum));
                tcp_csum = checksum_tcp_ip4(mod_buf, tcp, tcp_seg_len);
            } else {
                tcp_csum = checksum_tcp_ip6(mod_buf, tcp, tcp_seg_len);
            }
            memcpy(tcp + 16, &tcp_csum, sizeof(tcp_csum));

            work_pkt = mod_buf;
            http_modified = true;
            if (mod_len != NULL) {
                *mod_len = work_len;
            }
            if (stats != NULL) {
                stats->http_mangled++;
            }
            LOG_DBG("Applied HTTP Host mangling (case=%d space=%d rmspace=%d)",
                    cfg->http_host_case, cfg->http_host_space, cfg->http_host_rmspace);
        }
    }

    if (cfg->enable_fake && inject_fn != NULL) {
        uint8_t fake_payload[512];
        size_t fake_plen = is_tls
                               ? dpi_build_fake_tls_client_hello(fake_payload,
                                                                 sizeof(fake_payload),
                                                                 cfg->fake_sni)
                               : dpi_build_fake_http_request(fake_payload,
                                                             sizeof(fake_payload),
                                                             cfg->fake_sni);
        if (fake_plen > 0) {
            uint8_t fake_pkt[1024];
            uint8_t repeats = cfg->fake_repeats > 0 ? cfg->fake_repeats : 1;

            for (uint8_t r = 0; r < repeats; r++) {
                size_t fake_pkt_len = 0;
                if (dpi_build_tcp_packet(work_pkt, work_len, &info,
                                         fake_payload, fake_plen,
                                         0, (uint16_t)(100U + r),
                                         cfg->fake_ttl, false,
                                         cfg->wrong_checksum,
                                         fake_pkt, sizeof(fake_pkt),
                                         &fake_pkt_len) == 0) {
                    if (inject_fn(inject_ctx, fake_pkt, fake_pkt_len) == 0) {
                        if (stats != NULL) {
                            stats->fake_packets_sent++;
                        }
                        LOG_DBG("Injected fake %s packet (%zuB, ttl=%u, wrong_csum=%d)",
                                is_tls ? "TLS" : "HTTP", fake_pkt_len,
                                cfg->fake_ttl, cfg->wrong_checksum);
                    } else if (stats != NULL) {
                        stats->inject_errors++;
                    }
                }
            }
        }
    }

    if (cfg->enable_split && inject_fn != NULL && info.payload_len > 1) {
        const uint8_t *work_payload = work_pkt + info.payload_offset;
        size_t split_at = resolve_split_offset(cfg, work_payload, info.payload_len,
                                               is_tls, is_http);

        if (split_at >= 1 && split_at < info.payload_len) {
            uint8_t seg1_stack[4096];
            uint8_t seg2_stack[4096];
            uint8_t *seg1 = seg1_stack;
            uint8_t *seg2 = seg2_stack;
            size_t seg_cap = sizeof(seg1_stack);
            bool heap_alloc = false;

            if (work_len > seg_cap) {
                seg1 = malloc(work_len);
                seg2 = malloc(work_len);
                if (seg1 == NULL || seg2 == NULL) {
                    free(seg1);
                    free(seg2);
                    return http_modified ? DPI_ACTION_ACCEPT_MODIFIED : DPI_ACTION_ACCEPT;
                }
                seg_cap = work_len;
                heap_alloc = true;
            }

            size_t seg1_len = 0, seg2_len = 0;
            int rc1 = dpi_build_tcp_packet(work_pkt, work_len, &info,
                                           work_payload, split_at,
                                           0, 1, 0, true, false,
                                           seg1, seg_cap, &seg1_len);
            int rc2 = dpi_build_tcp_packet(work_pkt, work_len, &info,
                                           work_payload + split_at,
                                           info.payload_len - split_at,
                                           (uint32_t)split_at, 2, 0, false, false,
                                           seg2, seg_cap, &seg2_len);

            enum dpi_action action = http_modified ? DPI_ACTION_ACCEPT_MODIFIED : DPI_ACTION_ACCEPT;

            if (rc1 == 0 && rc2 == 0) {
                const uint8_t *first_buf = cfg->disorder ? seg2 : seg1;
                size_t first_len = cfg->disorder ? seg2_len : seg1_len;
                const uint8_t *second_buf = cfg->disorder ? seg1 : seg2;
                size_t second_len = cfg->disorder ? seg1_len : seg2_len;

                if (inject_fn(inject_ctx, first_buf, first_len) != 0) {
                    if (stats != NULL) {
                        stats->inject_errors++;
                    }
                } else if (inject_fn(inject_ctx, second_buf, second_len) != 0) {
                    if (stats != NULL) {
                        stats->inject_errors++;
                    }
                    action = DPI_ACTION_DROP;
                } else {
                    if (stats != NULL) {
                        stats->split_packets_sent += 2;
                    }
                    LOG_DBG("Fragmented %s at byte %zu (%zu + %zuB, disorder=%d)",
                            is_tls ? "TLS" : "HTTP", split_at,
                            split_at, info.payload_len - split_at, cfg->disorder);
                    action = DPI_ACTION_DROP;
                }
            }

            if (heap_alloc) {
                free(seg1);
                free(seg2);
            }
            return action;
        }
    }

    return http_modified ? DPI_ACTION_ACCEPT_MODIFIED : DPI_ACTION_ACCEPT;
}
