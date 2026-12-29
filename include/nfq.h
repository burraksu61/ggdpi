#ifndef GGDPI_NFQ_H
#define GGDPI_NFQ_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct nfq_packet {
    uint32_t       packet_id_be;
    uint32_t       mark;
    uint32_t       skb_info;
    uint16_t       hw_protocol;
    uint8_t        hook;
    const uint8_t *payload;
    size_t         payload_len;
};

struct nfq_verdict {
    uint32_t       verdict;
    const uint8_t *modified_payload;
    size_t         modified_len;
};

typedef void (*nfq_packet_cb)(const struct nfq_packet *pkt,
                              struct nfq_verdict *out_verdict,
                              void *user_ctx);

struct nfq_handle {
    int      fd;
    uint16_t queue_num;
    uint32_t seq;
};

int  nfq_open_queue(struct nfq_handle *h, uint16_t queue_num, uint32_t queue_maxlen);
void nfq_close_queue(struct nfq_handle *h);

int nfq_parse_packet_msg(const uint8_t *nl_buf, size_t nl_len,
                         struct nfq_packet *out_pkt);
int nfq_build_verdict_msg(uint8_t *out_buf, size_t out_cap,
                          uint16_t queue_num, uint32_t seq,
                          uint32_t packet_id_be,
                          const struct nfq_verdict *verdict,
                          size_t *out_len);

int nfq_run_loop(struct nfq_handle *h, volatile sig_atomic_t *stop_flag,
                 bool exit_on_stdin_eof, nfq_packet_cb cb, void *user_ctx);

#endif /* GGDPI_NFQ_H */
