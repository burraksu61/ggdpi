#ifndef GGDPI_RAW_SOCKET_H
#define GGDPI_RAW_SOCKET_H

#include <stddef.h>
#include <stdint.h>

struct raw_sender {
    int      fd4;
    int      fd6;
    uint32_t fwmark;
};

int  raw_sender_init(struct raw_sender *rs, uint32_t fwmark);
void raw_sender_close(struct raw_sender *rs);

int raw_sender_send_ip4(const struct raw_sender *rs, const uint8_t *pkt, size_t len);
int raw_sender_send_ip6(const struct raw_sender *rs, const uint8_t *pkt, size_t len);
int raw_sender_send(const struct raw_sender *rs, const uint8_t *pkt, size_t len);

#endif /* GGDPI_RAW_SOCKET_H */
