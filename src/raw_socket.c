#include "raw_socket.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef IPV6_HDRINCL
#define IPV6_HDRINCL 36
#endif

static void configure_sndbuf(int fd) {
    int sndbuf = 1024 * 1024;
#ifdef SO_SNDBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf, sizeof(sndbuf)) == 0) {
        return;
    }
#endif
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
}

static int sendto_reliable(int fd, const uint8_t *pkt, size_t len,
                           const struct sockaddr *dst, socklen_t dst_len) {
    for (int attempt = 0; attempt < 3; attempt++) {
        ssize_t sent = sendto(fd, pkt, len, 0, dst, dst_len);
        if (sent >= 0 && (size_t)sent == len) {
            return 0;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent < 0 && (errno == EAGAIN || errno == ENOBUFS) && attempt < 2) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000L}; /* 0.5 ms */
            nanosleep(&ts, NULL);
            continue;
        }
        return -1;
    }
    return -1;
}

int raw_sender_init(struct raw_sender *rs, uint32_t fwmark) {
    if (rs == NULL) {
        return -1;
    }

    rs->fd4 = -1;
    rs->fd6 = -1;
    rs->fwmark = fwmark;

    int fd4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd4 < 0) {
        LOG_ERR("Failed to create IPv4 raw socket: %s (CAP_NET_RAW / root required)",
                strerror(errno));
        return -1;
    }

    int one = 1;
    if (setsockopt(fd4, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        LOG_ERR("Failed to set IP_HDRINCL on IPv4 raw socket: %s", strerror(errno));
        close(fd4);
        return -1;
    }

    if (setsockopt(fd4, SOL_SOCKET, SO_MARK, &fwmark, sizeof(fwmark)) < 0) {
        LOG_ERR("Failed to set SO_MARK=0x%x on IPv4 raw socket: %s (refusing to run to avoid NFQUEUE loop)",
                fwmark, strerror(errno));
        close(fd4);
        return -1;
    }

    configure_sndbuf(fd4);
    rs->fd4 = fd4;

    int fd6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    if (fd6 < 0) {
        LOG_WARN("IPv6 raw socket unavailable (%s); IPv6 packet injection disabled",
                 strerror(errno));
    } else {
        if (setsockopt(fd6, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0 ||
            setsockopt(fd6, SOL_SOCKET, SO_MARK, &fwmark, sizeof(fwmark)) < 0) {
            LOG_WARN("Failed to configure IPv6 raw socket (%s); IPv6 injection disabled",
                     strerror(errno));
            close(fd6);
        } else {
            configure_sndbuf(fd6);
            rs->fd6 = fd6;
        }
    }

    LOG_DBG("Raw sockets initialized (fd4=%d, fd6=%d, fwmark=0x%08x)",
            rs->fd4, rs->fd6, rs->fwmark);
    return 0;
}

void raw_sender_close(struct raw_sender *rs) {
    if (rs == NULL) {
        return;
    }
    if (rs->fd4 >= 0) {
        close(rs->fd4);
        rs->fd4 = -1;
    }
    if (rs->fd6 >= 0) {
        close(rs->fd6);
        rs->fd6 = -1;
    }
}

int raw_sender_send_ip4(const struct raw_sender *rs, const uint8_t *pkt, size_t len) {
    if (rs == NULL || rs->fd4 < 0 || pkt == NULL || len < 20) {
        return -1;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = 0;
    memcpy(&dst.sin_addr.s_addr, pkt + 16, 4);

    if (sendto_reliable(rs->fd4, pkt, len,
                        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        LOG_WARN("IPv4 raw sendto(%zu bytes) failed: %s", len, strerror(errno));
        return -1;
    }
    return 0;
}

int raw_sender_send_ip6(const struct raw_sender *rs, const uint8_t *pkt, size_t len) {
    if (rs == NULL || rs->fd6 < 0 || pkt == NULL || len < 40) {
        return -1;
    }

    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = 0;
    memcpy(&dst.sin6_addr, pkt + 24, 16);

    if (sendto_reliable(rs->fd6, pkt, len,
                        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        LOG_WARN("IPv6 raw sendto(%zu bytes) failed: %s", len, strerror(errno));
        return -1;
    }
    return 0;
}

int raw_sender_send(const struct raw_sender *rs, const uint8_t *pkt, size_t len) {
    if (rs == NULL || pkt == NULL || len < 1) {
        return -1;
    }

    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    if (ver == 4) {
        return raw_sender_send_ip4(rs, pkt, len);
    }
    if (ver == 6) {
        return raw_sender_send_ip6(rs, pkt, len);
    }
    return -1;
}
