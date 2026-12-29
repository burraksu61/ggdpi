#include "nfq.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef NETLINK_NO_ENOBUFS
#define NETLINK_NO_ENOBUFS 5
#endif

#define NFQ_RX_BUF_SIZE     131072U
#define NFQ_TX_VERDICT_SIZE 70000U
#define NFQ_SOCK_BUF_SIZE   (4 * 1024 * 1024)

_Static_assert(sizeof(struct nlattr) == 4, "nlattr must be 4 bytes");
_Static_assert(sizeof(struct nlmsghdr) == 16, "nlmsghdr must be 16 bytes");
_Static_assert(sizeof(struct nfgenmsg) == 4, "nfgenmsg must be 4 bytes");

static size_t align4(size_t n) {
    return (n + 3U) & ~((size_t)3U);
}

static void configure_netlink_buffers(int fd) {
    int sz = NFQ_SOCK_BUF_SIZE;
#ifdef SO_RCVBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof(sz)) != 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    }
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
#endif
#ifdef SO_SNDBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sz, sizeof(sz)) != 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    }
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
#endif
}

static int nla_append(uint8_t *buf, size_t cap, size_t *off,
                      uint16_t type, const void *data, size_t data_len) {
    const size_t hdr_len = sizeof(struct nlattr);
    size_t raw_len = hdr_len + data_len;
    size_t aligned = align4(raw_len);

    if (raw_len > UINT16_MAX || *off + aligned > cap) {
        return -1;
    }

    struct nlattr nla;
    nla.nla_len = (uint16_t)raw_len;
    nla.nla_type = type;

    memcpy(buf + *off, &nla, sizeof(nla));
    if (data_len > 0) {
        memcpy(buf + *off + hdr_len, data, data_len);
    }
    if (aligned > raw_len) {
        memset(buf + *off + raw_len, 0, aligned - raw_len);
    }

    *off += aligned;
    return 0;
}

static size_t init_nfq_header(uint8_t *buf, size_t cap, uint16_t msg_type,
                              uint16_t flags, uint32_t seq, uint16_t queue_num) {
    size_t hdr_len = align4(sizeof(struct nlmsghdr)) +
                     align4(sizeof(struct nfgenmsg));
    if (cap < hdr_len) {
        return 0;
    }

    memset(buf, 0, hdr_len);

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | msg_type);
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;
    nlh->nlmsg_pid = 0;

    struct nfgenmsg *nfg = (struct nfgenmsg *)(buf + align4(sizeof(struct nlmsghdr)));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_num);

    return hdr_len;
}

static int nfq_send_and_ack(struct nfq_handle *h, uint8_t *msg, size_t msg_len,
                            uint32_t expected_seq) {
    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    dst.nl_pid = 0;
    dst.nl_groups = 0;

    ssize_t sent = sendto(h->fd, msg, msg_len, 0,
                          (const struct sockaddr *)&dst, sizeof(dst));
    if (sent < 0 || (size_t)sent != msg_len) {
        LOG_ERR("NFQUEUE netlink config sendto failed: %s", strerror(errno));
        return -1;
    }

    uint8_t ack_buf[4096];
    struct pollfd pfd;
    pfd.fd = h->fd;
    pfd.events = POLLIN;

    for (int attempts = 0; attempts < 8; attempts++) {
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 2000);
        if (pr <= 0) {
            LOG_ERR("Timed out waiting for NFQUEUE netlink ACK");
            return -1;
        }

        ssize_t n = recv(h->fd, ack_buf, sizeof(ack_buf), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            LOG_ERR("NFQUEUE ACK recv failed: %s", strerror(errno));
            return -1;
        }

        size_t rem = (size_t)n;
        const uint8_t *cursor = ack_buf;
        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr nlh;
            memcpy(&nlh, cursor, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || nlh.nlmsg_len > rem) {
                break;
            }
            if (nlh.nlmsg_type == NLMSG_ERROR && nlh.nlmsg_seq == expected_seq) {
                if (nlh.nlmsg_len < align4(sizeof(struct nlmsghdr)) + sizeof(struct nlmsgerr)) {
                    LOG_ERR("Malformed NLMSG_ERROR from kernel");
                    return -1;
                }
                struct nlmsgerr err;
                memcpy(&err, cursor + align4(sizeof(struct nlmsghdr)), sizeof(err));
                if (err.error == 0) {
                    return 0;
                }
                errno = -err.error;
                return -1;
            }
            size_t step = align4(nlh.nlmsg_len);
            if (step == 0 || step > rem) {
                break;
            }
            cursor += step;
            rem -= step;
        }
    }

    LOG_ERR("Did not receive matching NFQUEUE ACK from kernel");
    return -1;
}

static int nfq_send_cmd(struct nfq_handle *h, uint8_t cmd, bool wait_ack) {
    uint8_t buf[256];
    uint32_t seq = ++h->seq;
    uint16_t flags = (uint16_t)(NLM_F_REQUEST | (wait_ack ? NLM_F_ACK : 0));

    size_t off = init_nfq_header(buf, sizeof(buf), NFQNL_MSG_CONFIG,
                                 flags, seq, h->queue_num);
    if (off == 0) {
        return -1;
    }

    struct nfqnl_msg_config_cmd cfg_cmd;
    memset(&cfg_cmd, 0, sizeof(cfg_cmd));
    cfg_cmd.command = cmd;
    cfg_cmd.pf = htons(AF_INET);

    if (nla_append(buf, sizeof(buf), &off, NFQA_CFG_CMD,
                   &cfg_cmd, sizeof(cfg_cmd)) < 0) {
        return -1;
    }

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = (uint32_t)off;

    if (wait_ack) {
        return nfq_send_and_ack(h, buf, off, seq);
    }

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    return sendto(h->fd, buf, off, 0, (const struct sockaddr *)&dst, sizeof(dst)) >= 0
               ? 0
               : -1;
}

static int nfq_configure_params(struct nfq_handle *h, uint32_t queue_maxlen,
                                bool enable_fail_open) {
    uint8_t buf[256];
    uint32_t seq = ++h->seq;

    size_t off = init_nfq_header(buf, sizeof(buf), NFQNL_MSG_CONFIG,
                                 NLM_F_REQUEST | NLM_F_ACK, seq, h->queue_num);
    if (off == 0) {
        return -1;
    }

    struct nfqnl_msg_config_params params;
    params.copy_range = htonl(0xFFFFU);
    params.copy_mode = NFQNL_COPY_PACKET;

    if (nla_append(buf, sizeof(buf), &off, NFQA_CFG_PARAMS,
                   &params, sizeof(params)) < 0) {
        return -1;
    }

    uint32_t maxlen_be = htonl(queue_maxlen);
    if (nla_append(buf, sizeof(buf), &off, NFQA_CFG_QUEUE_MAXLEN,
                   &maxlen_be, sizeof(maxlen_be)) < 0) {
        return -1;
    }

    if (enable_fail_open) {
        uint32_t flags_be = htonl(NFQA_CFG_F_FAIL_OPEN);
        if (nla_append(buf, sizeof(buf), &off, NFQA_CFG_FLAGS,
                       &flags_be, sizeof(flags_be)) < 0 ||
            nla_append(buf, sizeof(buf), &off, NFQA_CFG_MASK,
                       &flags_be, sizeof(flags_be)) < 0) {
            return -1;
        }
    }

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = (uint32_t)off;

    return nfq_send_and_ack(h, buf, off, seq);
}

int nfq_open_queue(struct nfq_handle *h, uint16_t queue_num, uint32_t queue_maxlen) {
    if (h == NULL) {
        return -1;
    }

    h->fd = -1;
    h->queue_num = queue_num;
    h->seq = 1;

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0) {
        LOG_ERR("Failed to open NETLINK_NETFILTER socket: %s", strerror(errno));
        return -1;
    }

    configure_netlink_buffers(fd);

    int no_enobufs = 1;
    (void)setsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS,
                     &no_enobufs, sizeof(no_enobufs));

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_pid = 0;
    local.nl_groups = 0;

    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        LOG_ERR("Failed to bind NETLINK_NETFILTER socket: %s", strerror(errno));
        close(fd);
        return -1;
    }

    h->fd = fd;

    if (nfq_send_cmd(h, NFQNL_CFG_CMD_BIND, true) < 0) {
        if (errno == EPERM || errno == EACCES) {
            LOG_ERR("Permission denied binding NFQUEUE %u (run as root or grant CAP_NET_ADMIN)",
                    queue_num);
        } else if (errno == EEXIST || errno == EBUSY) {
            LOG_ERR("NFQUEUE %u is already bound by another process (stop other instance or use --queue-num)",
                    queue_num);
        } else {
            LOG_ERR("Failed to bind NFQUEUE %u: %s (is nfnetlink_queue kernel module loaded?)",
                    queue_num, strerror(errno));
        }
        close(fd);
        h->fd = -1;
        return -1;
    }

    if (nfq_configure_params(h, queue_maxlen, true) < 0) {
        LOG_WARN("Failed to enable NFQA_CFG_F_FAIL_OPEN (%s); retrying without fail-open",
                 strerror(errno));
        if (nfq_configure_params(h, queue_maxlen, false) < 0) {
            LOG_ERR("Failed to configure NFQUEUE %u copy mode: %s",
                    queue_num, strerror(errno));
            nfq_close_queue(h);
            return -1;
        }
    }

    LOG_INFO("Bound to NFQUEUE %u (maxlen=%u, fail-open enabled)",
             queue_num, queue_maxlen);
    return 0;
}

void nfq_close_queue(struct nfq_handle *h) {
    if (h == NULL || h->fd < 0) {
        return;
    }

    (void)nfq_send_cmd(h, NFQNL_CFG_CMD_UNBIND, false);
    close(h->fd);
    h->fd = -1;
    LOG_DBG("Unbound and closed NFQUEUE %u", h->queue_num);
}

int nfq_parse_packet_msg(const uint8_t *nl_buf, size_t nl_len,
                         struct nfq_packet *out_pkt) {
    if (nl_buf == NULL || out_pkt == NULL) {
        return -1;
    }

    size_t min_hdr = align4(sizeof(struct nlmsghdr)) +
                     align4(sizeof(struct nfgenmsg));
    if (nl_len < min_hdr) {
        return -1;
    }

    struct nlmsghdr nlh;
    memcpy(&nlh, nl_buf, sizeof(nlh));

    if (nlh.nlmsg_len < min_hdr || nlh.nlmsg_len > nl_len) {
        return -1;
    }

    uint16_t expected_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET);
    if (nlh.nlmsg_type != expected_type) {
        return -1;
    }

    memset(out_pkt, 0, sizeof(*out_pkt));

    bool has_hdr = false;
    size_t pos = min_hdr;
    size_t end = nlh.nlmsg_len;
    const size_t nla_hdr = sizeof(struct nlattr);

    while (pos + nla_hdr <= end) {
        struct nlattr nla;
        memcpy(&nla, nl_buf + pos, sizeof(nla));

        if (nla.nla_len < nla_hdr || pos + nla.nla_len > end) {
            break;
        }

        const uint8_t *val = nl_buf + pos + nla_hdr;
        size_t val_len = (size_t)nla.nla_len - nla_hdr;
        uint16_t attr_type = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);

        switch (attr_type) {
        case NFQA_PACKET_HDR:
            if (val_len >= sizeof(struct nfqnl_msg_packet_hdr)) {
                struct nfqnl_msg_packet_hdr ph;
                memcpy(&ph, val, sizeof(ph));
                out_pkt->packet_id_be = ph.packet_id;
                out_pkt->hw_protocol = ntohs(ph.hw_protocol);
                out_pkt->hook = ph.hook;
                has_hdr = true;
            }
            break;
        case NFQA_MARK:
            if (val_len >= sizeof(uint32_t)) {
                uint32_t mark_be;
                memcpy(&mark_be, val, sizeof(mark_be));
                out_pkt->mark = ntohl(mark_be);
            }
            break;
        case NFQA_SKB_INFO:
            if (val_len >= sizeof(uint32_t)) {
                uint32_t info_be;
                memcpy(&info_be, val, sizeof(info_be));
                out_pkt->skb_info = ntohl(info_be);
            }
            break;
        case NFQA_PAYLOAD:
            out_pkt->payload = val;
            out_pkt->payload_len = val_len;
            break;
        default:
            break;
        }

        size_t step = align4(nla.nla_len);
        if (step == 0 || pos + step > end) {
            break;
        }
        pos += step;
    }

    return has_hdr ? 0 : -1;
}

int nfq_build_verdict_msg(uint8_t *out_buf, size_t out_cap,
                          uint16_t queue_num, uint32_t seq,
                          uint32_t packet_id_be,
                          const struct nfq_verdict *verdict,
                          size_t *out_len) {
    if (out_buf == NULL || verdict == NULL || out_len == NULL) {
        return -1;
    }

    size_t off = init_nfq_header(out_buf, out_cap, NFQNL_MSG_VERDICT,
                                 NLM_F_REQUEST, seq, queue_num);
    if (off == 0) {
        return -1;
    }

    struct nfqnl_msg_verdict_hdr vh;
    vh.verdict = htonl(verdict->verdict);
    vh.id = packet_id_be;

    if (nla_append(out_buf, out_cap, &off, NFQA_VERDICT_HDR,
                   &vh, sizeof(vh)) < 0) {
        return -1;
    }

    if (verdict->modified_payload != NULL && verdict->modified_len > 0) {
        if (nla_append(out_buf, out_cap, &off, NFQA_PAYLOAD,
                       verdict->modified_payload, verdict->modified_len) < 0) {
            return -1;
        }
    }

    struct nlmsghdr *nlh = (struct nlmsghdr *)out_buf;
    nlh->nlmsg_len = (uint32_t)off;
    *out_len = off;
    return 0;
}

static void send_verdict_reliable(int fd, const uint8_t *tx_buf, size_t tx_len,
                                  const struct sockaddr_nl *kernel_addr) {
    for (int attempt = 0; attempt < 3; attempt++) {
        ssize_t sent = sendto(fd, tx_buf, tx_len, 0,
                              (const struct sockaddr *)kernel_addr,
                              sizeof(*kernel_addr));
        if (sent >= 0) {
            return;
        }
        if (errno == EINTR) {
            continue;
        }
        if ((errno == EAGAIN || errno == ENOBUFS) && attempt < 2) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000L};
            nanosleep(&ts, NULL);
            continue;
        }
        LOG_WARN("Failed to send NFQUEUE verdict: %s", strerror(errno));
        return;
    }
}

int nfq_run_loop(struct nfq_handle *h, volatile sig_atomic_t *stop_flag,
                 bool exit_on_stdin_eof, nfq_packet_cb cb, void *user_ctx) {
    if (h == NULL || h->fd < 0 || stop_flag == NULL || cb == NULL) {
        return -1;
    }

    uint8_t *rx_buf = malloc(NFQ_RX_BUF_SIZE);
    uint8_t *tx_buf = malloc(NFQ_TX_VERDICT_SIZE);
    if (rx_buf == NULL || tx_buf == NULL) {
        LOG_ERR("Failed to allocate NFQUEUE buffers");
        free(rx_buf);
        free(tx_buf);
        return -1;
    }

    struct sockaddr_nl kernel_addr;
    memset(&kernel_addr, 0, sizeof(kernel_addr));
    kernel_addr.nl_family = AF_NETLINK;
    kernel_addr.nl_pid = 0;

    struct pollfd pfds[2];
    nfds_t nfds = 1;
    pfds[0].fd = h->fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = STDIN_FILENO;
    pfds[1].events = POLLIN;
    if (exit_on_stdin_eof) {
        nfds = 2;
    }

    int rc = 0;

    while (!(*stop_flag)) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        int pr = poll(pfds, nfds, 200);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            LOG_ERR("NFQUEUE poll failed: %s", strerror(errno));
            rc = -1;
            break;
        }
        if (pr == 0) {
            continue;
        }

        if (exit_on_stdin_eof) {
            if ((pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                LOG_INFO("Control stdin closed; shutting down cleanly...");
                *stop_flag = 1;
                break;
            }
            if ((pfds[1].revents & POLLIN) != 0) {
                char ctrl[64];
                ssize_t r = read(STDIN_FILENO, ctrl, sizeof(ctrl));
                if (r <= 0 || memchr(ctrl, 'q', (size_t)r) != NULL ||
                    memchr(ctrl, 'Q', (size_t)r) != NULL) {
                    LOG_INFO("Stop requested via stdin; shutting down cleanly...");
                    *stop_flag = 1;
                    break;
                }
            }
        }

        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            int sock_err = 0;
            socklen_t err_len = sizeof(sock_err);
            (void)getsockopt(h->fd, SOL_SOCKET, SO_ERROR, &sock_err, &err_len);
            if (sock_err == ENOBUFS) {
                LOG_WARN("NFQUEUE socket buffer pressure (ENOBUFS); recovering");
                continue;
            }
            if (sock_err != 0) {
                LOG_WARN("NFQUEUE socket error (%s); draining", strerror(sock_err));
            }
        }

        if ((pfds[0].revents & POLLIN) == 0) {
            continue;
        }

        ssize_t n = recv(h->fd, rx_buf, NFQ_RX_BUF_SIZE, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            if (errno == ENOBUFS) {
                LOG_WARN("NFQUEUE receive buffer overrun (ENOBUFS); continuing");
                continue;
            }
            LOG_ERR("NFQUEUE recv failed: %s", strerror(errno));
            rc = -1;
            break;
        }

        size_t rem = (size_t)n;
        const uint8_t *cursor = rx_buf;

        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr nlh;
            memcpy(&nlh, cursor, sizeof(nlh));

            if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || nlh.nlmsg_len > rem) {
                break;
            }

            uint16_t expected_type =
                (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET);

            if (nlh.nlmsg_type == expected_type) {
                struct nfq_packet pkt;
                if (nfq_parse_packet_msg(cursor, nlh.nlmsg_len, &pkt) == 0) {
                    struct nfq_verdict verdict;
                    verdict.verdict = NF_ACCEPT;
                    verdict.modified_payload = NULL;
                    verdict.modified_len = 0;

                    cb(&pkt, &verdict, user_ctx);

                    size_t tx_len = 0;
                    if (nfq_build_verdict_msg(tx_buf, NFQ_TX_VERDICT_SIZE,
                                              h->queue_num, ++h->seq,
                                              pkt.packet_id_be, &verdict,
                                              &tx_len) == 0) {
                        send_verdict_reliable(h->fd, tx_buf, tx_len, &kernel_addr);
                    }
                }
            }

            size_t step = align4(nlh.nlmsg_len);
            if (step == 0 || step > rem) {
                break;
            }
            cursor += step;
            rem -= step;
        }
    }

    free(rx_buf);
    free(tx_buf);
    return rc;
}
