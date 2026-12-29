#include "checksum.h"
#include "config.h"
#include "dpi.h"
#include "firewall.h"
#include "log.h"
#include "nfq.h"

#include <arpa/inet.h>
#include <assert.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do {                                                \
    if (!(cond)) {                                                            \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
        g_tests_failed++;                                                     \
        return;                                                               \
    }                                                                         \
} while (0)

#define RUN_TEST(fn) do {                                                     \
    int before = g_tests_failed;                                              \
    g_tests_run++;                                                            \
    fn();                                                                     \
    if (g_tests_failed == before) {                                           \
        printf("[PASS] %s\n", #fn);                                           \
    }                                                                         \
} while (0)

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static size_t align4_test(size_t n) {
    return (n + 3U) & ~((size_t)3U);
}

static size_t build_sample_ipv4_tcp(uint8_t *buf, size_t cap,
                                    uint16_t sport, uint16_t dport,
                                    uint32_t seq, uint8_t ttl,
                                    const uint8_t *payload, size_t plen) {
    size_t tot = 20 + 20 + plen;
    assert(tot <= cap);
    memset(buf, 0, tot);

    buf[0] = 0x45;
    buf[2] = (uint8_t)((tot >> 8) & 0xFF);
    buf[3] = (uint8_t)(tot & 0xFF);
    buf[4] = 0x12;
    buf[5] = 0x34;
    buf[6] = 0x40;
    buf[8] = ttl;
    buf[9] = IPPROTO_TCP;
    buf[12] = 192; buf[13] = 168; buf[14] = 1; buf[15] = 10;
    buf[16] = 162; buf[17] = 159; buf[18] = 135; buf[19] = 232;

    uint16_t ip_csum = checksum_ip4_header(buf, 20);
    memcpy(buf + 10, &ip_csum, 2);

    uint8_t *tcp = buf + 20;
    tcp[0] = (uint8_t)(sport >> 8);
    tcp[1] = (uint8_t)(sport & 0xFF);
    tcp[2] = (uint8_t)(dport >> 8);
    tcp[3] = (uint8_t)(dport & 0xFF);
    tcp[4] = (uint8_t)((seq >> 24) & 0xFF);
    tcp[5] = (uint8_t)((seq >> 16) & 0xFF);
    tcp[6] = (uint8_t)((seq >> 8) & 0xFF);
    tcp[7] = (uint8_t)(seq & 0xFF);
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;

    if (plen > 0) {
        memcpy(buf + 40, payload, plen);
    }

    uint16_t tcp_csum = checksum_tcp_ip4(buf, tcp, 20 + plen);
    memcpy(tcp + 16, &tcp_csum, 2);
    return tot;
}

static size_t build_sample_ipv6_tcp(uint8_t *buf, size_t cap,
                                    uint16_t sport, uint16_t dport,
                                    uint32_t seq, uint8_t hop_limit,
                                    const uint8_t *payload, size_t plen) {
    size_t v6_plen = 20 + plen;
    size_t tot = 40 + v6_plen;
    assert(tot <= cap);
    memset(buf, 0, tot);

    buf[0] = 0x60;
    buf[4] = (uint8_t)((v6_plen >> 8) & 0xFF);
    buf[5] = (uint8_t)(v6_plen & 0xFF);
    buf[6] = IPPROTO_TCP;
    buf[7] = hop_limit;
    buf[8] = 0x20; buf[9] = 0x01; buf[10] = 0x0d; buf[11] = 0xb8; buf[23] = 1;
    buf[24] = 0x26; buf[25] = 0x06; buf[26] = 0x47; buf[27] = 0x00; buf[39] = 1;

    uint8_t *tcp = buf + 40;
    tcp[0] = (uint8_t)(sport >> 8);
    tcp[1] = (uint8_t)(sport & 0xFF);
    tcp[2] = (uint8_t)(dport >> 8);
    tcp[3] = (uint8_t)(dport & 0xFF);
    tcp[4] = (uint8_t)((seq >> 24) & 0xFF);
    tcp[5] = (uint8_t)((seq >> 16) & 0xFF);
    tcp[6] = (uint8_t)((seq >> 8) & 0xFF);
    tcp[7] = (uint8_t)(seq & 0xFF);
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;

    if (plen > 0) {
        memcpy(buf + 60, payload, plen);
    }

    uint16_t tcp_csum = checksum_tcp_ip6(buf, tcp, v6_plen);
    memcpy(tcp + 16, &tcp_csum, 2);
    return tot;
}

struct captured_pkt {
    uint8_t data[8192];
    size_t  len;
};

struct capture_ctx {
    struct captured_pkt pkts[16];
    size_t              count;
};

static int capture_inject(void *ctx, const uint8_t *pkt, size_t len) {
    struct capture_ctx *c = (struct capture_ctx *)ctx;
    if (c->count >= 16 || len > sizeof(c->pkts[0].data)) {
        return -1;
    }
    memcpy(c->pkts[c->count].data, pkt, len);
    c->pkts[c->count].len = len;
    c->count++;
    return 0;
}

static void test_checksum_ipv4_and_corrupt(void) {
    uint8_t hdr[20] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01,
        0xc0, 0xa8, 0x00, 0xc7
    };
    uint16_t csum = checksum_ip4_header(hdr, sizeof(hdr));
    ASSERT_TRUE(ntohs(csum) == 0xb861U);

    uint16_t bad = checksum_corrupt(csum);
    ASSERT_TRUE(bad != csum);
    ASSERT_TRUE((uint16_t)(~ntohs(bad)) != ntohs(csum));

    uint16_t zero_bad = checksum_corrupt(0x0000);
    ASSERT_TRUE(zero_bad != 0x0000 && zero_bad != 0xFFFF);
}

static void test_tls_client_hello_and_sni(void) {
    uint8_t ch[512];
    size_t ch_len = dpi_build_fake_tls_client_hello(ch, sizeof(ch), "discord.com");
    ASSERT_TRUE(ch_len > 100);
    ASSERT_TRUE(dpi_is_tls_client_hello(ch, ch_len));

    size_t sni_off = 0, sni_len = 0;
    ASSERT_TRUE(dpi_find_tls_sni(ch, ch_len, &sni_off, &sni_len));
    ASSERT_TRUE(sni_len == strlen("discord.com"));
    ASSERT_TRUE(memcmp(ch + sni_off, "discord.com", sni_len) == 0);

    ASSERT_TRUE(dpi_is_tls_client_hello(ch, 20));
    ASSERT_TRUE(!dpi_find_tls_sni(ch, 60, &sni_off, &sni_len));
}

static void test_http_host_mangling_length_preserving(void) {
    const char *orig =
        "GET /index.html HTTP/1.1\r\n"
        "Host: blocked.example.org\r\n"
        "Accept: text/html, application/xhtml+xml\r\n"
        "Connection: close\r\n\r\n";
    size_t len = strlen(orig);
    uint8_t buf[512];
    memcpy(buf, orig, len);

    ASSERT_TRUE(dpi_is_http_request(buf, len));
    ASSERT_TRUE(dpi_mangle_http_host(buf, len, true, true, false));
    ASSERT_TRUE(memmem(buf, len, "hOsT:  blocked.example.org\r\n", 28) != NULL);
    ASSERT_TRUE(memmem(buf, len, "Accept: text/html,application/xhtml+xml\r\n", 41) != NULL);

    const char *min_req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    size_t min_len = strlen(min_req);
    memcpy(buf, min_req, min_len);
    ASSERT_TRUE(dpi_mangle_http_host(buf, min_len, true, true, false));
    ASSERT_TRUE(memcmp(buf, "GET / HTTP/1.1\r\nhOsT:example.com \r\n\r\n", min_len) == 0);
}

static void test_superonline_preset_tls_bypass(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);
    ASSERT_TRUE(config_apply_preset(&cfg, "superonline") == 0);

    uint8_t ch[512];
    size_t ch_len = dpi_build_fake_tls_client_hello(ch, sizeof(ch), "discord.com");
    ASSERT_TRUE(ch_len > 100);

    uint8_t pkt[1024];
    uint32_t init_seq = 0x10000000U;
    size_t pkt_len = build_sample_ipv4_tcp(pkt, sizeof(pkt), 54321, 443,
                                           init_seq, 64, ch, ch_len);

    struct dpi_stats stats;
    memset(&stats, 0, sizeof(stats));
    struct capture_ctx *cap = calloc(1, sizeof(*cap));
    ASSERT_TRUE(cap != NULL);
    uint8_t mod_buf[2048];
    size_t mod_len = 0;

    enum dpi_action act = dpi_process_packet(&cfg, &stats, pkt, pkt_len,
                                             mod_buf, sizeof(mod_buf), &mod_len,
                                             capture_inject, cap);

    ASSERT_TRUE(act == DPI_ACTION_DROP);
    ASSERT_TRUE(stats.tls_client_hellos == 1);
    ASSERT_TRUE(stats.fake_packets_sent == 1);
    ASSERT_TRUE(stats.split_packets_sent == 2);
    ASSERT_TRUE(cap->count == 3);

    struct parsed_tcp_pkt p0, p1, p2;
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[0].data, cap->pkts[0].len, &p0) == 0);
    ASSERT_TRUE(cap->pkts[0].data[8] == 4);
    uint16_t exp_fake = checksum_tcp_ip4(cap->pkts[0].data,
                                         cap->pkts[0].data + p0.ip_hdr_len,
                                         p0.tcp_hdr_len + p0.payload_len);
    uint16_t got_fake = 0;
    memcpy(&got_fake, cap->pkts[0].data + p0.ip_hdr_len + 16, 2);
    ASSERT_TRUE(got_fake != exp_fake);

    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[1].data, cap->pkts[1].len, &p1) == 0);
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[2].data, cap->pkts[2].len, &p2) == 0);
    ASSERT_TRUE(p1.tcp_seq == init_seq + 2U && p1.payload_len == ch_len - 2U);
    ASSERT_TRUE(p2.tcp_seq == init_seq && p2.payload_len == 2U);

    free(cap);
}

static void test_jumbo_packet_heap_split(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);
    cfg.enable_split = true;
    cfg.split_pos = 2;

    uint8_t big_ch[5000];
    size_t base_len = dpi_build_fake_tls_client_hello(big_ch, sizeof(big_ch), "discord.com");
    ASSERT_TRUE(base_len > 100);
    /* Pad payload to > 4096 bytes to exercise dynamic heap buffer path */
    memset(big_ch + base_len, 0xAB, 4500 - base_len);

    uint8_t pkt[6000];
    size_t pkt_len = build_sample_ipv4_tcp(pkt, sizeof(pkt), 40000, 443,
                                           9000, 64, big_ch, 4500);

    struct dpi_stats stats;
    memset(&stats, 0, sizeof(stats));
    struct capture_ctx *cap = calloc(1, sizeof(*cap));
    ASSERT_TRUE(cap != NULL);

    enum dpi_action act = dpi_process_packet(&cfg, &stats, pkt, pkt_len,
                                             NULL, 0, NULL, capture_inject, cap);
    ASSERT_TRUE(act == DPI_ACTION_DROP);
    ASSERT_TRUE(cap->count == 2);

    struct parsed_tcp_pkt p0, p1;
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[0].data, cap->pkts[0].len, &p0) == 0);
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[1].data, cap->pkts[1].len, &p1) == 0);
    ASSERT_TRUE(p0.payload_len == 2U);
    ASSERT_TRUE(p1.payload_len == 4498U);
    ASSERT_TRUE(p1.tcp_seq == 9002U);

    free(cap);
}

static void test_ipv6_midsni_split_and_fake(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);
    cfg.enable_split = true;
    cfg.split_mode = SPLIT_MODE_MIDSNI;
    cfg.enable_fake = true;
    cfg.fake_ttl = 5;

    uint8_t ch[512];
    size_t ch_len = dpi_build_fake_tls_client_hello(ch, sizeof(ch), "superonline.test");
    size_t sni_off = 0, sni_len = 0;
    ASSERT_TRUE(dpi_find_tls_sni(ch, ch_len, &sni_off, &sni_len));
    size_t expected_split = sni_off + sni_len / 2U;

    uint8_t pkt[1024];
    size_t pkt_len = build_sample_ipv6_tcp(pkt, sizeof(pkt), 45000, 443,
                                           0x2000U, 64, ch, ch_len);

    struct dpi_stats stats;
    memset(&stats, 0, sizeof(stats));
    struct capture_ctx *cap = calloc(1, sizeof(*cap));
    ASSERT_TRUE(cap != NULL);

    enum dpi_action act = dpi_process_packet(&cfg, &stats, pkt, pkt_len,
                                             NULL, 0, NULL, capture_inject, cap);
    ASSERT_TRUE(act == DPI_ACTION_DROP);
    ASSERT_TRUE(cap->count == 3);

    struct parsed_tcp_pkt p0, p1, p2;
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[0].data, cap->pkts[0].len, &p0) == 0);
    ASSERT_TRUE(p0.ip_version == 6 && cap->pkts[0].data[7] == 5);
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[1].data, cap->pkts[1].len, &p1) == 0);
    ASSERT_TRUE(dpi_parse_tcp_packet(cap->pkts[2].data, cap->pkts[2].len, &p2) == 0);
    ASSERT_TRUE(p1.payload_len == expected_split);
    ASSERT_TRUE(p2.payload_len == ch_len - expected_split);

    free(cap);
}

static void test_http_inplace_accept_modified(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);
    cfg.http_host_case = true;
    cfg.http_host_space = true;

    const char *req =
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept: text/html, */*\r\n\r\n";
    uint8_t pkt[512];
    size_t pkt_len = build_sample_ipv4_tcp(pkt, sizeof(pkt), 50000, 80,
                                           1000, 64, (const uint8_t *)req, strlen(req));

    struct dpi_stats stats;
    memset(&stats, 0, sizeof(stats));
    uint8_t mod_buf[1024];
    size_t mod_len = 0;

    enum dpi_action act = dpi_process_packet(&cfg, &stats, pkt, pkt_len,
                                             mod_buf, sizeof(mod_buf), &mod_len,
                                             NULL, NULL);
    ASSERT_TRUE(act == DPI_ACTION_ACCEPT_MODIFIED);
    ASSERT_TRUE(mod_len == pkt_len);
    ASSERT_TRUE(stats.http_mangled == 1);

    struct parsed_tcp_pkt info;
    ASSERT_TRUE(dpi_parse_tcp_packet(mod_buf, mod_len, &info) == 0);
    uint16_t exp = checksum_tcp_ip4(mod_buf, mod_buf + info.ip_hdr_len,
                                    info.tcp_hdr_len + info.payload_len);
    uint16_t got = 0;
    memcpy(&got, mod_buf + info.ip_hdr_len + 16, 2);
    ASSERT_TRUE(exp == got);
}

static void test_cli_preset_and_override(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);

    char *argv[] = {
        "ggdpi",
        "--preset", "superonline",
        "--fake-ttl", "3",
        "--no-wrong-checksum",
        "--split-pos", "midsni",
        "--dns-addr", "77.88.8.8",
        "--dns-port", "1253",
        "--no-block-quic",
        "--queue-num", "300"
    };
    bool should_exit = false;
    int exit_code = 0;
    ASSERT_TRUE(config_parse_args(&cfg, (int)(sizeof(argv) / sizeof(argv[0])),
                                  argv, &should_exit, &exit_code) == 0);
    ASSERT_TRUE(!should_exit);
    ASSERT_TRUE(cfg.fake_ttl == 3 && !cfg.wrong_checksum);
    ASSERT_TRUE(cfg.split_mode == SPLIT_MODE_MIDSNI);
    ASSERT_TRUE(strcmp(cfg.dns_addr, "77.88.8.8") == 0 && cfg.dns_port == 1253);
    ASSERT_TRUE(!cfg.block_quic && cfg.queue_num == 300);
}

static void test_firewall_ruleset_formatting(void) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);
    ASSERT_TRUE(config_apply_preset(&cfg, "superonline") == 0);

    char nft_buf[2048];
    ASSERT_TRUE(fw_format_nft_ruleset(&cfg, nft_buf, sizeof(nft_buf)) == 0);
    ASSERT_TRUE(strstr(nft_buf, "table inet ggdpi") != NULL);
    ASSERT_TRUE(strstr(nft_buf, "delete table inet ggdpi") != NULL);
    ASSERT_TRUE(strstr(nft_buf, "queue flags bypass to 200") != NULL);
    ASSERT_TRUE(strstr(nft_buf, "dnat ip to 208.67.222.222:5353") != NULL);
    ASSERT_TRUE(strstr(nft_buf, "ip6 daddr != ::1 udp dport 53 reject") != NULL);
    ASSERT_TRUE(strstr(nft_buf, "udp dport 443 reject") != NULL);

    char ipt_buf[2048];
    ASSERT_TRUE(fw_format_iptables_summary(&cfg, ipt_buf, sizeof(ipt_buf)) == 0);
    ASSERT_TRUE(strstr(ipt_buf, "-N GGDPI") != NULL);
    ASSERT_TRUE(strstr(ipt_buf, "--to-destination 208.67.222.222:5353") != NULL);
}

static void test_nfq_netlink_parse_and_verdict(void) {
    uint8_t nl_msg[256];
    memset(nl_msg, 0, sizeof(nl_msg));

    struct nlmsghdr *nlh = (struct nlmsghdr *)nl_msg;
    nlh->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET);

    size_t off = align4_test(sizeof(struct nlmsghdr));
    struct nfgenmsg *nfg = (struct nfgenmsg *)(nl_msg + off);
    nfg->nfgen_family = AF_INET;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(200);
    off += align4_test(sizeof(struct nfgenmsg));

    const size_t nla_hdr = sizeof(struct nlattr);

    struct nfqnl_msg_packet_hdr ph;
    ph.packet_id = htonl(42);
    ph.hw_protocol = htons(0x0800);
    ph.hook = 4;
    struct nlattr *a1 = (struct nlattr *)(nl_msg + off);
    a1->nla_type = NFQA_PACKET_HDR;
    a1->nla_len = (uint16_t)(nla_hdr + sizeof(ph));
    memcpy(nl_msg + off + nla_hdr, &ph, sizeof(ph));
    off += align4_test(a1->nla_len);

    const uint8_t sample[] = {0x45, 0x00, 0x00, 0x28, 0xAA, 0xBB};
    struct nlattr *a2 = (struct nlattr *)(nl_msg + off);
    a2->nla_type = NFQA_PAYLOAD;
    a2->nla_len = (uint16_t)(nla_hdr + sizeof(sample));
    memcpy(nl_msg + off + nla_hdr, sample, sizeof(sample));
    off += align4_test(a2->nla_len);

    nlh->nlmsg_len = (uint32_t)off;

    struct nfq_packet parsed;
    ASSERT_TRUE(nfq_parse_packet_msg(nl_msg, off, &parsed) == 0);
    ASSERT_TRUE(ntohl(parsed.packet_id_be) == 42U);
    ASSERT_TRUE(parsed.payload_len == sizeof(sample));

    struct nfq_verdict v = {
        .verdict = NF_ACCEPT,
        .modified_payload = sample,
        .modified_len = sizeof(sample)
    };
    uint8_t vbuf[256];
    size_t vlen = 0;
    ASSERT_TRUE(nfq_build_verdict_msg(vbuf, sizeof(vbuf), 200, 7,
                                      parsed.packet_id_be, &v, &vlen) == 0);

    const uint8_t *vh_ptr = vbuf + align4_test(sizeof(struct nlmsghdr)) +
                            align4_test(sizeof(struct nfgenmsg)) + nla_hdr;
    ASSERT_TRUE(read_be32(vh_ptr) == NF_ACCEPT);
    ASSERT_TRUE(read_be32(vh_ptr + 4) == 42U);
}

int main(void) {
    log_set_level(LOG_LEVEL_ERROR);

    RUN_TEST(test_checksum_ipv4_and_corrupt);
    RUN_TEST(test_tls_client_hello_and_sni);
    RUN_TEST(test_http_host_mangling_length_preserving);
    RUN_TEST(test_superonline_preset_tls_bypass);
    RUN_TEST(test_jumbo_packet_heap_split);
    RUN_TEST(test_ipv6_midsni_split_and_fake);
    RUN_TEST(test_http_inplace_accept_modified);
    RUN_TEST(test_cli_preset_and_override);
    RUN_TEST(test_firewall_ruleset_formatting);
    RUN_TEST(test_nfq_netlink_parse_and_verdict);

    printf("\nSummary: %d/%d tests passed.\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
