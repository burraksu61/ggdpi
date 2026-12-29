#ifndef GGDPI_CONFIG_H
#define GGDPI_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GGDPI_VERSION              "0.2.0"
#define GGDPI_DEFAULT_QUEUE        200
#define GGDPI_DEFAULT_QUEUE_MAXLEN 8192
#define GGDPI_DEFAULT_FWMARK       0x40000000U
#define GGDPI_DEFAULT_FAKE_TTL     4
#define GGDPI_DEFAULT_SPLIT_POS    2
#define GGDPI_DEFAULT_CONN_PACKETS 12
#define GGDPI_DEFAULT_FAKE_SNI     "www.google.com"
#define GGDPI_DEFAULT_DNS_ADDR     "208.67.222.222"
#define GGDPI_DEFAULT_DNS_PORT     5353
#define GGDPI_MAX_PORTS            16

enum fw_backend {
    FW_AUTO = 0,
    FW_NFTABLES,
    FW_IPTABLES,
    FW_NONE
};

enum split_mode {
    SPLIT_MODE_FIXED = 0,
    SPLIT_MODE_SNI,
    SPLIT_MODE_MIDSNI
};

struct ggdpi_config {
    uint16_t queue_num;
    uint32_t queue_maxlen;
    uint32_t fwmark;
    uint16_t ports[GGDPI_MAX_PORTS];
    size_t   port_count;
    uint32_t conn_packets;
    enum fw_backend fw_backend;

    char preset_name[32];

    /* TLS / HTTP fragmentation */
    bool            enable_split;
    enum split_mode split_mode;
    uint16_t        split_pos;
    bool            disorder;

    /* Fake packet injection */
    bool    enable_fake;
    uint8_t fake_ttl;
    bool    wrong_checksum;
    uint8_t fake_repeats;
    char    fake_sni[256];

    /* HTTP Host header manipulation */
    bool http_host_case;
    bool http_host_space;
    bool http_host_rmspace;

    /* DNS poisoning bypass & QUIC fallback */
    char     dns_addr[64]; /* IPv4 address for port-53 DNAT; empty = disabled */
    uint16_t dns_port;
    bool     block_quic;   /* Reject UDP 443 for instant TCP 443 fallback */

    /* Runtime flags */
    bool exit_on_stdin_eof;
    bool dry_run;
    bool verbose;
    bool quiet;
};

void config_init_defaults(struct ggdpi_config *cfg);
int  config_apply_preset(struct ggdpi_config *cfg, const char *preset);
int  config_parse_args(struct ggdpi_config *cfg, int argc, char **argv,
                       bool *should_exit, int *exit_code);
void config_print_usage(const char *prog_name);
void config_print_summary(const struct ggdpi_config *cfg);

#endif /* GGDPI_CONFIG_H */
