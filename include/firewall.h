#ifndef GGDPI_FIREWALL_H
#define GGDPI_FIREWALL_H

#include "config.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GGDPI_NFT_TABLE_NAME "ggdpi"
#define GGDPI_IPT_CHAIN_NAME "GGDPI"
#define GGDPI_IPT_DNS_CHAIN  "GGDPI_DNS"

struct fw_handle {
    enum fw_backend active_backend;
    uint16_t        queue_num;
    uint32_t        fwmark;
    uint16_t        ports[GGDPI_MAX_PORTS];
    size_t          port_count;
    uint32_t        conn_packets;
    bool            dns_redirect_active;
    bool            block_quic_active;
    bool            installed;
    bool            ip6tables_installed;
};

const char *fw_backend_name(enum fw_backend backend);

int fw_format_nft_ruleset(const struct ggdpi_config *cfg, char *buf, size_t buf_cap);
int fw_format_iptables_summary(const struct ggdpi_config *cfg, char *buf, size_t buf_cap);

int fw_setup(struct fw_handle *fw, const struct ggdpi_config *cfg);
int fw_cleanup(struct fw_handle *fw);

#endif /* GGDPI_FIREWALL_H */
