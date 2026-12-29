#include "firewall.h"
#include "log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

const char *fw_backend_name(enum fw_backend backend) {
    switch (backend) {
    case FW_AUTO:     return "auto";
    case FW_NFTABLES: return "nftables";
    case FW_IPTABLES: return "iptables";
    case FW_NONE:     return "none";
    default:          return "unknown";
    }
}

static bool command_exists(const char *cmd) {
    if (cmd == NULL || cmd[0] == '\0') {
        return false;
    }

    const char *path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        path_env = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    }

    char path_copy[2048];
    snprintf(path_copy, sizeof(path_copy), "%s", path_env);

    char *saveptr = NULL;
    for (char *dir = strtok_r(path_copy, ":", &saveptr);
         dir != NULL;
         dir = strtok_r(NULL, ":", &saveptr)) {
        char candidate[4096];
        int n = snprintf(candidate, sizeof(candidate), "%s/%s", dir, cmd);
        if (n > 0 && (size_t)n < sizeof(candidate) && access(candidate, X_OK) == 0) {
            return true;
        }
    }

    return false;
}

static int run_cmd(const char *const argv[], const char *stdin_data, bool quiet_stderr) {
    int pipefd[2] = {-1, -1};
    if (stdin_data != NULL) {
        if (pipe(pipefd) < 0) {
            LOG_ERR("pipe() failed: %s", strerror(errno));
            return -1;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        LOG_ERR("fork() failed for %s: %s", argv[0], strerror(errno));
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        if (stdin_data != NULL) {
            close(pipefd[1]);
            if (dup2(pipefd[0], STDIN_FILENO) < 0) {
                _exit(126);
            }
            close(pipefd[0]);
        }

        if (quiet_stderr) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                (void)dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }

        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }

    if (stdin_data != NULL) {
        close(pipefd[0]);
        size_t len = strlen(stdin_data);
        size_t written = 0;
        while (written < len) {
            ssize_t w = write(pipefd[1], stdin_data + written, len - written);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            written += (size_t)w;
        }
        close(pipefd[1]);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }
    return -1;
}

static void flush_dns_caches(void) {
    if (command_exists("resolvectl")) {
        const char *argv[] = {"resolvectl", "flush-caches", NULL};
        if (run_cmd(argv, NULL, true) == 0) {
            LOG_DBG("Flushed systemd-resolved DNS cache");
        }
    }
}

static int format_nft_ruleset_internal(uint16_t queue_num, uint32_t fwmark,
                                       const uint16_t *ports, size_t port_count,
                                       uint32_t conn_packets,
                                       const char *dns_addr, uint16_t dns_port,
                                       bool block_quic,
                                       char *buf, size_t buf_cap) {
    char port_expr[256];
    if (port_count == 0) {
        snprintf(port_expr, sizeof(port_expr), "{ 80, 443 }");
    } else if (port_count == 1) {
        snprintf(port_expr, sizeof(port_expr), "%u", ports[0]);
    } else {
        size_t off = 0;
        off += (size_t)snprintf(port_expr + off, sizeof(port_expr) - off, "{ ");
        for (size_t i = 0; i < port_count && off + 16 < sizeof(port_expr); i++) {
            off += (size_t)snprintf(port_expr + off, sizeof(port_expr) - off,
                                    "%s%u", i == 0 ? "" : ", ", ports[i]);
        }
        snprintf(port_expr + off, sizeof(port_expr) - off, " }");
    }

    char ct_expr[64];
    if (conn_packets > 0) {
        snprintf(ct_expr, sizeof(ct_expr), "ct original packets 1-%u ", conn_packets);
    } else {
        ct_expr[0] = '\0';
    }

    bool has_dns = (dns_addr != NULL && dns_addr[0] != '\0');

    char dns_chain[512];
    if (has_dns) {
        snprintf(dns_chain, sizeof(dns_chain),
                 "    chain nat_output {\n"
                 "        type nat hook output priority dstnat; policy accept;\n"
                 "        ip daddr != 127.0.0.0/8 udp dport 53 dnat ip to %s:%u\n"
                 "        ip daddr != 127.0.0.0/8 tcp dport 53 dnat ip to %s:%u\n"
                 "    }\n",
                 dns_addr, dns_port, dns_addr, dns_port);
    } else {
        dns_chain[0] = '\0';
    }

    char filter_chain[512];
    if (block_quic || has_dns) {
        size_t foff = 0;
        foff += (size_t)snprintf(
            filter_chain + foff, sizeof(filter_chain) - foff,
            "    chain filter_output {\n"
            "        type filter hook output priority filter; policy accept;\n");
        if (has_dns) {
            /* Prevent poisoned ISP IPv6 DNS leaks so resolver uses redirected IPv4 DNS */
            foff += (size_t)snprintf(
                filter_chain + foff, sizeof(filter_chain) - foff,
                "        ip6 daddr != ::1 udp dport 53 reject\n"
                "        ip6 daddr != ::1 tcp dport 53 reject\n");
        }
        if (block_quic) {
            foff += (size_t)snprintf(
                filter_chain + foff, sizeof(filter_chain) - foff,
                "        oifname != \"lo\" udp dport 443 reject\n");
        }
        snprintf(filter_chain + foff, sizeof(filter_chain) - foff, "    }\n");
    } else {
        filter_chain[0] = '\0';
    }

    int n = snprintf(buf, buf_cap,
                     "table inet %s\n"
                     "delete table inet %s\n"
                     "table inet %s {\n"
                     "    chain postrouting {\n"
                     "        type filter hook postrouting priority mangle; policy accept;\n"
                     "        oifname != \"lo\" meta mark & 0x%x == 0 tcp dport %s "
                     "tcp flags & (fin|syn|rst) == 0 %s"
                     "queue flags bypass to %u\n"
                     "    }\n"
                     "%s%s"
                     "}\n",
                     GGDPI_NFT_TABLE_NAME,
                     GGDPI_NFT_TABLE_NAME,
                     GGDPI_NFT_TABLE_NAME,
                     fwmark,
                     port_expr,
                     ct_expr,
                     queue_num,
                     dns_chain,
                     filter_chain);

    if (n <= 0 || (size_t)n >= buf_cap) {
        return -1;
    }
    return 0;
}

int fw_format_nft_ruleset(const struct ggdpi_config *cfg, char *buf, size_t buf_cap) {
    if (cfg == NULL || buf == NULL || buf_cap == 0) {
        return -1;
    }
    return format_nft_ruleset_internal(cfg->queue_num, cfg->fwmark,
                                       cfg->ports, cfg->port_count,
                                       cfg->conn_packets,
                                       cfg->dns_addr, cfg->dns_port,
                                       cfg->block_quic,
                                       buf, buf_cap);
}

int fw_format_iptables_summary(const struct ggdpi_config *cfg, char *buf, size_t buf_cap) {
    if (cfg == NULL || buf == NULL || buf_cap == 0) {
        return -1;
    }

    size_t off = 0;
    off += (size_t)snprintf(buf + off, buf_cap - off,
                            "iptables -t mangle -N %s\n"
                            "iptables -t mangle -A %s -o lo -j RETURN\n"
                            "iptables -t mangle -A %s -m mark --mark 0x%x/0x%x -j RETURN\n",
                            GGDPI_IPT_CHAIN_NAME,
                            GGDPI_IPT_CHAIN_NAME,
                            GGDPI_IPT_CHAIN_NAME,
                            cfg->fwmark, cfg->fwmark);

    for (size_t i = 0; i < cfg->port_count && off < buf_cap; i++) {
        if (cfg->conn_packets > 0) {
            off += (size_t)snprintf(
                buf + off, buf_cap - off,
                "iptables -t mangle -A %s -p tcp --dport %u ! --syn "
                "-m connbytes --connbytes 1:%u --connbytes-mode packets --connbytes-dir original "
                "-j NFQUEUE --queue-num %u --queue-bypass\n",
                GGDPI_IPT_CHAIN_NAME, cfg->ports[i], cfg->conn_packets, cfg->queue_num);
        } else {
            off += (size_t)snprintf(
                buf + off, buf_cap - off,
                "iptables -t mangle -A %s -p tcp --dport %u ! --syn "
                "-j NFQUEUE --queue-num %u --queue-bypass\n",
                GGDPI_IPT_CHAIN_NAME, cfg->ports[i], cfg->queue_num);
        }
    }

    if (off < buf_cap) {
        off += (size_t)snprintf(buf + off, buf_cap - off,
                                "iptables -t mangle -I POSTROUTING 1 -j %s\n",
                                GGDPI_IPT_CHAIN_NAME);
    }

    if (cfg->dns_addr[0] != '\0' && off < buf_cap) {
        off += (size_t)snprintf(
            buf + off, buf_cap - off,
            "iptables -t nat -N %s\n"
            "iptables -t nat -A %s ! -d 127.0.0.0/8 -p udp --dport 53 -j DNAT --to-destination %s:%u\n"
            "iptables -t nat -A %s ! -d 127.0.0.0/8 -p tcp --dport 53 -j DNAT --to-destination %s:%u\n"
            "iptables -t nat -I OUTPUT 1 -j %s\n",
            GGDPI_IPT_DNS_CHAIN,
            GGDPI_IPT_DNS_CHAIN, cfg->dns_addr, cfg->dns_port,
            GGDPI_IPT_DNS_CHAIN, cfg->dns_addr, cfg->dns_port,
            GGDPI_IPT_DNS_CHAIN);
    }

    if (cfg->block_quic && off < buf_cap) {
        off += (size_t)snprintf(
            buf + off, buf_cap - off,
            "iptables -t filter -I OUTPUT 1 ! -o lo -p udp --dport 443 -j REJECT\n");
    }

    return (off < buf_cap) ? 0 : -1;
}

static int fw_cleanup_iptables_tool(const char *tool) {
    const char *del_jump[] = {tool, "-t", "mangle", "-D", "POSTROUTING", "-j", GGDPI_IPT_CHAIN_NAME, NULL};
    const char *flush_ch[] = {tool, "-t", "mangle", "-F", GGDPI_IPT_CHAIN_NAME, NULL};
    const char *del_ch[]   = {tool, "-t", "mangle", "-X", GGDPI_IPT_CHAIN_NAME, NULL};

    for (int i = 0; i < 4; i++) {
        if (run_cmd(del_jump, NULL, true) != 0) {
            break;
        }
    }
    (void)run_cmd(flush_ch, NULL, true);
    (void)run_cmd(del_ch, NULL, true);
    return 0;
}

static int fw_cleanup_iptables_dns(void) {
    const char *del_jump[] = {"iptables", "-t", "nat", "-D", "OUTPUT", "-j", GGDPI_IPT_DNS_CHAIN, NULL};
    const char *flush_ch[] = {"iptables", "-t", "nat", "-F", GGDPI_IPT_DNS_CHAIN, NULL};
    const char *del_ch[]   = {"iptables", "-t", "nat", "-X", GGDPI_IPT_DNS_CHAIN, NULL};
    for (int i = 0; i < 4; i++) {
        if (run_cmd(del_jump, NULL, true) != 0) {
            break;
        }
    }
    (void)run_cmd(flush_ch, NULL, true);
    (void)run_cmd(del_ch, NULL, true);
    return 0;
}

static int fw_setup_iptables_dns(const struct ggdpi_config *cfg) {
    fw_cleanup_iptables_dns();
    if (cfg->dns_addr[0] == '\0') {
        return 0;
    }

    char dest[96];
    snprintf(dest, sizeof(dest), "%s:%u", cfg->dns_addr, cfg->dns_port);

    const char *new_ch[] = {"iptables", "-t", "nat", "-N", GGDPI_IPT_DNS_CHAIN, NULL};
    const char *udp_r[]  = {"iptables", "-t", "nat", "-A", GGDPI_IPT_DNS_CHAIN,
                            "!", "-d", "127.0.0.0/8", "-p", "udp", "--dport", "53",
                            "-j", "DNAT", "--to-destination", dest, NULL};
    const char *tcp_r[]  = {"iptables", "-t", "nat", "-A", GGDPI_IPT_DNS_CHAIN,
                            "!", "-d", "127.0.0.0/8", "-p", "tcp", "--dport", "53",
                            "-j", "DNAT", "--to-destination", dest, NULL};
    const char *jump_r[] = {"iptables", "-t", "nat", "-I", "OUTPUT", "1", "-j", GGDPI_IPT_DNS_CHAIN, NULL};

    if (run_cmd(new_ch, NULL, false) != 0 ||
        run_cmd(udp_r, NULL, false) != 0 ||
        run_cmd(tcp_r, NULL, false) != 0 ||
        run_cmd(jump_r, NULL, false) != 0) {
        fw_cleanup_iptables_dns();
        return -1;
    }
    return 0;
}

static void fw_cleanup_iptables_quic(const char *tool) {
    const char *del_q[] = {tool, "-t", "filter", "-D", "OUTPUT", "!", "-o", "lo",
                           "-p", "udp", "--dport", "443", "-j", "REJECT", NULL};
    for (int i = 0; i < 4; i++) {
        if (run_cmd(del_q, NULL, true) != 0) {
            break;
        }
    }
}

static int fw_setup_iptables_tool(const char *tool, const struct ggdpi_config *cfg) {
    fw_cleanup_iptables_tool(tool);

    const char *new_ch[] = {tool, "-t", "mangle", "-N", GGDPI_IPT_CHAIN_NAME, NULL};
    if (run_cmd(new_ch, NULL, false) != 0) {
        return -1;
    }

    const char *skip_lo[] = {tool, "-t", "mangle", "-A", GGDPI_IPT_CHAIN_NAME, "-o", "lo", "-j", "RETURN", NULL};
    if (run_cmd(skip_lo, NULL, false) != 0) {
        fw_cleanup_iptables_tool(tool);
        return -1;
    }

    char mark_str[40];
    snprintf(mark_str, sizeof(mark_str), "0x%x/0x%x", cfg->fwmark, cfg->fwmark);
    const char *skip_mark[] = {
        tool, "-t", "mangle", "-A", GGDPI_IPT_CHAIN_NAME,
        "-m", "mark", "--mark", mark_str, "-j", "RETURN", NULL
    };
    if (run_cmd(skip_mark, NULL, false) != 0) {
        fw_cleanup_iptables_tool(tool);
        return -1;
    }

    char qnum_str[16];
    snprintf(qnum_str, sizeof(qnum_str), "%u", cfg->queue_num);

    char cb_range[32];
    snprintf(cb_range, sizeof(cb_range), "1:%u", cfg->conn_packets);

    for (size_t i = 0; i < cfg->port_count; i++) {
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", cfg->ports[i]);

        int rc = -1;
        if (cfg->conn_packets > 0) {
            const char *rule_cb[] = {
                tool, "-t", "mangle", "-A", GGDPI_IPT_CHAIN_NAME,
                "-p", "tcp", "--dport", port_str, "!", "--syn",
                "-m", "connbytes", "--connbytes", cb_range,
                "--connbytes-mode", "packets", "--connbytes-dir", "original",
                "-j", "NFQUEUE", "--queue-num", qnum_str, "--queue-bypass", NULL
            };
            rc = run_cmd(rule_cb, NULL, true);
        }

        if (rc != 0) {
            const char *rule_plain[] = {
                tool, "-t", "mangle", "-A", GGDPI_IPT_CHAIN_NAME,
                "-p", "tcp", "--dport", port_str, "!", "--syn",
                "-j", "NFQUEUE", "--queue-num", qnum_str, "--queue-bypass", NULL
            };
            if (run_cmd(rule_plain, NULL, false) != 0) {
                fw_cleanup_iptables_tool(tool);
                return -1;
            }
        }
    }

    const char *add_jump[] = {
        tool, "-t", "mangle", "-I", "POSTROUTING", "1", "-j", GGDPI_IPT_CHAIN_NAME, NULL
    };
    if (run_cmd(add_jump, NULL, false) != 0) {
        fw_cleanup_iptables_tool(tool);
        return -1;
    }

    return 0;
}

int fw_setup(struct fw_handle *fw, const struct ggdpi_config *cfg) {
    if (fw == NULL || cfg == NULL) {
        return -1;
    }

    memset(fw, 0, sizeof(*fw));
    fw->queue_num = cfg->queue_num;
    fw->fwmark = cfg->fwmark;
    fw->port_count = cfg->port_count;
    memcpy(fw->ports, cfg->ports, sizeof(fw->ports));
    fw->conn_packets = cfg->conn_packets;

    enum fw_backend chosen = cfg->fw_backend;
    if (chosen == FW_NONE) {
        fw->active_backend = FW_NONE;
        LOG_INFO("Firewall management disabled (--firewall none); manage NFQUEUE rules manually");
        return 0;
    }

    if (chosen == FW_AUTO) {
        if (command_exists("nft")) {
            chosen = FW_NFTABLES;
        } else if (command_exists("iptables")) {
            chosen = FW_IPTABLES;
        } else {
            LOG_ERR("Neither 'nft' (nftables) nor 'iptables' found in PATH");
            return -1;
        }
    }

    if (chosen == FW_NFTABLES) {
        if (!command_exists("nft")) {
            LOG_ERR("'nft' command not found (install nftables: pacman -S nftables)");
            return -1;
        }

        char ruleset[2048];
        if (fw_format_nft_ruleset(cfg, ruleset, sizeof(ruleset)) < 0) {
            LOG_ERR("Failed to format nftables ruleset");
            return -1;
        }

        const char *nft_argv[] = {"nft", "-f", "-", NULL};
        int rc = run_cmd(nft_argv, ruleset, cfg->conn_packets > 0);
        if (rc != 0 && cfg->conn_packets > 0) {
            LOG_WARN("nftables rule with conntrack packet limit failed; retrying without conntrack filter");
            if (format_nft_ruleset_internal(cfg->queue_num, cfg->fwmark,
                                            cfg->ports, cfg->port_count, 0,
                                            cfg->dns_addr, cfg->dns_port,
                                            cfg->block_quic,
                                            ruleset, sizeof(ruleset)) == 0) {
                rc = run_cmd(nft_argv, ruleset, false);
            }
        }

        if (rc != 0) {
            LOG_ERR("Failed to install nftables table 'inet %s' (root/CAP_NET_ADMIN required)",
                    GGDPI_NFT_TABLE_NAME);
            return -1;
        }

        fw->active_backend = FW_NFTABLES;
        fw->dns_redirect_active = (cfg->dns_addr[0] != '\0');
        fw->block_quic_active = cfg->block_quic;
        fw->installed = true;
        if (fw->dns_redirect_active) {
            flush_dns_caches();
            LOG_INFO("Installed nftables rules (table inet %s -> queue %u, DNS -> %s:%u, QUIC block=%s)",
                     GGDPI_NFT_TABLE_NAME, cfg->queue_num,
                     cfg->dns_addr, cfg->dns_port,
                     cfg->block_quic ? "on" : "off");
        } else {
            LOG_INFO("Installed nftables rules (table inet %s -> queue %u with bypass)",
                     GGDPI_NFT_TABLE_NAME, cfg->queue_num);
        }
        return 0;
    }

    if (chosen == FW_IPTABLES) {
        if (!command_exists("iptables")) {
            LOG_ERR("'iptables' command not found");
            return -1;
        }

        if (fw_setup_iptables_tool("iptables", cfg) != 0) {
            LOG_ERR("Failed to install iptables mangle/%s chain", GGDPI_IPT_CHAIN_NAME);
            return -1;
        }

        fw->active_backend = FW_IPTABLES;
        fw->installed = true;

        if (cfg->dns_addr[0] != '\0') {
            if (fw_setup_iptables_dns(cfg) == 0) {
                fw->dns_redirect_active = true;
                flush_dns_caches();
            } else {
                LOG_WARN("iptables DNS redirect setup failed; continuing without DNS NAT");
            }
        }

        if (cfg->block_quic) {
            const char *add_q[] = {"iptables", "-t", "filter", "-I", "OUTPUT", "1",
                                   "!", "-o", "lo", "-p", "udp", "--dport", "443",
                                   "-j", "REJECT", NULL};
            if (run_cmd(add_q, NULL, true) == 0) {
                fw->block_quic_active = true;
            }
        }

        if (command_exists("ip6tables")) {
            if (fw_setup_iptables_tool("ip6tables", cfg) == 0) {
                fw->ip6tables_installed = true;
                if (cfg->block_quic) {
                    const char *add_q6[] = {"ip6tables", "-t", "filter", "-I", "OUTPUT", "1",
                                            "!", "-o", "lo", "-p", "udp", "--dport", "443",
                                            "-j", "REJECT", NULL};
                    (void)run_cmd(add_q6, NULL, true);
                }
            } else {
                LOG_WARN("ip6tables setup skipped/failed; IPv4 iptables rules are active");
            }
        }

        LOG_INFO("Installed iptables rules (mangle/%s -> queue %u with bypass)",
                 GGDPI_IPT_CHAIN_NAME, cfg->queue_num);
        return 0;
    }

    return -1;
}

int fw_cleanup(struct fw_handle *fw) {
    if (fw == NULL || !fw->installed) {
        return 0;
    }

    int rc = 0;

    if (fw->active_backend == FW_NFTABLES) {
        char cleanup_script[128];
        snprintf(cleanup_script, sizeof(cleanup_script),
                 "table inet %s\ndelete table inet %s\n",
                 GGDPI_NFT_TABLE_NAME, GGDPI_NFT_TABLE_NAME);

        const char *nft_argv[] = {"nft", "-f", "-", NULL};
        rc = run_cmd(nft_argv, cleanup_script, false);
        if (rc == 0) {
            LOG_INFO("Removed nftables table 'inet %s' cleanly", GGDPI_NFT_TABLE_NAME);
        } else {
            LOG_ERR("Failed to remove nftables table 'inet %s' (run: sudo nft delete table inet %s)",
                    GGDPI_NFT_TABLE_NAME, GGDPI_NFT_TABLE_NAME);
        }
    } else if (fw->active_backend == FW_IPTABLES) {
        fw_cleanup_iptables_tool("iptables");
        if (fw->dns_redirect_active) {
            fw_cleanup_iptables_dns();
        }
        if (fw->block_quic_active) {
            fw_cleanup_iptables_quic("iptables");
        }
        if (fw->ip6tables_installed) {
            fw_cleanup_iptables_tool("ip6tables");
            if (fw->block_quic_active) {
                fw_cleanup_iptables_quic("ip6tables");
            }
        }
        LOG_INFO("Removed iptables chain 'mangle/%s' cleanly", GGDPI_IPT_CHAIN_NAME);
    }

    if (fw->dns_redirect_active) {
        flush_dns_caches();
    }

    fw->installed = false;
    fw->ip6tables_installed = false;
    fw->dns_redirect_active = false;
    fw->block_quic_active = false;
    return rc;
}
