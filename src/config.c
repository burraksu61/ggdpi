#include "config.h"
#include "firewall.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum long_opt_id {
    OPT_NO_SPLIT = 1000,
    OPT_SPLIT_POS,
    OPT_NO_DISORDER,
    OPT_NO_FAKE,
    OPT_NO_WRONG_CHECKSUM,
    OPT_FAKE_SNI,
    OPT_FAKE_REPEATS,
    OPT_NO_HTTP_HOST_CASE,
    OPT_NO_HTTP_HOST_SPACE,
    OPT_HTTP_HOST_RMSPACE,
    OPT_FWMARK,
    OPT_CONN_PACKETS,
    OPT_FIREWALL,
    OPT_DNS_ADDR,
    OPT_DNS_PORT,
    OPT_NO_DNS_REDIRECT,
    OPT_BLOCK_QUIC,
    OPT_NO_BLOCK_QUIC,
    OPT_EXIT_ON_STDIN_EOF,
    OPT_DRY_RUN
};

void config_init_defaults(struct ggdpi_config *cfg) {
    memset(cfg, 0, sizeof(*cfg));

    cfg->queue_num = GGDPI_DEFAULT_QUEUE;
    cfg->queue_maxlen = GGDPI_DEFAULT_QUEUE_MAXLEN;
    cfg->fwmark = GGDPI_DEFAULT_FWMARK;
    cfg->ports[0] = 80;
    cfg->ports[1] = 443;
    cfg->port_count = 2;
    cfg->conn_packets = GGDPI_DEFAULT_CONN_PACKETS;
    cfg->fw_backend = FW_AUTO;

    cfg->enable_split = false;
    cfg->split_mode = SPLIT_MODE_FIXED;
    cfg->split_pos = GGDPI_DEFAULT_SPLIT_POS;
    cfg->disorder = false;

    cfg->enable_fake = false;
    cfg->fake_ttl = GGDPI_DEFAULT_FAKE_TTL;
    cfg->wrong_checksum = false;
    cfg->fake_repeats = 1;
    snprintf(cfg->fake_sni, sizeof(cfg->fake_sni), "%s", GGDPI_DEFAULT_FAKE_SNI);

    cfg->http_host_case = false;
    cfg->http_host_space = false;
    cfg->http_host_rmspace = false;

    cfg->dns_addr[0] = '\0';
    cfg->dns_port = GGDPI_DEFAULT_DNS_PORT;
    cfg->block_quic = false;

    cfg->exit_on_stdin_eof = false;
    cfg->dry_run = false;
    cfg->verbose = false;
    cfg->quiet = false;
}

int config_apply_preset(struct ggdpi_config *cfg, const char *preset) {
    if (cfg == NULL || preset == NULL) {
        return -1;
    }

    if (strcmp(preset, "superonline") == 0) {
        snprintf(cfg->preset_name, sizeof(cfg->preset_name), "%s", "superonline");
        cfg->enable_fake = true;
        cfg->fake_ttl = 4;
        cfg->wrong_checksum = true;
        cfg->fake_repeats = 1;
        cfg->enable_split = true;
        cfg->split_mode = SPLIT_MODE_FIXED;
        cfg->split_pos = 2;
        cfg->disorder = true;
        cfg->http_host_case = true;
        cfg->http_host_space = true;
        cfg->http_host_rmspace = false;
        snprintf(cfg->dns_addr, sizeof(cfg->dns_addr), "%s", GGDPI_DEFAULT_DNS_ADDR);
        cfg->dns_port = GGDPI_DEFAULT_DNS_PORT;
        cfg->block_quic = true;
        return 0;
    }

    if (strcmp(preset, "superonline-ttl") == 0) {
        snprintf(cfg->preset_name, sizeof(cfg->preset_name), "%s", "superonline-ttl");
        cfg->enable_fake = true;
        cfg->fake_ttl = 3;
        cfg->wrong_checksum = false;
        cfg->fake_repeats = 1;
        cfg->enable_split = true;
        cfg->split_mode = SPLIT_MODE_FIXED;
        cfg->split_pos = 2;
        cfg->disorder = true;
        cfg->http_host_case = true;
        cfg->http_host_space = true;
        cfg->http_host_rmspace = false;
        snprintf(cfg->dns_addr, sizeof(cfg->dns_addr), "%s", GGDPI_DEFAULT_DNS_ADDR);
        cfg->dns_port = GGDPI_DEFAULT_DNS_PORT;
        cfg->block_quic = true;
        return 0;
    }

    if (strcmp(preset, "turktelekom") == 0) {
        snprintf(cfg->preset_name, sizeof(cfg->preset_name), "%s", "turktelekom");
        cfg->enable_fake = true;
        cfg->fake_ttl = 5;
        cfg->wrong_checksum = false;
        cfg->fake_repeats = 1;
        cfg->enable_split = true;
        cfg->split_mode = SPLIT_MODE_FIXED;
        cfg->split_pos = 2;
        cfg->disorder = false;
        cfg->http_host_case = true;
        cfg->http_host_space = true;
        cfg->http_host_rmspace = false;
        snprintf(cfg->dns_addr, sizeof(cfg->dns_addr), "%s", GGDPI_DEFAULT_DNS_ADDR);
        cfg->dns_port = GGDPI_DEFAULT_DNS_PORT;
        cfg->block_quic = true;
        return 0;
    }

    if (strcmp(preset, "minimal") == 0) {
        snprintf(cfg->preset_name, sizeof(cfg->preset_name), "%s", "minimal");
        cfg->enable_fake = false;
        cfg->wrong_checksum = false;
        cfg->enable_split = true;
        cfg->split_mode = SPLIT_MODE_FIXED;
        cfg->split_pos = 2;
        cfg->disorder = false;
        cfg->http_host_case = true;
        cfg->http_host_space = false;
        cfg->http_host_rmspace = false;
        cfg->dns_addr[0] = '\0';
        cfg->block_quic = false;
        return 0;
    }

    return -1;
}

static int parse_u32(const char *str, int base, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (str == NULL || str[0] == '\0') {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(str, &end, base);
    if (errno != 0 || end == str || *end != '\0' || v < min_v || v > max_v) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int parse_ports(const char *arg, struct ggdpi_config *cfg) {
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", arg);

    cfg->port_count = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr);
         tok != NULL;
         tok = strtok_r(NULL, ",", &saveptr)) {
        if (cfg->port_count >= GGDPI_MAX_PORTS) {
            LOG_ERR("Too many ports specified (max %d)", GGDPI_MAX_PORTS);
            return -1;
        }
        uint32_t p = 0;
        if (parse_u32(tok, 10, 1, 65535, &p) < 0) {
            LOG_ERR("Invalid TCP port: '%s'", tok);
            return -1;
        }
        cfg->ports[cfg->port_count++] = (uint16_t)p;
    }

    if (cfg->port_count == 0) {
        LOG_ERR("At least one TCP port must be specified");
        return -1;
    }
    return 0;
}

void config_print_usage(const char *prog_name) {
    printf(
        "ggdpi v%s - Lightweight Linux NFQUEUE DPI Circumvention CLI\n"
        "\n"
        "Usage:\n"
        "  %s [OPTIONS]\n"
        "\n"
        "Presets:\n"
        "  -P, --preset <name>       Apply an ISP preset (subsequent flags override it):\n"
        "                              superonline     Fake (TTL 4 + wrong checksum) + 2B split + disorder + HTTP Host + DNS/QUIC\n"
        "                              superonline-ttl Fake (TTL 3, valid checksum) + 2B split + disorder + HTTP Host + DNS/QUIC\n"
        "                              turktelekom     Fake (TTL 5) + 2B split + HTTP Host + DNS/QUIC\n"
        "                              minimal         2B split + HTTP Host mixed-case (no DNS redirect)\n"
        "\n"
        "DPI Techniques (selectable & combinable):\n"
        "  -s, --split               Fragment TLS ClientHello & HTTP requests\n"
        "      --no-split            Disable fragmentation\n"
        "      --split-pos <val>     Split offset: byte index (default: 2), 'sni', or 'midsni'\n"
        "  -d, --disorder            Send second TCP fragment before first (requires --split)\n"
        "      --no-disorder         Disable fragment disorder\n"
        "  -f, --fake                Inject decoy TLS/HTTP fake packet before real traffic\n"
        "      --no-fake             Disable fake packet injection\n"
        "  -t, --fake-ttl <0-255>    TTL / IPv6 Hop Limit for fake packets (default: 4; implies --fake)\n"
        "  -w, --wrong-checksum      Corrupt TCP checksum on fake packets (implies --fake)\n"
        "      --no-wrong-checksum   Keep valid TCP checksum on fake packets\n"
        "      --fake-sni <host>     Decoy SNI / HTTP Host in fake packets (default: www.google.com)\n"
        "      --fake-repeats <1-5>  Number of fake packets to inject (default: 1)\n"
        "  -c, --http-host-case      Mix case of HTTP Host header ('Host:' -> 'hOsT:')\n"
        "      --no-http-host-case   Disable HTTP Host case mixing\n"
        "  -e, --http-host-space     Add extra space / OWS to HTTP Host header (length-preserving)\n"
        "      --no-http-host-space  Disable HTTP Host space perturbation\n"
        "      --http-host-rmspace   Remove space after 'Host:' ('Host:example.com \\r\\n')\n"
        "\n"
        "Networking & Firewall:\n"
        "  -p, --ports <list>        Comma-separated outgoing TCP ports (default: 80,443)\n"
        "  -q, --queue-num <N>       NFQUEUE queue number (default: 200)\n"
        "      --fwmark <hex|dec>    Packet mark for loop prevention (default: 0x40000000)\n"
        "      --conn-packets <N>    Inspect only first N outgoing packets/flow (default: 12, 0=all)\n"
        "      --firewall <mode>     Firewall backend: auto (default), nftables, iptables, none\n"
        "      --dns-addr <ipv4>     Redirect outgoing port-53 DNS to clean server\n"
        "      --dns-port <port>     Destination port for --dns-addr (default: 5353)\n"
        "      --no-dns-redirect     Disable DNS redirection (override preset)\n"
        "      --block-quic          Reject UDP 443 so browsers & Discord fall back to TCP 443\n"
        "      --no-block-quic       Disable UDP 443 rejection (override preset)\n"
        "\n"
        "General:\n"
        "      --exit-on-stdin-eof   Exit cleanly when stdin closes (used by desktop GUI)\n"
        "      --dry-run             Print active config and firewall rules without applying them\n"
        "  -v, --verbose             Enable verbose debug logging (prints SNI / Host matches)\n"
        "  -Q, --quiet               Show warnings and errors only\n"
        "  -V, --version             Print version and exit\n"
        "  -h, --help                Show this help message\n"
        "\n"
        "Examples:\n"
        "  sudo %s --preset superonline\n"
        "  sudo %s --preset turktelekom -v\n"
        "  %s --preset superonline --dry-run\n",
        GGDPI_VERSION, prog_name, prog_name, prog_name, prog_name);
}

int config_parse_args(struct ggdpi_config *cfg, int argc, char **argv,
                      bool *should_exit, int *exit_code) {
    if (cfg == NULL || should_exit == NULL || exit_code == NULL) {
        return -1;
    }

    *should_exit = false;
    *exit_code = 0;

    static const struct option long_opts[] = {
        {"preset",            required_argument, NULL, 'P'},
        {"split",             no_argument,       NULL, 's'},
        {"no-split",          no_argument,       NULL, OPT_NO_SPLIT},
        {"split-pos",         required_argument, NULL, OPT_SPLIT_POS},
        {"disorder",          no_argument,       NULL, 'd'},
        {"no-disorder",       no_argument,       NULL, OPT_NO_DISORDER},
        {"fake",              no_argument,       NULL, 'f'},
        {"no-fake",           no_argument,       NULL, OPT_NO_FAKE},
        {"fake-ttl",          required_argument, NULL, 't'},
        {"wrong-checksum",    no_argument,       NULL, 'w'},
        {"no-wrong-checksum", no_argument,       NULL, OPT_NO_WRONG_CHECKSUM},
        {"fake-sni",          required_argument, NULL, OPT_FAKE_SNI},
        {"fake-repeats",      required_argument, NULL, OPT_FAKE_REPEATS},
        {"http-host-case",    no_argument,       NULL, 'c'},
        {"no-http-host-case", no_argument,       NULL, OPT_NO_HTTP_HOST_CASE},
        {"http-host-space",   no_argument,       NULL, 'e'},
        {"no-http-host-space",no_argument,       NULL, OPT_NO_HTTP_HOST_SPACE},
        {"http-host-rmspace", no_argument,       NULL, OPT_HTTP_HOST_RMSPACE},
        {"ports",             required_argument, NULL, 'p'},
        {"queue-num",         required_argument, NULL, 'q'},
        {"fwmark",            required_argument, NULL, OPT_FWMARK},
        {"conn-packets",      required_argument, NULL, OPT_CONN_PACKETS},
        {"firewall",          required_argument, NULL, OPT_FIREWALL},
        {"dns-addr",          required_argument, NULL, OPT_DNS_ADDR},
        {"dns-port",          required_argument, NULL, OPT_DNS_PORT},
        {"no-dns-redirect",   no_argument,       NULL, OPT_NO_DNS_REDIRECT},
        {"block-quic",        no_argument,       NULL, OPT_BLOCK_QUIC},
        {"no-block-quic",     no_argument,       NULL, OPT_NO_BLOCK_QUIC},
        {"exit-on-stdin-eof", no_argument,       NULL, OPT_EXIT_ON_STDIN_EOF},
        {"dry-run",           no_argument,       NULL, OPT_DRY_RUN},
        {"verbose",           no_argument,       NULL, 'v'},
        {"quiet",             no_argument,       NULL, 'Q'},
        {"version",           no_argument,       NULL, 'V'},
        {"help",              no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    optind = 1;
    opterr = 1;

    int opt = 0;
    while ((opt = getopt_long(argc, argv, "P:sdft:wcep:q:vQVh", long_opts, NULL)) != -1) {
        uint32_t val = 0;
        switch (opt) {
        case 'P':
            if (config_apply_preset(cfg, optarg) < 0) {
                LOG_ERR("Unknown preset: '%s' (available: superonline, superonline-ttl, turktelekom, minimal)",
                        optarg);
                return -1;
            }
            break;
        case 's':
            cfg->enable_split = true;
            break;
        case OPT_NO_SPLIT:
            cfg->enable_split = false;
            cfg->disorder = false;
            break;
        case OPT_SPLIT_POS:
            cfg->enable_split = true;
            if (strcmp(optarg, "sni") == 0) {
                cfg->split_mode = SPLIT_MODE_SNI;
            } else if (strcmp(optarg, "midsni") == 0) {
                cfg->split_mode = SPLIT_MODE_MIDSNI;
            } else if (parse_u32(optarg, 10, 1, 1400, &val) == 0) {
                cfg->split_mode = SPLIT_MODE_FIXED;
                cfg->split_pos = (uint16_t)val;
            } else {
                LOG_ERR("Invalid --split-pos: '%s' (use 1-1400, 'sni', or 'midsni')", optarg);
                return -1;
            }
            break;
        case 'd':
            cfg->enable_split = true;
            cfg->disorder = true;
            break;
        case OPT_NO_DISORDER:
            cfg->disorder = false;
            break;
        case 'f':
            cfg->enable_fake = true;
            break;
        case OPT_NO_FAKE:
            cfg->enable_fake = false;
            cfg->wrong_checksum = false;
            break;
        case 't':
            if (parse_u32(optarg, 10, 0, 255, &val) < 0) {
                LOG_ERR("Invalid --fake-ttl: '%s' (expected 0-255)", optarg);
                return -1;
            }
            cfg->enable_fake = true;
            cfg->fake_ttl = (uint8_t)val;
            break;
        case 'w':
            cfg->enable_fake = true;
            cfg->wrong_checksum = true;
            break;
        case OPT_NO_WRONG_CHECKSUM:
            cfg->wrong_checksum = false;
            break;
        case OPT_FAKE_SNI:
            if (optarg[0] == '\0' || strlen(optarg) >= sizeof(cfg->fake_sni)) {
                LOG_ERR("Invalid --fake-sni value");
                return -1;
            }
            snprintf(cfg->fake_sni, sizeof(cfg->fake_sni), "%s", optarg);
            break;
        case OPT_FAKE_REPEATS:
            if (parse_u32(optarg, 10, 1, 5, &val) < 0) {
                LOG_ERR("Invalid --fake-repeats: '%s' (expected 1-5)", optarg);
                return -1;
            }
            cfg->enable_fake = true;
            cfg->fake_repeats = (uint8_t)val;
            break;
        case 'c':
            cfg->http_host_case = true;
            break;
        case OPT_NO_HTTP_HOST_CASE:
            cfg->http_host_case = false;
            break;
        case 'e':
            cfg->http_host_space = true;
            cfg->http_host_rmspace = false;
            break;
        case OPT_NO_HTTP_HOST_SPACE:
            cfg->http_host_space = false;
            break;
        case OPT_HTTP_HOST_RMSPACE:
            cfg->http_host_rmspace = true;
            cfg->http_host_space = false;
            break;
        case 'p':
            if (parse_ports(optarg, cfg) < 0) {
                return -1;
            }
            break;
        case 'q':
            if (parse_u32(optarg, 10, 0, 65535, &val) < 0) {
                LOG_ERR("Invalid --queue-num: '%s' (expected 0-65535)", optarg);
                return -1;
            }
            cfg->queue_num = (uint16_t)val;
            break;
        case OPT_FWMARK:
            if (parse_u32(optarg, 0, 1, UINT32_MAX, &val) < 0) {
                LOG_ERR("Invalid --fwmark: '%s' (expected non-zero hex or decimal)", optarg);
                return -1;
            }
            cfg->fwmark = val;
            break;
        case OPT_CONN_PACKETS:
            if (parse_u32(optarg, 10, 0, 1000, &val) < 0) {
                LOG_ERR("Invalid --conn-packets: '%s' (expected 0-1000)", optarg);
                return -1;
            }
            cfg->conn_packets = val;
            break;
        case OPT_FIREWALL:
            if (strcmp(optarg, "auto") == 0) {
                cfg->fw_backend = FW_AUTO;
            } else if (strcmp(optarg, "nftables") == 0) {
                cfg->fw_backend = FW_NFTABLES;
            } else if (strcmp(optarg, "iptables") == 0) {
                cfg->fw_backend = FW_IPTABLES;
            } else if (strcmp(optarg, "none") == 0) {
                cfg->fw_backend = FW_NONE;
            } else {
                LOG_ERR("Invalid --firewall backend: '%s' (use auto, nftables, iptables, none)",
                        optarg);
                return -1;
            }
            break;
        case OPT_DNS_ADDR: {
            struct in_addr tmp_addr;
            if (inet_pton(AF_INET, optarg, &tmp_addr) != 1) {
                LOG_ERR("Invalid --dns-addr IPv4 address: '%s'", optarg);
                return -1;
            }
            snprintf(cfg->dns_addr, sizeof(cfg->dns_addr), "%s", optarg);
            break;
        }
        case OPT_DNS_PORT:
            if (parse_u32(optarg, 10, 1, 65535, &val) < 0) {
                LOG_ERR("Invalid --dns-port: '%s' (expected 1-65535)", optarg);
                return -1;
            }
            cfg->dns_port = (uint16_t)val;
            break;
        case OPT_NO_DNS_REDIRECT:
            cfg->dns_addr[0] = '\0';
            break;
        case OPT_BLOCK_QUIC:
            cfg->block_quic = true;
            break;
        case OPT_NO_BLOCK_QUIC:
            cfg->block_quic = false;
            break;
        case OPT_EXIT_ON_STDIN_EOF:
            cfg->exit_on_stdin_eof = true;
            break;
        case OPT_DRY_RUN:
            cfg->dry_run = true;
            break;
        case 'v':
            cfg->verbose = true;
            cfg->quiet = false;
            break;
        case 'Q':
            cfg->quiet = true;
            cfg->verbose = false;
            break;
        case 'V':
            printf("ggdpi %s\n", GGDPI_VERSION);
            *should_exit = true;
            *exit_code = 0;
            return 0;
        case 'h':
            config_print_usage(argv[0]);
            *should_exit = true;
            *exit_code = 0;
            return 0;
        default:
            return -1;
        }
    }

    if (optind < argc) {
        LOG_ERR("Unexpected positional argument: '%s'", argv[optind]);
        return -1;
    }

    bool any_technique = cfg->enable_split || cfg->enable_fake ||
                         cfg->http_host_case || cfg->http_host_space ||
                         cfg->http_host_rmspace;
    if (!any_technique) {
        LOG_ERR("No DPI circumvention technique enabled. Use --preset superonline or specify flags (e.g. --split --fake).");
        LOG_ERR("Run '%s --help' for usage details.", argv[0]);
        return -1;
    }

    if (cfg->enable_fake && cfg->fake_ttl == 0 && !cfg->wrong_checksum) {
        LOG_WARN("Fake packet enabled with original TTL (0) and valid checksum: consider --fake-ttl 4 or --wrong-checksum.");
    }

    return 0;
}

void config_print_summary(const struct ggdpi_config *cfg) {
    char ports_str[128] = {0};
    size_t off = 0;
    for (size_t i = 0; i < cfg->port_count && off + 8 < sizeof(ports_str); i++) {
        off += (size_t)snprintf(ports_str + off, sizeof(ports_str) - off,
                                "%s%u", i == 0 ? "" : ",", cfg->ports[i]);
    }

    char split_desc[64];
    if (!cfg->enable_split) {
        snprintf(split_desc, sizeof(split_desc), "off");
    } else if (cfg->split_mode == SPLIT_MODE_SNI) {
        snprintf(split_desc, sizeof(split_desc), "sni%s", cfg->disorder ? "+disorder" : "");
    } else if (cfg->split_mode == SPLIT_MODE_MIDSNI) {
        snprintf(split_desc, sizeof(split_desc), "midsni%s", cfg->disorder ? "+disorder" : "");
    } else {
        snprintf(split_desc, sizeof(split_desc), "pos=%u%s",
                 cfg->split_pos, cfg->disorder ? "+disorder" : "");
    }

    char fake_desc[384];
    if (!cfg->enable_fake) {
        snprintf(fake_desc, sizeof(fake_desc), "off");
    } else {
        snprintf(fake_desc, sizeof(fake_desc), "on (ttl=%u, wrong-csum=%s, repeats=%u, sni=%s)",
                 cfg->fake_ttl,
                 cfg->wrong_checksum ? "yes" : "no",
                 cfg->fake_repeats,
                 cfg->fake_sni);
    }

    if (cfg->preset_name[0] != '\0') {
        LOG_INFO("ggdpi v%s starting [preset: %s]", GGDPI_VERSION, cfg->preset_name);
    } else {
        LOG_INFO("ggdpi v%s starting", GGDPI_VERSION);
    }
    LOG_INFO("  Queue: %u | Ports: %s | Firewall: %s | fwmark: 0x%08x | conn-packets: %u",
             cfg->queue_num, ports_str, fw_backend_name(cfg->fw_backend),
             cfg->fwmark, cfg->conn_packets);
    LOG_INFO("  Split: %s | Fake: %s", split_desc, fake_desc);
    LOG_INFO("  HTTP Host: case=%s, space=%s, rmspace=%s",
             cfg->http_host_case ? "on" : "off",
             cfg->http_host_space ? "on" : "off",
             cfg->http_host_rmspace ? "on" : "off");
    if (cfg->dns_addr[0] != '\0') {
        LOG_INFO("  DNS Redirect: %s:%u | Block QUIC (UDP 443): %s",
                 cfg->dns_addr, cfg->dns_port, cfg->block_quic ? "on" : "off");
    } else {
        LOG_INFO("  DNS Redirect: off | Block QUIC (UDP 443): %s",
                 cfg->block_quic ? "on" : "off");
    }
}
