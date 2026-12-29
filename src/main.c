#include "config.h"
#include "dpi.h"
#include "firewall.h"
#include "log.h"
#include "nfq.h"
#include "raw_socket.h"

#include <linux/netfilter.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_stop_signal = 0;

static void handle_stop_signal(int sig) {
    g_stop = 1;
    g_stop_signal = sig;
}

static int install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) < 0 ||
        sigaction(SIGTERM, &sa, NULL) < 0 ||
        sigaction(SIGHUP, &sa, NULL) < 0) {
        return -1;
    }

    signal(SIGPIPE, SIG_IGN);
    return 0;
}

struct runtime_ctx {
    const struct ggdpi_config *cfg;
    struct raw_sender         *raw;
    struct dpi_stats          *stats;
    uint8_t                   *mod_buf;
    size_t                     mod_cap;
};

static int raw_inject_adapter(void *ctx, const uint8_t *pkt, size_t len) {
    const struct raw_sender *raw = (const struct raw_sender *)ctx;
    return raw_sender_send(raw, pkt, len);
}

static void on_nfq_packet(const struct nfq_packet *pkt,
                          struct nfq_verdict *out_verdict,
                          void *user_ctx) {
    struct runtime_ctx *rctx = (struct runtime_ctx *)user_ctx;

    if ((pkt->mark & rctx->cfg->fwmark) != 0) {
        out_verdict->verdict = NF_ACCEPT;
        return;
    }

    if (pkt->payload == NULL || pkt->payload_len == 0) {
        out_verdict->verdict = NF_ACCEPT;
        return;
    }

    size_t mod_len = 0;
    enum dpi_action act = dpi_process_packet(rctx->cfg, rctx->stats,
                                             pkt->payload, pkt->payload_len,
                                             rctx->mod_buf, rctx->mod_cap,
                                             &mod_len,
                                             raw_inject_adapter, rctx->raw);

    switch (act) {
    case DPI_ACTION_DROP:
        out_verdict->verdict = NF_DROP;
        break;
    case DPI_ACTION_ACCEPT_MODIFIED:
        out_verdict->verdict = NF_ACCEPT;
        out_verdict->modified_payload = rctx->mod_buf;
        out_verdict->modified_len = mod_len;
        break;
    case DPI_ACTION_ACCEPT:
    default:
        out_verdict->verdict = NF_ACCEPT;
        break;
    }
}

static const char *signal_name(int sig) {
    switch (sig) {
    case SIGINT:  return "SIGINT";
    case SIGTERM: return "SIGTERM";
    case SIGHUP:  return "SIGHUP";
    default:      return "SIGNAL";
    }
}

int main(int argc, char **argv) {
    struct ggdpi_config cfg;
    config_init_defaults(&cfg);

    bool should_exit = false;
    int exit_code = 0;
    if (config_parse_args(&cfg, argc, argv, &should_exit, &exit_code) < 0) {
        return 1;
    }
    if (should_exit) {
        return exit_code;
    }

    if (cfg.verbose) {
        log_set_level(LOG_LEVEL_DEBUG);
    } else if (cfg.quiet) {
        log_set_level(LOG_LEVEL_WARN);
    }

    config_print_summary(&cfg);

    if (cfg.dry_run) {
        char rules[2048];
        if (cfg.fw_backend == FW_IPTABLES) {
            if (fw_format_iptables_summary(&cfg, rules, sizeof(rules)) == 0) {
                printf("\n# Dry-run: iptables rules that would be applied:\n%s", rules);
            }
        } else if (cfg.fw_backend == FW_NONE) {
            printf("\n# Dry-run: firewall management disabled (--firewall none)\n");
        } else {
            if (fw_format_nft_ruleset(&cfg, rules, sizeof(rules)) == 0) {
                printf("\n# Dry-run: nftables ruleset that would be applied:\n%s", rules);
            }
        }
        return 0;
    }

    if (install_signal_handlers() < 0) {
        LOG_ERR("Failed to install signal handlers");
        return 1;
    }

    struct raw_sender raw;
    if (raw_sender_init(&raw, cfg.fwmark) < 0) {
        return 1;
    }

    struct nfq_handle nfq;
    if (nfq_open_queue(&nfq, cfg.queue_num, cfg.queue_maxlen) < 0) {
        raw_sender_close(&raw);
        return 1;
    }

    struct fw_handle fw;
    if (fw_setup(&fw, &cfg) < 0) {
        nfq_close_queue(&nfq);
        raw_sender_close(&raw);
        return 1;
    }

    uint8_t *mod_buf = malloc(GGDPI_MAX_PACKET_SIZE);
    if (mod_buf == NULL) {
        LOG_ERR("Failed to allocate packet modification buffer");
        fw_cleanup(&fw);
        nfq_close_queue(&nfq);
        raw_sender_close(&raw);
        return 1;
    }

    struct dpi_stats stats;
    memset(&stats, 0, sizeof(stats));

    struct runtime_ctx rctx = {
        .cfg = &cfg,
        .raw = &raw,
        .stats = &stats,
        .mod_buf = mod_buf,
        .mod_cap = GGDPI_MAX_PACKET_SIZE
    };

    LOG_INFO("Running! Press Ctrl+C (SIGINT) or send SIGTERM to stop and restore firewall rules.");

    int loop_rc = nfq_run_loop(&nfq, &g_stop, cfg.exit_on_stdin_eof, on_nfq_packet, &rctx);

    if (g_stop && g_stop_signal != 0) {
        LOG_INFO("Received signal %d (%s); shutting down...",
                 (int)g_stop_signal, signal_name((int)g_stop_signal));
    }

    fw_cleanup(&fw);
    nfq_close_queue(&nfq);
    raw_sender_close(&raw);
    free(mod_buf);

    LOG_INFO("Session summary: seen=%llu, tls=%llu, http=%llu, fake_sent=%llu, "
             "split_sent=%llu, http_mangled=%llu, errors=%llu",
             (unsigned long long)stats.packets_seen,
             (unsigned long long)stats.tls_client_hellos,
             (unsigned long long)stats.http_requests,
             (unsigned long long)stats.fake_packets_sent,
             (unsigned long long)stats.split_packets_sent,
             (unsigned long long)stats.http_mangled,
             (unsigned long long)stats.inject_errors);

    return (loop_rc == 0) ? 0 : 1;
}
