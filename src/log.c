#include "log.h"

#include <stdio.h>
#include <time.h>

static enum ggdpi_log_level g_log_level = LOG_LEVEL_INFO;

void log_set_level(enum ggdpi_log_level level) {
    g_log_level = level;
}

enum ggdpi_log_level log_get_level(void) {
    return g_log_level;
}

static const char *level_tag(enum ggdpi_log_level level) {
    switch (level) {
    case LOG_LEVEL_ERROR: return "ERR";
    case LOG_LEVEL_WARN:  return "WRN";
    case LOG_LEVEL_INFO:  return "INF";
    case LOG_LEVEL_DEBUG: return "DBG";
    default:              return "LOG";
    }
}

void log_msg(enum ggdpi_log_level level, const char *fmt, ...) {
    if (level > g_log_level) {
        return;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    char ts[16] = "00:00:00";

    if (localtime_r(&now, &tm_now) != NULL) {
        strftime(ts, sizeof(ts), "%H:%M:%S", &tm_now);
    }

    fprintf(stderr, "[%s] [%s] ", ts, level_tag(level));

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);

    fputc('\n', stderr);
    fflush(stderr);
}
