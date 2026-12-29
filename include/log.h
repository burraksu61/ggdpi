#ifndef GGDPI_LOG_H
#define GGDPI_LOG_H

#include <stdarg.h>

enum ggdpi_log_level {
    LOG_LEVEL_ERROR = 0,
    LOG_LEVEL_WARN  = 1,
    LOG_LEVEL_INFO  = 2,
    LOG_LEVEL_DEBUG = 3
};

void log_set_level(enum ggdpi_log_level level);
enum ggdpi_log_level log_get_level(void);

void log_msg(enum ggdpi_log_level level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#define LOG_ERR(...)  log_msg(LOG_LEVEL_ERROR, __VA_ARGS__)
#define LOG_WARN(...) log_msg(LOG_LEVEL_WARN,  __VA_ARGS__)
#define LOG_INFO(...) log_msg(LOG_LEVEL_INFO,  __VA_ARGS__)
#define LOG_DBG(...)  log_msg(LOG_LEVEL_DEBUG, __VA_ARGS__)

#endif /* GGDPI_LOG_H */
