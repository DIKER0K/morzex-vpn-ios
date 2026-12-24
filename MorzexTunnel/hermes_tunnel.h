#ifndef HERMES_TUNNEL_H
#define HERMES_TUNNEL_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int hmt_start(const char *ws_url, const char *sni, const char *token, uint16_t socks_port);
void hmt_stop(void);
int hmt_connected(void);
void hmt_write_packet(const uint8_t *buf, int len);
int hmt_read_packet(uint8_t *buf, int max);
int hmt_last_error(char *buf, int max);
#ifdef __cplusplus
}
#endif
#endif
