#ifndef HTTP_H
#define HTTP_H

#ifndef _WIN32
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <sys/types.h>
#endif
#include <pcap.h>

// Whether the bytes start with a supported request method or a response line
int is_http(const u_char *data, int size);

// Parse an HTTP payload carried inside TCP
// src_ip/dst_ip are for logging context
void parse_http(const u_char *data, int size, const char *src_ip, const char *dst_ip,
                unsigned short src_port, unsigned short dst_port);

#endif // HTTP_H
