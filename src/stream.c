#include "stream.h"
#include "http.h"
#include "https.h"
#include "dns.h"
#include "security.h"
#include "stats.h"
#include "os_compat.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>
/* shortcut: every packet scans all flows, use a hash table before raising this much further. */
#define FLOWS 256
#define WINDOW 65536
/* Analysis-thread-owned directional windows. First observed overlaps win; conflicting overlap
 * retires the flow. */
typedef struct {
    int used, kind, saw_syn, encrypted, skipping;
    int ready, scanned; /* contiguous bytes held; bytes already searched for a header end */
    char src[64], dst[64];
    uint16_t sport, dport;
    uint32_t next, context, syn_seq, body;
    uint32_t turns, head; /* requests or final replies seen; turn that answers a HEAD */
    int64_t last;
    unsigned char *data, *present, *handshake;
    size_t hslen;
} Flow;
static Flow flows[FLOWS];
static void retire(Flow *f) {
    free(f->data);
    free(f->present);
    free(f->handshake);
    memset(f, 0, sizeof(*f));
}
void stream_cleanup(void) {
    for (int i = 0; i < FLOWS; i++)
        retire(&flows[i]);
}
static int find_header(const unsigned char *p, int n, int scanned) {
    for (int i = scanned > 3 ? scanned - 3 : 0; i + 4 <= n; i++)
        if (!memcmp(p + i, "\r\n\r\n", 4))
            return i + 4;
    return 0;
}
static int http_length(const unsigned char *p, int header) {
    int content = 0, seen = 0, response = !memcmp(p, "HTTP/", 5);
    if (response) {
        if (header < 12)
            return -1;
        int status = (p[9] - '0') * 100 + (p[10] - '0') * 10 + p[11] - '0';
        /* These never carry a body, even when Content-Length describes one. */
        if (status < 200 || status == 204 || status == 304)
            return header;
    }
    for (int i = 0; i < header;) {
        int e = i;
        while (e + 1 < header && !(p[e] == '\r' && p[e + 1] == '\n'))
            e++;
        if (e - i >= 15 && !strncasecmp_compat((const char *)p + i, "Content-Length:", 15)) {
            if (seen++)
                return -1;
            int j = i + 15;
            while (j < e && (p[j] == ' ' || p[j] == '\t'))
                j++;
            int value = 0, digits = 0;
            while (j < e && p[j] >= '0' && p[j] <= '9') {
                if (value > (INT_MAX - 2 * WINDOW - 9) / 10)
                    return -1;
                value = value * 10 + p[j++] - '0';
                digits++;
            }
            while (j < e && (p[j] == ' ' || p[j] == '\t'))
                j++;
            if (!digits || j != e)
                return -1;
            content = value;
        }
        if (e - i >= 18 && !strncasecmp_compat((const char *)p + i, "Transfer-Encoding:", 18))
            return -1;
        i = e + 2;
    }
    /* Close-delimited HTTP responses cannot be split into messages safely. */
    if (response && !seen)
        return -1;
    return header + content;
}
/* Only the request shows that a reply's Content-Length describes a body that is not sent.
 * shortcut: remembers one HEAD per connection, use a queue if clients pipeline several. */
static void expect_head_reply(const Flow *f) {
    for (int i = 0; i < FLOWS; i++) {
        Flow *r = &flows[i];
        if (r->saw_syn && f->saw_syn && r->context == f->context && r->sport == f->dport &&
            r->dport == f->sport && !strcmp(r->src, f->dst) && !strcmp(r->dst, f->src))
            r->head = f->turns;
    }
}
static int messages(Flow *f, int n) {
    int used = 0;
    while (used < n) {
        unsigned char *p = f->data + used;
        int remain = n - used, length = 0;
        if (!f->kind) {
            if (f->sport == 53 || f->dport == 53)
                f->kind = 1;
            else if (f->sport == 443 || f->dport == 443 || f->sport == 8443 || f->dport == 8443)
                f->kind = 2;
            else if (f->sport == 80 || f->dport == 80 || f->sport == 8080 || f->dport == 8080 ||
                     f->sport == 8000 || f->dport == 8000)
                f->kind = 3;
            else if (remain >= 5 && p[0] >= 20 && p[0] <= 24 && p[1] == 3)
                f->kind = 2;
            else if (is_http(p, remain))
                f->kind = 3;
            else {
                if (remain >= 16)
                    return -1;
                break;
            }
        }
        if (f->kind == 1) {
            if (remain < 2)
                break;
            length = 2 + ((int)p[0] << 8) + p[1];
            if (length < 14 || length > WINDOW)
                return -1;
            if (length > remain)
                break;
            security_set_peer(f->src, f->dst);
            parse_dns(p + 2, length - 2);
        } else if (f->kind == 2) {
            if (remain < 5)
                break;
            length = 5 + ((int)p[3] << 8) + p[4];
            if (length > WINDOW || p[0] < 20 || p[0] > 24 || p[1] != 3)
                return -1;
            if (length > remain)
                break;
            if (p[0] == 20)
                f->encrypted = 1; /* later handshake records are ciphertext */
            if (p[0] == 22 && !f->encrypted) {
                int payload = length - 5;
                if (f->hslen + (size_t)payload > WINDOW)
                    return -1;
                if (!f->handshake) {
                    f->handshake = malloc(WINDOW);
                    if (!f->handshake) {
                        stats_note("allocation_drops");
                        return -2;
                    }
                }
                memcpy(f->handshake + f->hslen, p + 5, (size_t)payload);
                f->hslen += (size_t)payload;
                while (f->hslen >= 4) {
                    size_t hlen = 4 + ((size_t)f->handshake[1] << 16) +
                                  ((size_t)f->handshake[2] << 8) + f->handshake[3];
                    if (hlen > WINDOW - 5)
                        return -1;
                    if (hlen > f->hslen)
                        break;
                    unsigned char *record = malloc(hlen + 5);
                    if (!record) {
                        stats_note("allocation_drops");
                        return -2;
                    }
                    record[0] = 22;
                    record[1] = 3;
                    record[2] = p[2];
                    record[3] = (unsigned char)(hlen >> 8);
                    record[4] = (unsigned char)hlen;
                    memcpy(record + 5, f->handshake, hlen);
                    parse_https(record, (int)hlen + 5, f->src, f->dst, f->sport, f->dport);
                    free(record);
                    f->hslen -= hlen;
                    memmove(f->handshake, f->handshake + hlen, f->hslen);
                }
            } else
                parse_https(p, length, f->src, f->dst, f->sport, f->dport);
        } else {
            int header = find_header(p, remain, f->scanned);
            if (!header) {
                f->scanned = remain;
                break;
            }
            int reply = !memcmp(p, "HTTP/", 5), interim = reply && header >= 12 && p[9] == '1';
            length = reply && !interim && f->turns + 1 == f->head ? header : http_length(p, header);
            if (length < 0)
                return -1;
            if (length > remain && length <= WINDOW)
                break;
            f->turns += !interim;
            if (!memcmp(p, "HEAD ", 5))
                expect_head_reply(f);
            if (length > WINDOW) {
                /* Too large to buffer: resume at the message that follows the body. */
                stats_note("unsupported");
                f->body = f->next + (uint32_t)(used + header);
                f->skipping = 1;
                f->scanned = 0;
                return used + length;
            }
            parse_http(p, length, f->src, f->dst, f->sport, f->dport);
        }
        used += length;
        f->scanned = 0;
    }
    return used;
}
void stream_feed(const unsigned char *p, int n, const char *src, const char *dst, uint16_t sp,
                 uint16_t dp, uint32_t seq, unsigned flags) {
    int64_t now = security_time_us();
    Flow *f = NULL, *vacant = NULL, *syn_only = NULL, *oldest = NULL;
    uint32_t context = security_context_id();
    for (int i = 0; i < FLOWS; i++) {
        Flow *a = &flows[i];
        if (a->used && now - a->last > 120000000) {
            if (a->hslen)
                stats_note("incomplete");
            retire(a);
        }
        if (a->used && a->context == context && a->sport == sp && a->dport == dp &&
            !strcmp(a->src, src) && !strcmp(a->dst, dst))
            f = a;
        if (!a->used)
            vacant = a;
        else {
            if (!oldest || a->last < oldest->last)
                oldest = a;
            if (!a->data && (!syn_only || a->last < syn_only->last))
                syn_only = a;
        }
    }
    if (flags & 4) {
        if (f)
            retire(f);
        return;
    }
    /* A fresh handshake can reuse a tuple before the old window expires. A
     * retransmission of the same SYN must retain the current window. */
    if (f && (flags & 2) && (!f->saw_syn || f->syn_seq != seq)) {
        retire(f);
        vacant = f;
        f = NULL;
    }
    if (!f) {
        if (n == 0 && !(flags & 2))
            return;
        /* SYN-only traffic can reuse idle handshake slots, but cannot displace payload flows.
         * Payload displaces only a flow idle for 10s: evicting live flows loses all of them. */
        f = vacant ? vacant : syn_only;
        if (!f && n > 0 && now - oldest->last > 10000000)
            f = oldest;
        if (!f) {
            if (n > 0)
                stats_note("incomplete");
            return;
        }
        if (f->used) {
            stats_note("state_evictions");
            retire(f);
        }
        f->used = 1;
        f->context = context;
        strcpy(f->src, src);
        strcpy(f->dst, dst);
        f->sport = sp;
        f->dport = dp;
        f->saw_syn = !!(flags & 2);
        f->syn_seq = seq;
        f->next = seq + ((flags & 2) ? 1 : 0);
    }
    f->last = now;
    seq += ((flags & 2) ? 1 : 0);
    uint32_t seq_end = seq + (uint32_t)n;
    int32_t offset = (int32_t)(seq - f->next);
    if (f->skipping && seq == f->body && n >= 5 && !memcmp(p, "HTTP/", 5)) {
        /* The skipped body was never sent (reply to HEAD); this is the next message. */
        f->next = seq;
        f->skipping = 0;
        offset = 0;
    }
    if (offset < 0) {
        uint32_t skip = (uint32_t)(-(int64_t)offset);
        if (skip >= (uint32_t)n) {
            if (flags & 1) {
                if (skip > (uint32_t)n)
                    stats_note("incomplete");
                retire(f);
            }
            return;
        }
        p += skip;
        n -= (int)skip;
        offset = 0;
    }
    if (offset <= f->ready && offset < WINDOW && offset + n > WINDOW) {
        /* Merged segments reach 64 KiB: consume what fits first to make room for the rest. */
        int head = WINDOW - offset;
        stream_feed(p, head, src, dst, sp, dp, f->next + (uint32_t)offset, flags & ~3u);
        stream_feed(p + head, n - head, src, dst, sp, dp, seq_end - (uint32_t)(n - head),
                    flags & ~2u);
        return;
    }
    if ((uint32_t)offset + (uint32_t)n > WINDOW) {
        stats_note("incomplete");
        retire(f);
        return;
    }
    if (n == 0) {
        if ((flags & 1) && seq == f->next) {
            if (f->hslen)
                stats_note("incomplete");
            retire(f);
        }
        return;
    }
    if (!f->data) {
        f->data = malloc(WINDOW);
        f->present = calloc(WINDOW, 1);
        if (!f->data || !f->present) {
            retire(f);
            stats_note("allocation_drops");
            return;
        }
    }
    for (int i = 0; i < n; i++) {
        int k = offset + i;
        if (f->present[k] && f->data[k] != p[i]) {
            stats_note("malformed");
            retire(f);
            return;
        }
        f->data[k] = p[i];
        f->present[k] = 1;
    }
    while (f->ready < WINDOW && f->present[f->ready])
        f->ready++;
    int consumed = messages(f, f->ready);
    if (consumed < 0) {
        if (consumed == -1)
            stats_note("unsupported");
        retire(f);
        return;
    }
    if (consumed >= WINDOW) {
        memset(f->present, 0, WINDOW);
        f->ready = 0;
    } else if (consumed) {
        memmove(f->data, f->data + consumed, (size_t)(WINDOW - consumed));
        memmove(f->present, f->present + consumed, (size_t)(WINDOW - consumed));
        memset(f->present + WINDOW - consumed, 0, (size_t)consumed);
        f->ready -= consumed;
    }
    f->next += (uint32_t)consumed;
    if ((flags & 1) && seq + (uint32_t)n == f->next) {
        if (f->hslen)
            stats_note("incomplete");
        retire(f);
    }
}
