#include "logger.h"
// ARP packet parsing
#include "arp.h"
#include "stats.h"
#include "security.h"
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

// IP address formatting
static void format_ip(u_int ip_addr, char *buffer, int size) {
    struct in_addr addr;
    memcpy(&addr.s_addr, &ip_addr, 4);
    if (!inet_ntop(AF_INET, &addr, buffer, size) && size > 0)
        snprintf(buffer, size, "?");
}

// MAC address formatting
static void format_mac(const u_char *mac, char *buffer, int bufsize) {
    snprintf(buffer, bufsize, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3],
             mac[4], mac[5]);
}

void parse_arp(const u_char *data, int size) {
    if (size < (int)sizeof(arp_header_t)) {
        stats_note("truncated");
        LOG_DEBUG_SIMPLE("ARP: Truncated header (got %d, need %d)\n", size,
                         (int)sizeof(arp_header_t));
        return;
    }
    arp_header_t arp;
    memcpy(&arp, data, sizeof(arp));
    stats_increment("ARP", (uint32_t)size);

    // Validate packet
    if (ntohs(arp.hardware_type) != 1) {
        stats_note("unsupported");
        LOG_DEBUG_SIMPLE("ARP: Unsupported hardware type %u\n", ntohs(arp.hardware_type));
        return;
    }
    if (ntohs(arp.protocol_type) != 0x0800) {
        stats_note("unsupported");
        LOG_DEBUG_SIMPLE("ARP: Unsupported protocol type 0x%04X\n", ntohs(arp.protocol_type));
        return;
    }
    if (arp.hardware_size != 6 || arp.protocol_size != 4) {
        stats_note("malformed");
        LOG_DEBUG_SIMPLE("ARP: Bad sizes hlen=%u plen=%u\n", arp.hardware_size, arp.protocol_size);
        return;
    }

    // Format addresses
    char sender_mac[18], target_mac[18];
    char sender_ip[16], target_ip[16];

    format_mac(arp.sender_mac, sender_mac, sizeof(sender_mac));
    format_mac(arp.target_mac, target_mac, sizeof(target_mac));
    format_ip(arp.sender_ip, sender_ip, sizeof(sender_ip));
    format_ip(arp.target_ip, target_ip, sizeof(target_ip));

    // Operation type
    u_short op = ntohs(arp.operation);
    const char *op_name;
    switch (op) {
    case 1:
        op_name = "ARP Request";
        break;
    case 2:
        op_name = "ARP Reply";
        break;
    case 3:
        op_name = "RARP Request";
        break;
    case 4:
        op_name = "RARP Reply";
        break;
    default:
        op_name = "Unknown";
        break;
    }

    // Display packet info
    LOG_DEBUG_SIMPLE("ARP: %s\n", op_name);
    LOG_DEBUG_SIMPLE("     Sender: %s (%s)\n", sender_ip, sender_mac);
    security_arp(op, sender_ip, sender_mac, target_ip);

    if (op == 1) {
        LOG_DEBUG_SIMPLE("     Target: %s (Broadcast)\n", target_ip);
    } else {
        LOG_DEBUG_SIMPLE("     Target: %s (%s)\n", target_ip, target_mac);
    }

    // Packet details
    LOG_DEBUG_SIMPLE("     Hardware Type: Ethernet (0x%04X)\n", ntohs(arp.hardware_type));
    LOG_DEBUG_SIMPLE("     Protocol Type: IPv4 (0x%04X)\n", ntohs(arp.protocol_type));
    LOG_DEBUG_SIMPLE("     Hardware Size: %u bytes\n", arp.hardware_size);
    LOG_DEBUG_SIMPLE("     Protocol Size: %u bytes\n", arp.protocol_size);
}
