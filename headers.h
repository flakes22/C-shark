// LLM GENERATED BEGINS
#ifndef HEADERS_H
#define HEADERS_H

#include <stdint.h>   // for uint8_t, etc.
#include <sys/types.h>

// BSD compatibility typedefs (needed for libpcap on Linux/glibc)
typedef uint8_t  u_char;
typedef uint16_t u_short;
typedef uint32_t u_int;
typedef uint32_t u_long;

#include <pcap/pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

#endif


// Function declarations
void print_banner();
void find_all_networks();
int select_network(char *interface_name);
void show_main_menu(char *interface_name);
void start_sniffing(char *interface_name);
void packet_handler(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet);
void signal_handler(int signum);
void cleanup_and_exit();
void sniff_filters(char *interface_name);
void show_filter_menu();
char* get_filter_string(int choice);
char* get_filter_name(int choice);
void start_filtered_sniffing(char *interface_name, char *filter_string, char *filter_name);
void filtered_packet_handler(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet);

// // Global variable declarations
extern pcap_t *handle_device;
extern int packet_count;
extern volatile sig_atomic_t stop_capture;

#define MAX_PACKETS 10000

struct stored_packet {
    int id;
    struct timeval ts;
    uint32_t caplen;
    uint32_t len;
    uint16_t eth_type;
    int l3_type;      // 4=IPv4, 6=IPv6, 1=ARP, 0=other
    int l4_proto;     // TCP=6, UDP=17, ICMP=1, ICMPv6=58, else 0
    char src[64];
    char dst[64];
    uint16_t sport;
    uint16_t dport;
    u_char *data;     // raw frame copy (caplen bytes)
};

extern struct stored_packet *g_packets[MAX_PACKETS];
extern int g_packet_count;
extern int g_session_active;

// Session / storage API
void begin_new_session();
void store_packet(const struct pcap_pkthdr *hdr, const u_char *packet);
void free_last_session();
void list_last_session_packets();
void inspect_last_session();

// Part-2 Structures
struct ethernet_header {
    u_char dst_mac[6];
    u_char src_mac[6];
    u_short ether_type;
};

struct ipv4_header {
    u_char version_ihl;      // Version (4 bits) + Internet Header Length (4 bits)
    u_char tos;              // Type of service (DSCP + ECN)
    u_short total_length;    // Total length (header + data)
    u_short identification;  // Identification
    u_short flags_offset;    // Flags (3 bits) + Fragment offset (13 bits)
    u_char ttl;              // Time to live
    u_char protocol;         // Protocol (TCP=6, UDP=17, ICMP=1, etc.)
    u_short checksum;        // Header checksum
    u_int src_ip;            // Source IP address (32 bits) - MOVED TO END
    u_int dst_ip;            // Destination IP address (32 bits) - MOVED TO END
};

struct ipv6_header {
    uint32_t ver_tc_fl;      // Version (4 bits) + Traffic Class (8 bits) + Flow Label (20 bits)
    uint16_t payload_length; // Payload length (excludes header)
    u_char next_header;      // Next header (like Protocol in IPv4) (TCP=6, UDP=17, ICMPv6=58)
    u_char hop_limit;        // Hop limit (like TTL)
    struct in6_addr src_ip;  // Source IPv6 address (128 bits)
    struct in6_addr dst_ip;  // Destination IPv6 address (128 bits)
};

struct arp_header {
    u_short htype;      // Hardware type (1 = Ethernet)
    u_short ptype;      // Protocol type (0x0800 = IPv4)
    u_char hlen;        // Hardware address length (6 for MAC)
    u_char plen;        // Protocol address length (4 for IPv4)
    u_short oper;       // Operation (1=request, 2=reply)
    u_char sha[6];      // Sender hardware address (MAC)
    u_char spa[4];      // Sender protocol address (IP)
    u_char tha[6];      // Target hardware address (MAC)
    u_char tpa[4];      // Target protocol address (IP)
};

struct tcp_header {
    u_short src_port;
    u_short dst_port;
    u_int seq_num;
    u_int ack_num;
    u_char data_offset;
    u_char flags;
    u_short window_size;
    u_short checksum;
    u_short urgent_ptr;
};

struct udp_header {
    u_short src_port;
    u_short dst_port;
    u_short length;
    u_short checksum;
};