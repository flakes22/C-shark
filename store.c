// LLM GENERATED BEGINS
#include "headers.h"

struct stored_packet *g_packets[MAX_PACKETS];
int g_packet_count = 0;
int g_session_active = 0;

static void hex_dump(const u_char *data, uint32_t len) {
    for (uint32_t i=0;i<len;i+=16) {
        printf("%04x  ", i);
        for (uint32_t j=0;j<16 && i+j<len;j++)
            printf("%02x ", data[i+j]);
        for (uint32_t j=(len-i<16?len-i:16); j<16; j++)
            printf("   ");
        printf(" |");
        for (uint32_t j=0;j<16 && i+j<len;j++){
            unsigned char c = data[i+j];
            printf("%c", (c>=32 && c<127)?c:'.');
        }
        printf("|\n");
    }
}

void free_last_session() {
    for (int i=0;i<g_packet_count;i++) {
        if (g_packets[i]) {
            free(g_packets[i]->data);
            free(g_packets[i]);
            g_packets[i]=NULL;
        }
    }
    g_packet_count = 0;
    g_session_active = 0;
}

void begin_new_session() {
    free_last_session();
    g_session_active = 1;
}

static void fill_l3_l4(struct stored_packet *sp, const u_char *packet, uint32_t caplen) {
    if (caplen < sizeof(struct ethernet_header)) return;

    const struct ethernet_header *eth = (const struct ethernet_header*)packet;
    sp->eth_type = ntohs(eth->ether_type);

    if (sp->eth_type == ETHERTYPE_IP && caplen >= sizeof(struct ethernet_header) + sizeof(struct ipv4_header)) {
        sp->l3_type = 4;
        const struct ipv4_header *ip4 = (const struct ipv4_header*)(packet + sizeof(struct ethernet_header));
        sp->l4_proto = ip4->protocol;
        inet_ntop(AF_INET, &ip4->src_ip, sp->src, sizeof(sp->src));
        inet_ntop(AF_INET, &ip4->dst_ip, sp->dst, sizeof(sp->dst));
        const u_char *l4 = (const u_char *)ip4 + ((ip4->version_ihl & 0x0F) * 4);

        if (sp->l4_proto == IPPROTO_TCP && (l4 + sizeof(struct tcp_header) <= packet + caplen)) {
            const struct tcp_header *th = (const struct tcp_header*)l4;
            sp->sport = ntohs(th->src_port);
            sp->dport = ntohs(th->dst_port);
        } else if (sp->l4_proto == IPPROTO_UDP && (l4 + sizeof(struct udp_header) <= packet + caplen)) {
            const struct udp_header *uh = (const struct udp_header*)l4;
            sp->sport = ntohs(uh->src_port);
            sp->dport = ntohs(uh->dst_port);
        }
    }

    else if (sp->eth_type == ETHERTYPE_IPV6 && caplen >= sizeof(struct ethernet_header) + sizeof(struct ipv6_header)) {
        sp->l3_type = 6;
        const struct ipv6_header *ip6 = (const struct ipv6_header*)(packet + sizeof(struct ethernet_header));
        sp->l4_proto = ip6->next_header;
        inet_ntop(AF_INET6, &ip6->src_ip, sp->src, sizeof(sp->src));
        inet_ntop(AF_INET6, &ip6->dst_ip, sp->dst, sizeof(sp->dst));

        const u_char *l4 = packet + sizeof(struct ethernet_header) + sizeof(struct ipv6_header);

        if (sp->l4_proto == IPPROTO_TCP && (l4 + sizeof(struct tcp_header) <= packet + caplen)) {
            const struct tcp_header *th = (const struct tcp_header*)l4;
            sp->sport = ntohs(th->src_port);
            sp->dport = ntohs(th->dst_port);
        } else if (sp->l4_proto == IPPROTO_UDP && (l4 + sizeof(struct udp_header) <= packet + caplen)) {
            const struct udp_header *uh = (const struct udp_header*)l4;
            sp->sport = ntohs(uh->src_port);
            sp->dport = ntohs(uh->dst_port);
        }
    }

    else if (sp->eth_type == ETHERTYPE_ARP) {
        sp->l3_type = 1;
    } else {
        sp->l3_type = 0;
        sp->l4_proto = 0;
    }
}


void store_packet(const struct pcap_pkthdr *hdr, const u_char *packet) {
    if (!g_session_active) return;
    if (g_packet_count >= MAX_PACKETS) {
        if (g_packet_count == MAX_PACKETS)
            fprintf(stderr, "[WARN] Packet storage full (MAX_PACKETS=%d). Dropping further packets.\n", MAX_PACKETS);
        return;
    }
    struct stored_packet *sp = calloc(1,sizeof(*sp));
    if (!sp) return;
    sp->id = g_packet_count;
    sp->ts = hdr->ts;
    sp->caplen = hdr->caplen;
    sp->len = hdr->len;
    sp->data = malloc(hdr->caplen);
    if (!sp->data) { free(sp); return; }
    memcpy(sp->data, packet, hdr->caplen);
    strcpy(sp->src,"-");
    strcpy(sp->dst,"-");
    fill_l3_l4(sp, packet, hdr->caplen);
    g_packets[g_packet_count++] = sp;
}

static const char* l3_name(int t){
    switch(t){case 4:return "IPv4";case 6:return "IPv6";case 1:return "ARP";default:return "OTHER";}
}
static const char* l4_name(int p){
    switch(p){case 6:return "TCP";case 17:return "UDP";case 1:return "ICMP";case 58:return "ICMPv6";default:return "-";}
}

void list_last_session_packets() {
    if (g_packet_count == 0) {
        printf("No session data. Run a sniff first.\n");
        return;
    }
    printf("ID   Time(sec.usec)      Len  L3    L4    Src -> Dst (ports)\n");
    for (int i=0;i<g_packet_count;i++) {
        struct stored_packet *sp = g_packets[i];
        printf("%-4d %ld.%06ld  %-4u %-5s %-5s %s",
               sp->id,
               (long)sp->ts.tv_sec, (long)sp->ts.tv_usec,
               sp->caplen,
               l3_name(sp->l3_type),
               l4_name(sp->l4_proto),
               sp->src);
        if (sp->sport) printf(":%u", sp->sport);
        printf(" -> %s", sp->dst);
        if (sp->dport) printf(":%u", sp->dport);
        printf("\n");
    }
}

static void detailed_print(struct stored_packet *sp) {
    printf("--- Packet %d Detailed Inspection ---\n", sp->id);
    printf("Timestamp: %ld.%06ld  Captured: %u  Original: %u\n",
           (long)sp->ts.tv_sec, (long)sp->ts.tv_usec, sp->caplen, sp->len);
    printf("L2 EtherType: 0x%04x  L3: %s  L4: %s\n",
           sp->eth_type, l3_name(sp->l3_type), l4_name(sp->l4_proto));
    printf("Addresses: %s", sp->src);
    if (sp->sport) printf(":%u", sp->sport);
    printf(" -> %s", sp->dst);
    if (sp->dport) printf(":%u", sp->dport);
    printf("\n");

    // Basic header breakdown
    if (sp->l3_type == 4 && sp->caplen >= sizeof(struct ethernet_header) + sizeof(struct ipv4_header)) {
        const struct ipv4_header *ip4 = (const struct ipv4_header*)(sp->data + sizeof(struct ethernet_header));
        int header_length = (ip4->version_ihl & 0x0F) * 4;  // IHL in bytes
        printf("IPv4: HL=%d TTL=%d Proto=%d ID=0x%04x TOS=0x%02x\n",
               header_length, ip4->ttl, ip4->protocol, ntohs(ip4->identification), ip4->tos);
    }
    else if (sp->l3_type == 6 && sp->caplen >= sizeof(struct ethernet_header) + sizeof(struct ipv6_header)) {
        const struct ipv6_header *ip6 = (const struct ipv6_header*)(sp->data + sizeof(struct ethernet_header));
        printf("IPv6: PayloadLen=%u NextHdr=%d HopLimit=%d\n",
               ntohs(ip6->payload_length), ip6->next_header, ip6->hop_limit);
    }

    // Full hex dump
    printf("\nHex Dump:\n");
    hex_dump(sp->data, sp->caplen);
}


void inspect_last_session() {
    if (g_packet_count == 0) {
        printf("No session available to inspect.\n");
        return;
    }
    list_last_session_packets();
    printf("\nEnter Packet ID to inspect (or -1 to cancel): ");
    int id;
    if (scanf("%d", &id) != 1) { while(getchar()!='\n'); printf("Invalid input.\n"); return; }
    if (id < 0) return;
    if (id >= g_packet_count) { printf("Invalid ID.\n"); return; }
    detailed_print(g_packets[id]);
}