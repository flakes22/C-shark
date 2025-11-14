// LLM GENERATED BEGINS
#include "headers.h"

// Global variable definitions
pcap_t *handle_device = NULL;
int packet_count = 0;
volatile sig_atomic_t stop_capture = 0;

void print_banner()
{
    printf("--------------------------------\n");
    printf("C-Shark - Command Line Packet Sniffer\n");
    printf("Author: flakes22\n");
    printf("--------------------------------\n");
}

void find_all_networks()
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *all_devices, *device;
    int device_count = 0;

    printf("[C-Shark] Searching for available Network interfaces... ");

    if (pcap_findalldevs(&all_devices, errbuf) == -1)
    {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return;
    }

    printf("Found!\n\n");

    for (device = all_devices; device != NULL; device = device->next)
    {
        device_count++;
        printf("%d. %s", device_count, device->name);
        if (device->description)
        {
            printf(" (%s)\n", device->description);
        }
        else
        {
            printf("\n");
        }
    }
    pcap_freealldevs(all_devices);
}

int select_network(char *interface_name)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *all_devices, *device;
    int choice, device_count = 0;

    if (pcap_findalldevs(&all_devices, errbuf) == -1)
    {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return -1;
    }

    for (device = all_devices; device != NULL; device = device->next)
    {
        device_count++;
    }

    printf("\nSelect an interface to sniff (1-%d): ", device_count);

    // Handle EOF (Ctrl+D) properly
    if (scanf("%d", &choice) != 1)
    {
        if (feof(stdin))
        {
            printf("\n[C-Shark] EOF detected. Exiting...\n");
            pcap_freealldevs(all_devices);
            cleanup_and_exit();
        }
        // Clear input buffer for invalid input
        int c;
        while ((c = getchar()) != '\n' && c != EOF)
            ;
        printf("Invalid input! Please enter a number.\n");
        pcap_freealldevs(all_devices);
        return -1;
    }

    if (choice < 1 || choice > device_count)
    {
        printf("Invalid selection! Please choose between 1 and %d.\n", device_count);
        pcap_freealldevs(all_devices);
        return -1;
    }

    device = all_devices;
    for (int i = 1; i < choice; i++)
    {
        device = device->next;
    }

    strncpy(interface_name, device->name, 255);
    interface_name[255] = '\0';

    printf("[C-Shark] Interface '%s' selected successfully!\n", interface_name);

    pcap_freealldevs(all_devices);
    return 0;
}

void show_main_menu(char *interface_name)
{
    int choice;

    while (1)
    {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", interface_name);
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters) \n");
        printf("3. Inspect Last Session \n");
        printf("4. Exit C-Shark\n\n");
        printf("Enter choice: ");

        // Handle EOF (Ctrl+D) in menu
        if (scanf("%d", &choice) != 1)
        {
            if (feof(stdin))
            {
                printf("\n[C-Shark] EOF detected. Exiting...\n");
                cleanup_and_exit();
            }
            // Clear input buffer for invalid input and clear EOF if set
            clearerr(stdin);  // Clear EOF flag
            int c;
            while ((c = getchar()) != '\n' && c != EOF)
                ;
            printf("Invalid input! Please enter a number (1-4).\n");
            continue;
        }

        // Clear any remaining EOF state after successful input
        if (feof(stdin))
        {
            clearerr(stdin);
        }

        switch (choice)
        {
        case 1:
            start_sniffing(interface_name);
            // After sniffing stops, return to menu (don't exit)
            break;
        case 2:
            sniff_filters(interface_name);
            break;
        case 3:
            inspect_last_session();
            break;
        case 4:
            cleanup_and_exit();
            break;
        default:
            printf("Invalid choice! Please select 1-4.\n");
        }
    }
}

void start_sniffing(char *interface_name)
{
    printf("\n[C-Shark] Starting packet capture on %s...\n", interface_name);
    printf("Press Ctrl+C to stop capture and return to menu\n");
    printf("Press Ctrl+D to exit program\n\n");

    char errbuf[PCAP_ERRBUF_SIZE];
    handle_device = pcap_open_live(interface_name, BUFSIZ, 1, 1000, errbuf);
    if (handle_device == NULL)
    {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface_name, errbuf);
        return;
    }

    packet_count = 0;
    stop_capture = 0;
    begin_new_session();
    // Start packet capture
    pcap_loop(handle_device, -1, packet_handler, NULL);

    // Clean up when capture stops
    pcap_close(handle_device);
    handle_device = NULL;

    printf("[C-Shark] Returning to main menu...\n");
}

void print_hex_ascii_dump(const unsigned char *data, int length, int offset)
{
    int i;
    printf("Payload Hex Dump (first %d bytes):\n", length);

    for (i = 0; i < length; i += 16)
    {
        // Print offset
        printf("%08x  ", offset + i);

        // Print hex values
        int j;
        for (j = 0; j < 16; j++)
        {
            if (i + j < length)
            {
                printf("%02x ", data[i + j]);
            }
            else
            {
                printf("   ");
            }
            if (j == 7)
                printf(" "); // Extra space in the middle
        }

        printf(" |");

        // Print ASCII values
        for (j = 0; j < 16 && i + j < length; j++)
        {
            unsigned char c = data[i + j];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }

        printf("|\n");
    }
    printf("\n");
}

void packet_handler(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet)
{
    store_packet(header, packet);
    // Check for EOF condition during packet capture
    if (feof(stdin))
    {
        printf("\n[C-Shark] EOF detected during capture. Exiting...\n");
        clearerr(stdin);  // Clear EOF state
        cleanup_and_exit();
    }

    if (stop_capture)
    {
        pcap_breakloop(handle_device);
        return;
    }

    packet_count++;
    printf("Packet ID: %d\n", packet_count);
    printf("Timestamp: %ld.%06ld\n", header->ts.tv_sec, header->ts.tv_usec);
    printf("Captured Length: %d bytes\n", header->caplen);
    struct ethernet_header *eth = (struct ethernet_header *)packet;

    printf("L2 (Ethernet): Dst MAC: %02X:%02X:%02X:%02X:%02X:%02X  ",
           eth->dst_mac[0], eth->dst_mac[1], eth->dst_mac[2],
           eth->dst_mac[3], eth->dst_mac[4], eth->dst_mac[5]);

    printf("Src MAC: %02X:%02X:%02X:%02X:%02X:%02X \n",
           eth->src_mac[0], eth->src_mac[1], eth->src_mac[2],
           eth->src_mac[3], eth->src_mac[4], eth->src_mac[5]);

    // EtherType
    u_short ether_type = ntohs(eth->ether_type);
    if (ether_type == 0x0800)
    {
        printf("EtherType: IPv4 (0x0800)\n");
        struct ipv4_header *ip = (struct ipv4_header *)(packet + sizeof(struct ethernet_header));
        struct in_addr src_addr, dst_addr;
        src_addr.s_addr = ip->src_ip;
        dst_addr.s_addr = ip->dst_ip;

        printf("L3 (IPv4): Src IP: %s  Dst IP: %s  ",
               inet_ntoa(src_addr), inet_ntoa(dst_addr));

        int ip_header_length = (ip->version_ihl & 0x0F) * 4;

        switch (ip->protocol)
        {
        case 6:
            printf("Protocol: TCP (6) \n");
            {
                struct tcp_header *tcp = (struct tcp_header *)(packet + sizeof(struct ethernet_header) + ip_header_length);
                uint16_t src_port = ntohs(tcp->src_port);
                uint16_t dst_port = ntohs(tcp->dst_port);

                printf("L4 (TCP): Src Port: %d", src_port);
                // Identify common ports for source
                if (src_port == 80)
                    printf(" (HTTP)");
                else if (src_port == 443)
                    printf(" (HTTPS)");
                else if (src_port == 53)
                    printf(" (DNS)");
                else if (src_port == 22)
                    printf(" (SSH)");
                else if (src_port == 21)
                    printf(" (FTP)");
                else if (src_port == 25)
                    printf(" (SMTP)");

                printf("  Dst Port: %d", dst_port);
                // Identify common ports for destination
                if (dst_port == 80)
                    printf(" (HTTP)");
                else if (dst_port == 443)
                    printf(" (HTTPS)");
                else if (dst_port == 53)
                    printf(" (DNS)");
                else if (dst_port == 22)
                    printf(" (SSH)");
                else if (dst_port == 21)
                    printf(" (FTP)");
                else if (dst_port == 25)
                    printf(" (SMTP)");
                printf("\n");

                printf("Sequence Number: %u\n", ntohl(tcp->seq_num));
                printf("Acknowledgement Number: %u\n", ntohl(tcp->ack_num));

                // TCP Flags
                uint8_t flags = tcp->flags;
                printf("Flags: [");
                int flag_count = 0;

                if (flags & 0x01)
                { // FIN
                    printf("FIN");
                    flag_count++;
                }
                if (flags & 0x02)
                { // SYN
                    printf("%sSYN", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x04)
                { // RST
                    printf("%sRST", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x08)
                { // PSH
                    printf("%sPSH", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x10)
                { // ACK
                    printf("%sACK", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x20)
                { // URG
                    printf("%sURG", flag_count > 0 ? ", " : "");
                    flag_count++;
                }

                if (flag_count == 0)
                {
                    printf("None");
                }
                printf("]\n");

                printf("Window Size: %d bytes\n", ntohs(tcp->window_size));
                printf("Checksum: 0x%04X\n", ntohs(tcp->checksum));
                printf("Header Length: %d bytes\n", ((tcp->data_offset >> 4) & 0x0F) * 4);

                // Application Protocol Identification
                printf("Application Protocol: ");
                if (src_port == 80 || dst_port == 80)
                {
                    printf("HTTP\n");
                }
                else if (src_port == 443 || dst_port == 443)
                {
                    printf("HTTPS\n");
                }
                else if (src_port == 53 || dst_port == 53)
                {
                    printf("DNS\n");
                }
                else if (src_port == 22 || dst_port == 22)
                {
                    printf("SSH\n");
                }
                else if (src_port == 21 || dst_port == 21)
                {
                    printf("FTP\n");
                }
                else if (src_port == 25 || dst_port == 25)
                {
                    printf("SMTP\n");
                }
                else
                {
                    printf("Unknown\n");
                }

                // Calculate payload
                int tcp_header_length = ((tcp->data_offset >> 4) & 0x0F) * 4;
                int total_headers_length = sizeof(struct ethernet_header) + ip_header_length + tcp_header_length;
                int payload_length = header->caplen - total_headers_length;

                printf("Payload Length: %d bytes\n", payload_length);

                if (payload_length > 0)
                {
                    const unsigned char *payload = packet + total_headers_length;
                    int dump_length = (payload_length < 64) ? payload_length : 64;
                    print_hex_ascii_dump(payload, dump_length, total_headers_length);
                }
                else
                {
                    printf("No payload data\n\n");
                }
            }
            break;
        case 17:
            printf("Protocol: UDP (17) \n");
            {
                struct udp_header *udp = (struct udp_header *)(packet + sizeof(struct ethernet_header) + ip_header_length);
                uint16_t src_port = ntohs(udp->src_port);
                uint16_t dst_port = ntohs(udp->dst_port);

                printf("L4 (UDP): Src Port: %d", src_port);
                // Identify common ports for source
                if (src_port == 53)
                    printf(" (DNS)");
                else if (src_port == 67)
                    printf(" (DHCP Server)");
                else if (src_port == 68)
                    printf(" (DHCP Client)");
                else if (src_port == 69)
                    printf(" (TFTP)");
                else if (src_port == 123)
                    printf(" (NTP)");
                else if (src_port == 161)
                    printf(" (SNMP)");

                printf("  Dst Port: %d", dst_port);
                // Identify common ports for destination
                if (dst_port == 53)
                    printf(" (DNS)");
                else if (dst_port == 67)
                    printf(" (DHCP Server)");
                else if (dst_port == 68)
                    printf(" (DHCP Client)");
                else if (dst_port == 69)
                    printf(" (TFTP)");
                else if (dst_port == 123)
                    printf(" (NTP)");
                else if (dst_port == 161)
                    printf(" (SNMP)");
                printf("\n");

                printf("Length: %d bytes\n", ntohs(udp->length));
                printf("Checksum: 0x%04X\n", ntohs(udp->checksum));

                // Application Protocol Identification
                printf("Application Protocol: ");
                if (src_port == 53 || dst_port == 53)
                {
                    printf("DNS\n");
                }
                else if (src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68)
                {
                    printf("DHCP\n");
                }
                else if (src_port == 69 || dst_port == 69)
                {
                    printf("TFTP\n");
                }
                else if (src_port == 123 || dst_port == 123)
                {
                    printf("NTP\n");
                }
                else if (src_port == 161 || dst_port == 161)
                {
                    printf("SNMP\n");
                }
                else
                {
                    printf("Unknown\n");
                }

                // Calculate payload
                int total_headers_length = sizeof(struct ethernet_header) + ip_header_length + sizeof(struct udp_header);
                int payload_length = header->caplen - total_headers_length;

                printf("Payload Length: %d bytes\n", payload_length);

                if (payload_length > 0)
                {
                    const unsigned char *payload = packet + total_headers_length;
                    int dump_length = (payload_length < 64) ? payload_length : 64;
                    print_hex_ascii_dump(payload, dump_length, total_headers_length);
                }
                else
                {
                    printf("No payload data\n\n");
                }
            }
            break;
        case 1:
            printf("Protocol: ICMP (1) \n");
            break;
        default:
            printf("Protocol: Unknown (%d) \n", ip->protocol);
            break;
        }

        printf("TTL: %d\n", ip->ttl);
        printf("ID: 0x%04X\nTotal Length: %d \nHeader Length: %d bytes\n",
               ntohs(ip->identification), ntohs(ip->total_length),
               (ip->version_ihl & 0x0F) * 4);

        // Flags decoding
        u_short flags_fragment = ntohs(ip->flags_offset);
        u_char flags = (flags_fragment >> 13) & 0x07;
        u_short fragment_offset = flags_fragment & 0x1FFF;

        printf("Flags: [");
        int flag_count = 0;

        if (flags & 0x02)
        {
            printf("DF");
            flag_count++;
        }

        if (flags & 0x01)
        {
            printf("%sMF", flag_count > 0 ? ", " : "");
            flag_count++;
        }

        if (flag_count == 0)
        {
            printf("None");
        }

        printf("]");
        if (fragment_offset != 0)
        {
            printf("  Fragment Offset: %d bytes", fragment_offset * 8);
        }
        printf("\n");
    }
    else if (ether_type == 0x86DD)
    {
        printf("EtherType: IPv6 (0x86DD)\n");
        struct ipv6_header *ip = (struct ipv6_header *)(packet + sizeof(struct ethernet_header));
        char src_addr_str[INET6_ADDRSTRLEN];
        char dst_addr_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip->src_ip, src_addr_str, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &ip->dst_ip, dst_addr_str, INET6_ADDRSTRLEN);

        printf("L3 (IPv6): Src IP: %s  Dst IP: %s\n", src_addr_str, dst_addr_str);

        switch (ip->next_header)
        {
        case 6:
            printf("Next Header: TCP (6)\n");
            {
                struct tcp_header *tcp = (struct tcp_header *)(packet + sizeof(struct ethernet_header) + 40); // IPv6 header is always 40 bytes
                uint16_t src_port = ntohs(tcp->src_port);
                uint16_t dst_port = ntohs(tcp->dst_port);

                printf("L4 (TCP): Src Port: %d", src_port);
                if (src_port == 80)
                    printf(" (HTTP)");
                else if (src_port == 443)
                    printf(" (HTTPS)");
                else if (src_port == 53)
                    printf(" (DNS)");

                printf("  Dst Port: %d", dst_port);
                if (dst_port == 80)
                    printf(" (HTTP)");
                else if (dst_port == 443)
                    printf(" (HTTPS)");
                else if (dst_port == 53)
                    printf(" (DNS)");
                printf("\n");

                printf("Sequence Number: %u\n", ntohl(tcp->seq_num));
                printf("Acknowledgement Number: %u\n", ntohl(tcp->ack_num));

                // TCP Flags (same as IPv4)
                uint8_t flags = tcp->flags;
                printf("Flags: [");
                int flag_count = 0;

                if (flags & 0x01)
                {
                    printf("FIN");
                    flag_count++;
                }
                if (flags & 0x02)
                {
                    printf("%sSYN", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x04)
                {
                    printf("%sRST", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x08)
                {
                    printf("%sPSH", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x10)
                {
                    printf("%sACK", flag_count > 0 ? ", " : "");
                    flag_count++;
                }
                if (flags & 0x20)
                {
                    printf("%sURG", flag_count > 0 ? ", " : "");
                    flag_count++;
                }

                if (flag_count == 0)
                    printf("None");
                printf("]\n");

                printf("Window Size: %d bytes\n", ntohs(tcp->window_size));
                printf("Checksum: 0x%04X\n", ntohs(tcp->checksum));
                printf("Header Length: %d bytes\n", ((tcp->data_offset >> 4) & 0x0F) * 4);

                // ADD PAYLOAD DUMP:
                int tcp_header_length = ((tcp->data_offset >> 4) & 0x0F) * 4;
                int total_headers_length = sizeof(struct ethernet_header) + 40 + tcp_header_length; // 40 = IPv6 header
                int payload_length = header->caplen - total_headers_length;

                printf("Payload Length: %d bytes\n", payload_length);

                if (payload_length > 0) {
                    const unsigned char *payload = packet + total_headers_length;
                    int dump_length = (payload_length < 64) ? payload_length : 64;
                    print_hex_ascii_dump(payload, dump_length, total_headers_length);
                } else {
                    printf("No payload data\n\n");
                }
            }
            break;
        case 17:
            printf("Next Header: UDP (17)\n");
            {
                struct udp_header *udp = (struct udp_header *)(packet + sizeof(struct ethernet_header) + 40); // IPv6 header is always 40 bytes
                uint16_t src_port = ntohs(udp->src_port);
                uint16_t dst_port = ntohs(udp->dst_port);

                printf("L4 (UDP): Src Port: %d", src_port);
                if (src_port == 53)
                    printf(" (DNS)");
                else if (src_port == 67)
                    printf(" (DHCP Server)");
                else if (src_port == 68)
                    printf(" (DHCP Client)");

                printf("  Dst Port: %d", dst_port);
                if (dst_port == 53)
                    printf(" (DNS)");
                else if (dst_port == 67)
                    printf(" (DHCP Server)");
                else if (dst_port == 68)
                    printf(" (DHCP Client)");
                printf("\n");

                printf("Length: %d bytes\n", ntohs(udp->length));
                printf("Checksum: 0x%04X\n", ntohs(udp->checksum));

                // ADD PAYLOAD DUMP:
                int total_headers_length = sizeof(struct ethernet_header) + 40 + sizeof(struct udp_header); // 40 = IPv6 header
                int payload_length = header->caplen - total_headers_length;

                printf("Payload Length: %d bytes\n", payload_length);

                if (payload_length > 0) {
                    const unsigned char *payload = packet + total_headers_length;
                    int dump_length = (payload_length < 64) ? payload_length : 64;
                    print_hex_ascii_dump(payload, dump_length, total_headers_length);
                } else {
                    printf("No payload data\n\n");
                }
            }
            break;
        case 58:
            printf("Next Header: ICMPv6 (58)\n");
            break;
        default:
            printf("Next Header: Unknown (%d)\n", ip->next_header);
            break;
        }

        printf("Hop Limit: %d\n", ip->hop_limit);
        uint32_t version_tc_fl = ntohl(*(uint32_t *)ip);
        uint8_t traffic_class = (version_tc_fl >> 20) & 0xFF;
        uint32_t flow_label = version_tc_fl & 0xFFFFF;

        printf("Traffic Class: 0x%02X\n", traffic_class);
        printf("Flow Label: 0x%05X\n", flow_label);
        printf("Payload Length: %d bytes\n", ntohs(ip->payload_length));
    }
    else if (ether_type == 0x0806)
    {
        printf("EtherType: ARP (0x0806)\n");
        struct arp_header *arp = (struct arp_header *)(packet + sizeof(struct ethernet_header));

        // Hardware Type and Length
        printf("Hardware Type: 0x%04X\n", ntohs(arp->htype));
        printf("Hardware Length: %d bytes\n", arp->hlen);

        // Protocol Type and Length
        printf("Protocol Type: 0x%04X\n", ntohs(arp->ptype));
        printf("Protocol Length: %d bytes\n", arp->plen);

        // Operation with decoding
        uint16_t operation = ntohs(arp->oper);
        printf("Operation: ");
        switch (operation)
        {
        case 1:
            printf("ARP Request (1)\n");
            break;
        case 2:
            printf("ARP Reply (2)\n");
            break;
        case 3:
            printf("RARP Request (3)\n");
            break;
        case 4:
            printf("RARP Reply (4)\n");
            break;
        default:
            printf("Unknown (%d)\n", operation);
            break;
        }

        // Sender MAC and IP
        printf("Sender MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               arp->sha[0], arp->sha[1], arp->sha[2],
               arp->sha[3], arp->sha[4], arp->sha[5]);

        struct in_addr sender_ip, target_ip;
        memcpy(&sender_ip.s_addr, arp->spa, 4);
        memcpy(&target_ip.s_addr, arp->tpa, 4);
        printf("Sender IP: %s\n", inet_ntoa(sender_ip));

        // Target MAC and IP
        printf("Target MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               arp->tha[0], arp->tha[1], arp->tha[2],
               arp->tha[3], arp->tha[4], arp->tha[5]);
        printf("Target IP: %s\n", inet_ntoa(target_ip));
    }
    else
    {
        printf("EtherType: Unknown (0x%04X)\n", ether_type);
    }

    // // Print first 16 bytes in hex
    // printf("Raw Data: ");
    // int bytes_to_print = (header->caplen < 16) ? header->caplen : 16;
    // for (int i = 0; i < bytes_to_print; i++) {
    //     printf("%02x ", packet[i]);
    // }
    printf("\n\n");
}

void signal_handler(int signum)
{
    if (signum == SIGINT)
    {
        // Ctrl+C: Stop capture and return to menu (don't exit)
        stop_capture = 1;
        printf("\n[C-Shark] Capture stopped. Returning to menu...\n");
        if (handle_device)
        {
            pcap_breakloop(handle_device);
        }
    }
}

void cleanup_and_exit()
{
    printf("\n[C-Shark] Exiting the Program.\n");
    printf("\n[C-Shark] Bye!\n");
    if (handle_device)
    {
        pcap_close(handle_device);
    }
    exit(0);
}