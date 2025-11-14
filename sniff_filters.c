// LLM GENERATED BEGINS
#include "headers.h"

void show_filter_menu()
{
    printf("\n[C-Shark] Select a filter to apply:\n\n");
    printf("1. HTTP (Port 80)\n");
    printf("2. HTTPS (Port 443)\n");
    printf("3. DNS (Port 53)\n");
    printf("4. ARP Protocol\n");
    printf("5. TCP Protocol\n");
    printf("6. UDP Protocol\n");
    printf("7. Back to Main Menu\n\n");
    printf("Enter choice: ");
}

char* get_filter_string(int choice)
{
    switch (choice)
    {
    case 1:
        return "port 80";
    case 2:
        return "port 443";
    case 3:
        return "port 53";
    case 4:
        return "arp";
    case 5:
        return "tcp";
    case 6:
        return "udp";
    default:
        return NULL;
    }
}

char* get_filter_name(int choice)
{
    switch (choice)
    {
    case 1:
        return "HTTP";
    case 2:
        return "HTTPS";
    case 3:
        return "DNS";
    case 4:
        return "ARP";
    case 5:
        return "TCP";
    case 6:
        return "UDP";
    default:
        return "Unknown";
    }
}

void sniff_filters(char *interface_name)
{
    int choice;
    char *filter_string;
    char *filter_name;

    while (1)
    {
        show_filter_menu();

        // Handle EOF (Ctrl+D) in filter menu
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
            printf("Invalid input! Please enter a number (1-7).\n");
            continue;
        }

        // Clear any remaining EOF state after successful input
        if (feof(stdin))
        {
            clearerr(stdin);
        }

        if (choice == 7)
        {
            printf("[C-Shark] Returning to main menu...\n");
            return;
        }

        if (choice < 1 || choice > 6)
        {
            printf("Invalid choice! Please select 1-7.\n");
            continue;
        }

        filter_string = get_filter_string(choice);
        filter_name = get_filter_name(choice);

        if (filter_string == NULL)
        {
            printf("Error: Invalid filter selection.\n");
            continue;
        }

        start_filtered_sniffing(interface_name, filter_string, filter_name);
    }
}

void start_filtered_sniffing(char *interface_name, char *filter_string, char *filter_name)
{
    printf("\n[C-Shark] Starting packet capture on %s with %s filter...\n", interface_name, filter_name);
    printf("Filter: %s\n", filter_string);
    printf("Press Ctrl+C to stop capture and return to filter menu\n");
    printf("Press Ctrl+D to exit program\n\n");

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program filter_program;
    bpf_u_int32 net, mask;

    // Open the device for packet capture
    handle = pcap_open_live(interface_name, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL)
    {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface_name, errbuf);
        return;
    }

    // Get network address and mask
    if (pcap_lookupnet(interface_name, &net, &mask, errbuf) == -1)
    {
        fprintf(stderr, "Couldn't get netmask for device %s: %s\n", interface_name, errbuf);
        net = 0;
        mask = 0;
    }

    // Compile the filter expression
    if (pcap_compile(handle, &filter_program, filter_string, 0, net) == -1)
    {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_string, pcap_geterr(handle));
        pcap_close(handle);
        return;
    }

    // Apply the compiled filter
    if (pcap_setfilter(handle, &filter_program) == -1)
    {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_string, pcap_geterr(handle));
        pcap_freecode(&filter_program);
        pcap_close(handle);
        return;
    }

    // Free the compiled filter program
    pcap_freecode(&filter_program);

    // Set global handle for signal handler
    handle_device = handle;
    packet_count = 0;
    stop_capture = 0;

    printf("[C-Shark] Filter applied successfully. Capturing %s packets...\n\n", filter_name);
    begin_new_session();
    // Start packet capture with filter
    pcap_loop(handle, -1, filtered_packet_handler, (unsigned char*)filter_name);

    // Clean up when capture stops
    pcap_close(handle);
    handle_device = NULL;

    printf("[C-Shark] Returning to filter menu...\n");
}

void filtered_packet_handler(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet)
{
    char *filter_name = (char*)args;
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
    printf("---- FILTERED PACKET [%s] ID: %d ----\n", filter_name, packet_count);
    printf("Timestamp: %ld.%06ld\n", header->ts.tv_sec, header->ts.tv_usec);
    printf("Captured Length: %d bytes\n", header->caplen);

    // Reuse the existing packet_handler logic but with filter indication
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
                if (src_port == 80) printf(" (HTTP)");
                else if (src_port == 443) printf(" (HTTPS)");
                else if (src_port == 53) printf(" (DNS)");
                else if (src_port == 22) printf(" (SSH)");
                else if (src_port == 21) printf(" (FTP)");
                else if (src_port == 25) printf(" (SMTP)");
                
                printf("  Dst Port: %d", dst_port);
                // Identify common ports for destination
                if (dst_port == 80) printf(" (HTTP)");
                else if (dst_port == 443) printf(" (HTTPS)");
                else if (dst_port == 53) printf(" (DNS)");
                else if (dst_port == 22) printf(" (SSH)");
                else if (dst_port == 21) printf(" (FTP)");
                else if (dst_port == 25) printf(" (SMTP)");
                printf("\n");
                
                printf("Sequence Number: %u\n", ntohl(tcp->seq_num));
                printf("Acknowledgement Number: %u\n", ntohl(tcp->ack_num));
                
                // TCP Flags
                uint8_t flags = tcp->flags;
                printf("Flags: [");
                int flag_count = 0;
                
                if (flags & 0x01) { printf("FIN"); flag_count++; }
                if (flags & 0x02) { printf("%sSYN", flag_count > 0 ? ", " : ""); flag_count++; }
                if (flags & 0x04) { printf("%sRST", flag_count > 0 ? ", " : ""); flag_count++; }
                if (flags & 0x08) { printf("%sPSH", flag_count > 0 ? ", " : ""); flag_count++; }
                if (flags & 0x10) { printf("%sACK", flag_count > 0 ? ", " : ""); flag_count++; }
                if (flags & 0x20) { printf("%sURG", flag_count > 0 ? ", " : ""); flag_count++; }
                
                if (flag_count == 0) printf("None");
                printf("]\n");
                
                printf("Window Size: %d bytes\n", ntohs(tcp->window_size));
                printf("Checksum: 0x%04X\n", ntohs(tcp->checksum));
                printf("Header Length: %d bytes\n", ((tcp->data_offset >> 4) & 0x0F) * 4);

                // Application Protocol Identification
                printf("Application Protocol: ");
                if (src_port == 80 || dst_port == 80) {
                    printf("HTTP\n");
                } else if (src_port == 443 || dst_port == 443) {
                    printf("HTTPS\n");
                } else if (src_port == 53 || dst_port == 53) {
                    printf("DNS\n");
                } else if (src_port == 22 || dst_port == 22) {
                    printf("SSH\n");
                } else if (src_port == 21 || dst_port == 21) {
                    printf("FTP\n");
                } else if (src_port == 25 || dst_port == 25) {
                    printf("SMTP\n");
                } else {
                    printf("Unknown\n");
                }
                
                // Calculate payload
                int tcp_header_length = ((tcp->data_offset >> 4) & 0x0F) * 4;
                int total_headers_length = sizeof(struct ethernet_header) + ip_header_length + tcp_header_length;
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
            printf("Protocol: UDP (17) \n");
            {
                struct udp_header *udp = (struct udp_header *)(packet + sizeof(struct ethernet_header) + ip_header_length);
                uint16_t src_port = ntohs(udp->src_port);
                uint16_t dst_port = ntohs(udp->dst_port);
                
                printf("L4 (UDP): Src Port: %d", src_port);
                if (src_port == 53) printf(" (DNS)");
                else if (src_port == 67) printf(" (DHCP Server)");
                else if (src_port == 68) printf(" (DHCP Client)");
                else if (src_port == 69) printf(" (TFTP)");
                else if (src_port == 123) printf(" (NTP)");
                else if (src_port == 161) printf(" (SNMP)");
                
                printf("  Dst Port: %d", dst_port);
                if (dst_port == 53) printf(" (DNS)");
                else if (dst_port == 67) printf(" (DHCP Server)");
                else if (dst_port == 68) printf(" (DHCP Client)");
                else if (dst_port == 69) printf(" (TFTP)");
                else if (dst_port == 123) printf(" (NTP)");
                else if (dst_port == 161) printf(" (SNMP)");
                printf("\n");
                
                printf("Length: %d bytes\n", ntohs(udp->length));
                printf("Checksum: 0x%04X\n", ntohs(udp->checksum));
                
                // Application Protocol Identification
                printf("Application Protocol: ");
                if (src_port == 53 || dst_port == 53) {
                    printf("DNS\n");
                } else if (src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68) {
                    printf("DHCP\n");
                } else if (src_port == 69 || dst_port == 69) {
                    printf("TFTP\n");
                } else if (src_port == 123 || dst_port == 123) {
                    printf("NTP\n");
                } else if (src_port == 161 || dst_port == 161) {
                    printf("SNMP\n");
                } else {
                    printf("Unknown\n");
                }
                
                // Calculate payload
                int total_headers_length = sizeof(struct ethernet_header) + ip_header_length + sizeof(struct udp_header);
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
        case 1:
            printf("Protocol: ICMP (1) \n");
            break;
        default:
            printf("Protocol: Unknown (%d) \n", ip->protocol);
            break;
        }

        printf("TTL: %d\n", ip->ttl);
        printf("ID: 0x%04X\nTotal Length: %d \nHeader Length: %d bytes\n",
               ntohs(ip->identification), ntohs(ip->total_length), ip_header_length);

        // Flags decoding (same as in sniff_all.c)
        u_short flags_fragment = ntohs(ip->flags_offset);
        u_char flags = (flags_fragment >> 13) & 0x07;
        u_short fragment_offset = flags_fragment & 0x1FFF;

        printf("Flags: [");
        int flag_count = 0;

        if (flags & 0x02) { printf("DF"); flag_count++; }
        if (flags & 0x01) { printf("%sMF", flag_count > 0 ? ", " : ""); flag_count++; }
        if (flag_count == 0) printf("None");
        printf("]");
        
        if (fragment_offset != 0) {
            printf("  Fragment Offset: %d bytes", fragment_offset * 8);
        }
        printf("\n");
    }
    else if (ether_type == 0x0806)
    {
        printf("EtherType: ARP (0x0806)\n");
        struct arp_header *arp = (struct arp_header *)(packet + sizeof(struct ethernet_header));
        
        printf("Hardware Type: 0x%04X\n", ntohs(arp->htype));
        printf("Hardware Length: %d bytes\n", arp->hlen);
        printf("Protocol Type: 0x%04X\n", ntohs(arp->ptype));
        printf("Protocol Length: %d bytes\n", arp->plen);
        
        uint16_t operation = ntohs(arp->oper);
        printf("Operation: ");
        switch (operation)
        {
        case 1: printf("ARP Request (1)\n"); break;
        case 2: printf("ARP Reply (2)\n"); break;
        case 3: printf("RARP Request (3)\n"); break;
        case 4: printf("RARP Reply (4)\n"); break;
        default: printf("Unknown (%d)\n", operation); break;
        }
        
        printf("Sender MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               arp->sha[0], arp->sha[1], arp->sha[2],
               arp->sha[3], arp->sha[4], arp->sha[5]);
        
        struct in_addr sender_ip, target_ip;
        memcpy(&sender_ip.s_addr, arp->spa, 4);
        memcpy(&target_ip.s_addr, arp->tpa, 4);
        printf("Sender IP: %s\n", inet_ntoa(sender_ip));
        
        printf("Target MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               arp->tha[0], arp->tha[1], arp->tha[2],
               arp->tha[3], arp->tha[4], arp->tha[5]);
        printf("Target IP: %s\n", inet_ntoa(target_ip));
    }
    // Add IPv6 support after the IPv4 section:
    else if (ether_type == 0x86DD)
    {
        printf("EtherType: IPv6 (0x86DD)\n");
        struct ipv6_header *ip = (struct ipv6_header *)(packet + sizeof(struct ethernet_header));
        
        // Convert IPv6 addresses to readable format
        char src_addr_str[INET6_ADDRSTRLEN];
        char dst_addr_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip->src_ip, src_addr_str, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &ip->dst_ip, dst_addr_str, INET6_ADDRSTRLEN);
        
        printf("L3 (IPv6): Src IP: %s  Dst IP: %s\n", src_addr_str, dst_addr_str);
        
        switch (ip->next_header)
        {
        case 6:
            printf("Next Header: TCP (6)\n");
            // Add TCP parsing for IPv6 (similar to IPv4)
            break;
        case 17:
            printf("Next Header: UDP (17)\n");
            // Add UDP parsing for IPv6 (similar to IPv4)
            break;
        case 58:
            printf("Next Header: ICMPv6 (58)\n");
            break;
        default:
            printf("Next Header: Unknown (%d)\n", ip->next_header);
            break;
        }
        
        printf("Hop Limit: %d\n", ip->hop_limit);
        // Add other IPv6 fields as in sniff_all.c
    }
    else
    {
        printf("EtherType: Unknown (0x%04X)\n", ether_type);
    }

    printf("\n---- END FILTERED PACKET ----\n\n");
}