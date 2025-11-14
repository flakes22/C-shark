// LLM GENERATED BEGINS
#include"headers.h"

// Function declarations
void print_banner();
void find_all_networks();
int select_network(char *interface_name);
void show_main_menu(char *interface_name);
void start_sniffing(char *interface_name);
void packet_handler(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet);
void signal_handler(int signum);
void cleanup_and_exit();
void print_hex_ascii_dump(const unsigned char *data, int length, int offset);

int main() {
    char interface_name[256];
    
    // Set up signal handlers
    signal(SIGINT, signal_handler);  // Ctrl+C
    signal(SIGTERM, cleanup_and_exit);
    
    print_banner();
    find_all_networks();  // Fixed name
    
    if (select_network(interface_name) != 0) {  // Fixed name
        return 1;
    }
    
    show_main_menu(interface_name);
    
    return 0;
}