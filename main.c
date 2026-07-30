#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

// 이더넷 헤더
struct libnet_ethernet_hdr {
    uint8_t  ether_destination_addr[6];
    uint8_t  ether_source_addr[6];
    uint16_t ether_type;
};

// IP 헤더
struct libnet_ipv4_hdr {
    uint8_t  ip_hl:4, ip_v:4;
    uint8_t  ip_tos;
    uint16_t ip_len;
    uint16_t ip_id;
    uint16_t ip_off;
    uint8_t  ip_ttl;
    uint8_t  ip_p;
    uint16_t ip_sum;
    uint8_t  ip_src[4];
    uint8_t  ip_dst[4];
};

// TCP 헤더
struct libnet_tcp_hdr {
    uint16_t tcp_sport;
    uint16_t tcp_dport;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t  tcp_res:4, tcp_off:4;
    uint8_t  tcp_cflags;
    uint16_t tcp_win;
    uint16_t tcp_sum;
    uint16_t tcp_urp;
};

void usage() {
    printf("syntax: pcap-test <interface>\n");
    printf("sample: pcap-test wlan0\n");
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        usage();
        return -1;
    }

    char* dev = argv[1];
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    
    if (handle == NULL) {
        fprintf(stderr, "couldn't open device %s: %s\n", dev, errbuf);
        return -1;
    }

    while (1) {
        struct pcap_pkthdr* header;
        const u_char* packet;
        
        int res = pcap_next_ex(handle, &header, &packet);
        if (res == 0) continue;             // 타임아웃
        if (res == -1 || res == -2) break;  // 에러, EOF

        int byte_counter = 0;

        // 1. 이더넷 헤더
        struct libnet_ethernet_hdr* eth = (struct libnet_ethernet_hdr*)(packet + byte_counter);
        
        // IPv4 체크
        if (ntohs(eth->ether_type) != 0x0800) {
            continue;
        }
        
        // 이더넷 14바이트 이동
        byte_counter += 14;

        // 2. IP 헤더
        struct libnet_ipv4_hdr* ip = (struct libnet_ipv4_hdr*)(packet + byte_counter);
        
        // TCP 체크
        if (ip->ip_p != 6) {
            continue;
        }

        int ip_header_len = ip->ip_hl * 4;  // 4바이트 단위로 계산
        int ip_total_len = ntohs(ip->ip_len);

        // IP 헤더 길이만큼 이동
        byte_counter += ip_header_len;

        // 3. TCP 헤더
        struct libnet_tcp_hdr* tcp = (struct libnet_tcp_hdr*)(packet + byte_counter);
        int tcp_header_len = tcp->tcp_off * 4;

        // TCP 헤더 길이만큼 이동
        byte_counter += tcp_header_len;

        // 4. 페이로드 (Data)
        // 남은 페이로드 길이는 IP 전체 길이에서 두 헤더 길이를 뺀 값
        int payload_len = ip_total_len - ip_header_len - tcp_header_len;
        const u_char* payload = packet + byte_counter;

        // 출력 시작
        printf("========================================\n");
        
        // MAC 출력
        printf("Src MAC : %02x:%02x:%02x:%02x:%02x:%02x\n", 
            eth->ether_source_addr[0], eth->ether_source_addr[1], eth->ether_source_addr[2], 
            eth->ether_source_addr[3], eth->ether_source_addr[4], eth->ether_source_addr[5]);
        printf("Dst MAC : %02x:%02x:%02x:%02x:%02x:%02x\n", 
            eth->ether_destination_addr[0], eth->ether_destination_addr[1], eth->ether_destination_addr[2], 
            eth->ether_destination_addr[3], eth->ether_destination_addr[4], eth->ether_destination_addr[5]);

        // IP 출력
        printf("Src IP  : %d.%d.%d.%d\n", ip->ip_src[0], ip->ip_src[1], ip->ip_src[2], ip->ip_src[3]);
        printf("Dst IP  : %d.%d.%d.%d\n", ip->ip_dst[0], ip->ip_dst[1], ip->ip_dst[2], ip->ip_dst[3]);

        // Port 출력
        printf("Src Port: %d\n", ntohs(tcp->tcp_sport));
        printf("Dst Port: %d\n", ntohs(tcp->tcp_dport));

        // 데이터 출력
        printf("Payload : ");
        if (payload_len <= 0) {
            printf("(No Payload)");
        } else {
            int print_len = payload_len;
            // 최대 20 바이트까지만 출력
            if (print_len > 20) {
                print_len = 20;
            }
            
            for (int i = 0; i < print_len; i++) {
                printf("%02x ", payload[i]);
            }
        }
        printf("\n");
    }

    pcap_close(handle);
    return 0;
}