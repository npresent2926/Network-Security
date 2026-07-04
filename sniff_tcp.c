#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

// MAC 주소(6바이트)를 aa:bb:cc:dd:ee:ff 형태로 출력
void print_mac(const char *label, const u_char *mac)
{
    printf("%s: %02x:%02x:%02x:%02x:%02x:%02x\n",
           label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// TCP 플래그(SYN/ACK/FIN 등)를 "[SYN, ACK]" 형태로 출력
void print_tcp_flags(u_char flags)
{
    printf("Flags: [");
    int first = 1;
    if (flags & TH_SYN) { printf("%sSYN", first ? "" : ", "); first = 0; }
    if (flags & TH_ACK) { printf("%sACK", first ? "" : ", "); first = 0; }
    if (flags & TH_FIN) { printf("%sFIN", first ? "" : ", "); first = 0; }
    if (flags & TH_RST) { printf("%sRST", first ? "" : ", "); first = 0; }
    if (flags & TH_PUSH){ printf("%sPSH", first ? "" : ", "); first = 0; }
    if (flags & TH_URG) { printf("%sURG", first ? "" : ", "); first = 0; }
    if (flags & TH_ECE) { printf("%sECE", first ? "" : ", "); first = 0; }
    if (flags & TH_CWR) { printf("%sCWR", first ? "" : ", "); first = 0; }
    printf("]\n");
}

// TCP payload(HTTP Message) 출력
// 텍스트가 아닐 수도 있으므로 출력 가능한 문자만 그대로, 나머지는 .으로 대체
void print_payload(const u_char *payload, int len)
{
    if (len <= 0) {
        printf("HTTP Message 없음\n");
        return;
    }

    printf("HTTP Message (%d bytes)\n", len);
    printf("-------------------------------------------------\n");
    for (int i = 0; i < len; i++) {
        unsigned char c = payload[i];
        if (isprint(c) || c == '\n' || c == '\r') {
            putchar(c);
        } else {
            putchar('.');
        }
    }
    printf("-------------------------------------------------\n");
}

// 패킷이 잡힐 때마다 pcap_loop이 호출하는 콜백 함수
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
    // packet 시작 = Ethernet Header 시작 주소
    struct ethheader *eth = (struct ethheader *)packet;

    // BPF 필터("tcp")는 IPv4/IPv6 TCP를 모두 통과시키므로, IPv4(0x0800)만 통과
    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    // Ethernet 헤더(14바이트) 다음이 IP 헤더
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    // iph_ihl은 4바이트 단위 값이라 실제 바이트 길이는 4를 곱해야 함
    int ip_header_len = ip->iph_ihl * 4;

    // BPF 필터가 이미 TCP만 걸러주지만, 함수 자체의 안전성을 위한 재확인
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    // IP 헤더 길이만큼 더 이동하면 TCP 헤더 시작
    struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

    // TH_OFF도 마찬가지로 4바이트 단위 값
    int tcp_header_len = TH_OFF(tcp) * 4;

    // TCP 헤더까지 지나면 남는 부분이 HTTP Message
    const u_char *payload = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;
    int ip_total_len   = ntohs(ip->iph_len);
    int payload_len    = ip_total_len - ip_header_len - tcp_header_len;

    printf("\n================ Packet Captured ================\n\n");

    printf("[Ethernet Header]\n");
    print_mac("Src MAC", eth->ether_shost);
    print_mac("Dst MAC", eth->ether_dhost);

    printf("\n[IP Header]\n");
    printf("Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    printf("\n[TCP Header]\n");
    printf("Src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("Dst Port: %d\n", ntohs(tcp->tcp_dport));
    print_tcp_flags(tcp->tcp_flags);

    printf("\n[HTTP Message]\n");
    print_payload(payload, payload_len);
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;

    char filter_exp[] = "tcp";  // TCP만 캡처
    bpf_u_int32 net = 0;        // net 조건 없는 필터라 0으로 둬도 무방

    // ens33 -> 실습 환경 인터페이스 이름
    handle = pcap_open_live("ens33", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device: %s\n", errbuf);
        exit(EXIT_FAILURE);
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        pcap_perror(handle, "Error compiling filter");
        exit(EXIT_FAILURE);
    }
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error setting filter");
        exit(EXIT_FAILURE);
    }

    printf("캡처를 시작합니다. TCP 패킷을 기다리는 중...\n");

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}