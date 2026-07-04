# Network Security - TCP Sniffer

TCP 패킷을 캡처해서 Ethernet/IP/TCP 헤더와 페이로드를 출력하는 프로그램입니다.

## 요구 사항

- Linux 환경
- libpcap 라이브러리

## 설치

```bash
sudo apt update
sudo apt install libpcap-dev
```

## 컴파일

```bash
gcc -o sniff_tcp sniff_tcp.c -lpcap
```

## 실행

패킷 캡처는 관리자 권한이 필요합니다.

```bash
sudo ./sniff_tcp
```

실행 전, 본인 네트워크 인터페이스 이름을 확인하세요:

```bash
ip a
```

코드 내 `"ens33"` 부분을 본인 환경의 인터페이스 이름으로 수정한 후 다시 컴파일해야 할 수 있습니다.
