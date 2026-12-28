# wireshark-packet-analysis-lab

# Wireshark Packet Analysis Lab: Encrypted QUIC vs. Plaintext HTTP

A hands-on beginner lab comparing modern encrypted web traffic (`example.com`) against unencrypted HTTP traffic (`neverssl.com`) using Wireshark display filters, DNS resolution, TCP handshakes, and stream inspection.

## Lab Objectives
* Resolve domain names to IPv4 addresses using DNS query responses.
* Differentiate encrypted transport/application traffic (QUIC / HTTP/3) from plaintext HTTP (TCP port 80).
* Verify a TCP 3-way handshake (`[SYN]` -> `[SYN, ACK]` -> `[ACK]`) and inspect a `GET / HTTP/1.1` exchange.
* Document a realistic TLS/SNI failure (`Unrecognized Name` alert) observed in the same capture.

## Capture Summary

| Target | Resolved IP(s) | Observed Protocol(s) | Key Finding | Display Filters Used |
| :--- | :--- | :--- | :--- | :--- |
| `example.com` | `172.66.147.243`, `104.20.23.154` | DNS, QUIC | Encrypted `Initial`, `Handshake`, and `Protected Payload (KP0)` packets hid page contents on the wire. | `dns`, `ip.addr == 172.66.147.243 \|\| ip.addr == 104.20.23.154` |
| `neverssl.com` | `100.20.100.155` | DNS, TCP, HTTP, TLSv1.2 | Completed TCP 3-way handshake on port 80 with `GET / HTTP/1.1` and `200 OK`; a port 443 attempt for `goodshiningoldpathway.neverssl.com` returned a TLS `Unrecognized Name` alert. | `dns`, `ip.addr == 100.20.100.155 && tcp` |

## Screenshots & Findings
* **DNS Lookup (`example.com`):** `Standard query response 0x5bc9 A example.com` returning `172.66.147.243` and `104.20.23.154`.
  ![example.com DNS Lookup](example-dns-lookup.png)
* **Encrypted QUIC Traffic (`example.com`):** Filtering by the resolved A records surfaced QUIC packets with encrypted bytes in the packet pane.
  ![example.com QUIC Encrypted Traffic](example-quic-encrypted.png)
* **DNS Lookup (`neverssl.com`):** `Standard query response 0xd4b6 A neverssl.com` resolving to `100.20.100.155`.
  ![neverssl.com DNS Lookup](neverssl-dns-lookup.png)
* **TCP Handshake, HTTP & TLS Alert (`neverssl.com`):** Port 80 handshake and `200 OK`, plus a TLS `Unrecognized Name` alert on port 443.
  ![neverssl.com TCP Stream Overview](neverssl-tcp-stream.png)
* **Followed TCP Stream (`neverssl.com`):** Readable `GET / HTTP/1.1` request headers and `HTTP/1.1 200 OK` with a `gzip`-compressed body (`tcp.stream eq 73`).
  ![neverssl.com Followed TCP Stream](neverssl-tcp-stream-follow.png)

## Security Takeaway
Plaintext HTTP on port 80 exposes request headers and metadata in cleartext (even when the body is `gzip`-compressed), whereas QUIC/HTTPS protects payloads in transit. Real captures also require checking for protocol shifts (UDP/QUIC 443) and SNI mismatches.
