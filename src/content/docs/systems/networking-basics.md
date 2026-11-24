---
title: "Networking basics: IP, ports, TCP, UDP and DNS"
description: What actually travels between a browser and your server, from DNS lookups to TCP handshakes to the layers inside a single packet, with tools to watch it on your own machine.
sidebar:
  order: 2
---

Every attack on a web app arrives as bytes on a network. This page walks through how those bytes find your server, what they look like on the wire, and how to watch them yourself.

## Why it matters

Think of sending a lab result by post. You need the clinic's street address, the right room number inside the building, and a reliable courier who confirms delivery. If anyone along the route can open the envelope, they can read or change what is inside.

Networking is the same. The street address is an *IP address*, the room number is a *port*, the courier is *TCP*, and the address book is *DNS*. Each piece is a place where things go wrong: a wrong address book entry sends patients to an impostor, an open room you forgot about becomes a way in, and an unsealed envelope (plain HTTP) is readable by anyone on the café Wi-Fi.

You do not need to become a network engineer. You do need enough of a mental model to read a `curl -v` trace, understand what a firewall rule does, and know why your Postgres port should never face the internet. That model underpins [attack surface](/foundations/attack-surface/) and [network segmentation](/cloud/network-segmentation/).

## How it works

### IP addresses

An [**IP address**](/start-here/glossary/#ip-address) identifies a machine (more precisely, a network interface) on a network. IPv4 looks like `203.0.113.10`; IPv6 looks like `2001:db8::10`. Some ranges are *private* and only reachable inside a network: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. `127.0.0.1` (and `::1`) is *loopback*, meaning "this same machine". Your Kubernetes pods almost always have private addresses.

### Ports

One machine runs many services, so each one listens on a numbered [**port**](/start-here/glossary/#port) from 0 to 65535. HTTPS normally uses 443, SSH 22, Postgres 5432. An address plus a port, like `10.0.3.7:5432`, names exactly one service. Every listening port is a door, which is why "what is listening, and on which interface?" is one of the first security questions to ask about any server.

A service bound to `127.0.0.1` only accepts connections from the same machine. A service bound to `0.0.0.0` accepts them on every interface, including public ones.

### TCP and the handshake

[**TCP**](/start-here/glossary/#tcp) is the reliable courier. Before sending data, the two sides agree to talk with a *three-way handshake*:

```text
  Client (browser)                                  Server (ClinicLite API :443)
        |                                                    |
        |  SYN       "I want to talk, my counter starts at x" |
        | -------------------------------------------------> |
        |                                                    |
        |  SYN-ACK   "OK, got x; mine starts at y"           |
        | <------------------------------------------------- |
        |                                                    |
        |  ACK       "Got y. Let's go."                      |
        | -------------------------------------------------> |
        |                                                    |
        |  ...data flows both ways, every byte acknowledged...|
```

After that, TCP numbers every byte, resends anything lost, and delivers it in order. HTTP/1.1, HTTP/2, TLS, SSH and Postgres all ride on TCP. The handshake also means a TCP connection proves the other side can receive replies at its claimed address, which makes simple address spoofing much harder than with UDP.

### UDP

[**UDP**](/start-here/glossary/#udp) is a postcard: no handshake, no delivery guarantee, no ordering. It is fast and simple, so it is used for DNS lookups, video calls (ClinicLite's video visits likely use UDP via WebRTC) and HTTP/3. Because there is no handshake, an attacker can forge the sender address on a UDP packet. That is the root of *amplification* attacks, where small forged requests trigger large replies aimed at a victim.

### DNS

People type `app.cliniclite.example`, but computers need an IP address. [**DNS**](/start-here/glossary/#dns) (the Domain Name System) is the internet's address book. When your browser looks up a name:

```text
 Browser --> OS stub resolver --> Recursive resolver (ISP, 1.1.1.1, company DNS)
                                    |
                                    |-- root servers:      "who handles .example?"
                                    |-- .example servers:  "who runs cliniclite.example?"
                                    |-- cliniclite's own authoritative servers:
                                    |       "A record for app.cliniclite.example?"
                                    v
                               203.0.113.10  (cached for the record's TTL)
```

Plain DNS is unauthenticated by default, so on a hostile network a lookup can be answered with a lie. That is one reason TLS certificates matter: even if DNS points you at the wrong machine, it cannot prove it is `app.cliniclite.example` (see [TLS and HTTPS](/systems/tls-https/)). DNS records you forget about, such as a subdomain still pointing at a deleted cloud resource, can also be taken over by someone else.

### What a packet really is

A [**packet**](/start-here/glossary/#packet) is a chunk of bytes with a stack of headers wrapped around your data, like envelopes inside envelopes. Each layer adds its own header and does not care what is inside. This wrapping is called *encapsulation*.

```text
+--------------------------------------------------------------------------------+
| Ethernet / Wi-Fi header   MAC addresses: next hop on the local network         |
| +----------------------------------------------------------------------------+ |
| | IP header    src 192.168.1.20   dst 203.0.113.10       (which machines)    | |
| | +------------------------------------------------------------------------+ | |
| | | TCP header   src port 51544   dst port 443   seq/ack   (which apps)    | | |
| | | +--------------------------------------------------------------------+ | | |
| | | | TLS record   encrypted: only the two endpoints can read inside     | | | |
| | | | +----------------------------------------------------------------+ | | | |
| | | | | HTTP   GET /api/appointments HTTP/1.1   Host: ...   Cookie: ... | | | | |
| | | | +----------------------------------------------------------------+ | | | |
| | | +--------------------------------------------------------------------+ | | |
| | +------------------------------------------------------------------------+ | |
| +----------------------------------------------------------------------------+ |
+--------------------------------------------------------------------------------+
```

Anyone on the path (your router, the café's access point, an ISP) can read the outer layers: IP addresses, ports, sizes and timing. With TLS, they cannot read the HTTP inside. Without TLS, they can read and change everything, including cookies and patient data. This is exactly what [**encryption in transit**](/start-here/glossary/#encryption-in-transit) protects.

## A worked example

A ClinicLite developer spins up Postgres on a cloud VM so the staging API can reach it. The config looks harmless.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
# postgresql.conf
listen_addresses = '*'          # listen on every interface, including the public IP
# pg_hba.conf
host  all  all  0.0.0.0/0  md5  # accept password logins from anywhere on the internet
# cloud firewall: allow tcp/5432 from 0.0.0.0/0
```

Within hours, automated scanners that sweep the whole internet will find port 5432 open and start guessing passwords. The database is now part of the public attack surface. You can see the problem from the VM itself:

```sh
$ ss -tlnp
State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process
LISTEN  0       244     0.0.0.0:5432         0.0.0.0:*          users:(("postgres",pid=812,fd=6))
LISTEN  0       128     0.0.0.0:22           0.0.0.0:*          users:(("sshd",pid=640,fd=3))
```

`0.0.0.0:5432` means "every interface". The fix is to listen only where the API can reach, restrict who can authenticate, and require TLS.

```sh
# FIXED
# postgresql.conf
listen_addresses = '10.0.3.7'      # private interface only
ssl = on
password_encryption = scram-sha-256
# pg_hba.conf
hostssl  cliniclite  cliniclite_api  10.0.2.0/24  scram-sha-256   # API subnet, TLS only
# cloud firewall: allow tcp/5432 only from the API subnet; no public rule
```

After a restart, `ss -tlnp` shows `10.0.3.7:5432`, and a scan from outside sees nothing. In Kubernetes, the equivalent is a ClusterIP service (never a public LoadBalancer for a database) plus a [**NetworkPolicy**](/start-here/glossary/#networkpolicy) that only lets API pods connect. The [database security page](/data/database-security/) covers roles and connection security in more depth.

## Common mistakes

- *Binding to `0.0.0.0` by default.* Many dev servers and databases listen everywhere. Bind to `127.0.0.1` locally and to a private interface in the cloud.
- *Trusting the source IP alone.* IPs can be shared (NAT, proxies), spoofed over UDP, or forwarded by headers like `X-Forwarded-For` that clients can set. Treat IP as a hint, not an identity.
- *Assuming "internal" means "safe".* Once an attacker is inside one pod, flat internal networks let them reach everything. Segment and require authentication between services.
- *Forgetting DNS records.* A stale CNAME pointing at a deleted bucket or app can be claimed by someone else and serve content on your domain.
- *Plain HTTP between services.* Traffic inside a cloud network can still be observed by anyone who compromises a node. Use TLS or a service mesh with mutual TLS for PHI.
- *Leaving debug ports open.* Ports for debuggers, metrics or admin consoles are often unauthenticated. List them with `ss` and close what you do not need.

## Try it yourself

Everything here runs against your own machine or a domain you control.

1. Look up your own domain: `dig app.yourdomain.example +short`, then `dig app.yourdomain.example +trace` to watch the resolver walk from the root servers down.
2. List what your laptop is listening on: `ss -tlnp` on Linux, or `lsof -nP -iTCP -sTCP:LISTEN` on macOS. Note which services listen on `0.0.0.0` versus `127.0.0.1`.
3. Start a local server and inspect a request:
   ```sh
   python3 -m http.server 8000 --bind 127.0.0.1 &
   curl -v http://127.0.0.1:8000/
   ```
   In the `curl -v` output, lines starting with `*` are connection details, `>` is what you sent, and `<` is what came back.
4. Capture that traffic on the loopback interface and see the handshake:
   ```sh
   sudo tcpdump -i lo -nn 'tcp port 8000'      # use -i lo0 on macOS
   ```
   Run the `curl` again in another terminal and find the `[S]`, `[S.]` and `[.]` flags: SYN, SYN-ACK, ACK. Add `-A` to see the plain-text HTTP inside.
5. Repeat step 4 against an HTTPS site you run and notice that the payload is unreadable. Only capture traffic on networks and machines you own.

## Key terms

- [**IP address**](/start-here/glossary/#ip-address): the numeric address of a machine on a network.
- [**Port**](/start-here/glossary/#port): a number that picks one service on a machine.
- [**TCP**](/start-here/glossary/#tcp): reliable, ordered delivery after a three-way handshake.
- [**UDP**](/start-here/glossary/#udp): fast, connectionless delivery with no guarantees.
- [**DNS**](/start-here/glossary/#dns): the system that turns names into IP addresses.
- [**Packet**](/start-here/glossary/#packet): a chunk of data wrapped in layered headers.
- [**Encryption in transit**](/start-here/glossary/#encryption-in-transit): protecting data while it moves across a network.
- [**Attack surface**](/start-here/glossary/#attack-surface): every place an attacker can try to get in, including open ports.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): Kubernetes rules for which pods may talk to which.

## Go deeper

- [MDN: An overview of HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview)
- [MDN: What is a domain name?](https://developer.mozilla.org/en-US/docs/Learn/Common_questions/Web_mechanics/What_is_a_domain_name)
- [RFC 9293: Transmission Control Protocol](https://datatracker.ietf.org/doc/html/rfc9293)
- [RFC 1034: Domain names, concepts and facilities](https://datatracker.ietf.org/doc/html/rfc1034)
- [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [PostgreSQL: The pg_hba.conf file](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
