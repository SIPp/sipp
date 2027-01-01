/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 *  Author : Guillaume TEISSIER from FTR&D 02/02/2006
 */
#include "config.h"

#include <pcap.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <string.h>

#include "defines.h"
#include "prepare_pcap.h"

/* Platform-specific endian conversion */
#if defined(HAVE_ENDIAN_H)
#include <endian.h>
#elif defined(HAVE_SYS_ENDIAN_H)
#include <sys/endian.h>
#elif defined(HAVE_OSBYTEORDER_H)
#include <libkern/OSByteOrder.h>
#define le16toh(x) OSSwapLittleToHostInt16(x)
#else
#error "No endian conversion header found - need endian.h, sys/endian.h, or OSByteOrder.h"
#endif

#ifndef HAVE_UDP_UH_PREFIX
#define uh_ulen len
#define uh_sum check
#define uh_sport source
#define uh_dport dest
#endif

/* Helpful RFCs for DTMF generation.
 * https://tools.ietf.org/html/rfc4733
 * https://tools.ietf.org/html/rfc3550
 */

/* We only need the fields, which are necessary to determine the type of the next header.
 * we could also define our own structures for UDP and IPv4. We currently use the structures
 * made available by the platform, as we had no problems to get them on all supported platforms.
 */

typedef struct _ether_type_hdr {
    uint16_t ether_type; /* we only need the type, so we can determine, if the next header is IPv4 or IPv6 */
} ether_type_hdr;

int check(uint16_t *buffer, int len)
{
    int sum;
    int i;
    sum = 0;

    for (i=0; i<(len&~1); i+= 2)
        sum += *buffer++;

    if (len & 1) {
        sum += htons((*(const uint8_t*)buffer) << 8);
    }
    return sum;
}

uint16_t checksum_carry(int s)
{
    int s_c = (s >> 16) + (s & 0xffff);
    return (~(s_c + (s_c >> 16)) & 0xffff);
}

/* RTP version 2 with its header, or RTCP with a sender's SSRC */
static int is_rtp(const uint8_t *payload, size_t len)
{
    return len >= 12 && payload[0] >> 6 == 2;
}

/* RTCP by its packet type, on the port of RTP too (RFC 5761 4) */
static int is_rtcp(const uint8_t *payload, size_t len)
{
    return len >= 8 && payload[0] >> 6 == 2 && payload[1] >= 192 && payload[1] <= 223;
}

uint32_t pcap_ssrc_change(const pcap_pkts *pkts, uint32_t ssrc)
{
    const pcap_pkt *pkt;

    for (pkt = pkts->pkts; pkt < pkts->max; pkt++) {
        const uint8_t *payload = pkt->data + sizeof(struct udphdr);
        const size_t len = pkt->pktlen > sizeof(struct udphdr) ? pkt->pktlen - sizeof(struct udphdr) : 0;
        if (is_rtp(payload, len) && !is_rtcp(payload, len)) {
            uint32_t captured;
            memcpy(&captured, payload + 8, sizeof(captured));
            return ntohl(captured) ^ ssrc;
        }
    }
    return 0;
}

static int change_ssrc(uint8_t *at, uint32_t change)
{
    uint16_t words[2];
    uint32_t ssrc;
    int sum;

    memcpy(words, at, sizeof(words));
    sum = (0xffff - words[0]) + (0xffff - words[1]);
    memcpy(&ssrc, at, sizeof(ssrc));
    ssrc ^= htonl(change);
    memcpy(at, &ssrc, sizeof(ssrc));
    memcpy(words, at, sizeof(words));
    return sum + words[0] + words[1];
}

int pcap_change_ssrc(uint8_t *payload, size_t len, uint32_t change)
{
    int sum = 0;

    if (is_rtcp(payload, len)) {
        /* each packet of a compound one has its length, in words less one */
        while (is_rtcp(payload, len)) {
            const size_t size = 4 * ((size_t)(payload[2] << 8 | payload[3]) + 1);
            if (size < 8 || size > len) {
                break;
            }
            sum += change_ssrc(payload + 4, change);
            payload += size;
            len -= size;
        }
    } else if (is_rtp(payload, len)) {
        sum = change_ssrc(payload + 8, change);
    }
    return sum;
}

char errbuf[PCAP_ERRBUF_SIZE];

/* get octet offset to EtherType block in 802.11 frame
 */
size_t get_802_11_ethertype_offset(int link, const uint8_t* pktdata)
{
    size_t offset = 0;
    uint8_t frame_type = 0;     /* 2 bits */
    uint8_t frame_sub_type = 0; /* 4 bits */
    uint16_t frame_ctl_fld;     /* Frame Control Field */

    /* get RadioTap header length */
    if (link == DLT_IEEE802_11_RADIO) {
        uint16_t rdtap_hdr_len = 0;
        /* http://www.radiotap.org */
        /* rdtap_version[1], pad[1], rdtap_hdr_len[2], rdtap_flds[4] */
        memcpy(&rdtap_hdr_len, pktdata + 2, sizeof(rdtap_hdr_len));
        /* http://radiotap.org */
        /* all data fields in the radiotap header are to be specified
         * in little-endian order */
        rdtap_hdr_len = le16toh(rdtap_hdr_len);
        offset += rdtap_hdr_len;
    }

    memcpy(&frame_ctl_fld, pktdata + offset, sizeof(frame_ctl_fld));
    /* extract frame type and subtype from Frame Control Field */
    frame_type = frame_sub_type = frame_ctl_fld>>8;
    frame_type = frame_type>>2 & 0x03;
    frame_sub_type >>= 4;
    if (frame_type < 0x02) {
        /* Control or Management frame, so ignore it and try to get
         * EtherType from next one */
        offset = 0;
    } else if (frame_type == 0x02) {
        /* only Data frames carry the relevant payload and EtherType */
        if (frame_sub_type < 0x04
            || (frame_sub_type > 0x07 && frame_sub_type < 0x0c)) {
            /* MAC header of a Data frame is at least 24 and at most 36
             * octets long */
            size_t mac_hdr_len = 24;
            uint8_t llc_hdr[8] = { 0x00 };
            while (mac_hdr_len <= 36) {
                /* attempt to get Logical-Link Control header */
                /* dsap[1],ssap[1],ctrl_fld[1],org_code[3],ethertype[2] */
                memcpy(llc_hdr, pktdata + offset + mac_hdr_len, sizeof(llc_hdr));
                /* check if Logical-Link Control header */
                if (llc_hdr[0] == 0xaa && llc_hdr[1] == 0xaa && llc_hdr[2] == 0x03) {
                    /* get EtherType and convert to host byte-order.
                     * (reduce by sizeof(eth_type)) */
                    offset += mac_hdr_len + (sizeof(llc_hdr) - sizeof(uint16_t));
                    break;
                }
                mac_hdr_len++;
            }
        } else {
            /* could be Null Data frame, so ignore it and try to get
             * EtherType from next one */
            offset = 0;
        }
    } else {
        ERROR("Unsupported frame type %d", frame_type);
    }
    return offset;
}

/* get octet offset to EtherType block
 */
size_t get_ethertype_offset(int link, const uint8_t* pktdata)
{
    int is_le_encoded = 0; /* little endian */
    uint16_t eth_type = 0;
    size_t offset = 0;

    /* http://www.tcpdump.org/linktypes.html */
    if (link == DLT_EN10MB) {
        /* srcmac[6], dstmac[6], ethertype[2] */
        offset = 12;
    /* Layer 3 IP packets / raw IP
     * https://github.com/the-tcpdump-group/libpcap/blob/master/pcap/dlt.h#L111
     */
    } else if (link == DLT_RAW) {
        return 0;
    } else if (link == DLT_LINUX_SLL) {
        /* http://www.tcpdump.org/linktypes/LINKTYPE_LINUX_SLL.html */
        /* pkttype[2], arphrd_type[2], lladdrlen[2], lladdr[8], ethertype[2] */
        offset = 14;
    } else if (link == DLT_IEEE802_11
               || link == DLT_IEEE802_11_RADIO) {
        offset = get_802_11_ethertype_offset(link, pktdata);
        /* multi-octet fields in 802.11 frame are to be specified in
         * little-endian order */
        is_le_encoded = 1;
    } else {
        ERROR("Unsupported link-type %d", link);
    }

    if (offset) {
        /* get EtherType and convert to host byte order */
        memcpy(&eth_type, pktdata + offset, sizeof(eth_type));
        eth_type = (is_le_encoded) ? le16toh(eth_type) : ntohs(eth_type);
        /* check if Ethernet 802.1Q VLAN */
        if (eth_type == 0x8100) {
            /* vlan_tag[4] */
            offset += 4;
        }
    }
    return offset;
}

/* prepare a pcap file
 */
int prepare_pkts(const char* file, pcap_pkts* pkts)
{
    pcap_t* pcap;
#ifdef HAVE_PCAP_NEXT_EX
    struct pcap_pkthdr* pkthdr = NULL;
#else
    struct pcap_pkthdr pkthdr_storage;
    struct pcap_pkthdr* pkthdr = &pkthdr_storage;
#endif
    const uint8_t* pktdata = NULL;
    int n_pkts = 0;
    u_long max_length = 0;
    size_t ether_type_offset;
    uint16_t base = 0xffff;
    u_long pktlen;
    pcap_pkt* pkt_index;
    ether_type_hdr* ethhdr;

    struct ip* iphdr;
    struct ip6_hdr* ip6hdr;
    struct udphdr* udphdr;
    const uint8_t* pktend;
    int datalink;

    pkts->pkts = NULL;

    pcap = pcap_open_offline(file, errbuf);
    if (!pcap)
        ERROR("Can't open PCAP file '%s': %s", file, errbuf);
    datalink = pcap_datalink(pcap);
#ifdef HAVE_PCAP_NEXT_EX
    while (pcap_next_ex(pcap, &pkthdr, &pktdata) == 1) {
#else
    while ((pktdata = pcap_next(pcap, pkthdr)) != NULL) {
#endif
        if (pkthdr->len != pkthdr->caplen) {
            ERROR("You got truncated packets. Please create a new dump with -s0");
        }

        pktend = pktdata + pkthdr->caplen;
        if (datalink == DLT_RAW) {
            iphdr = (struct ip*)((char*)pktdata);
        } else {
            /* Each frame's own offset: one may have a VLAN tag and the
             * next none, and 802.11 headers vary in length. */
            ether_type_offset = get_ethertype_offset(datalink, pktdata);
            if (!ether_type_offset) {
                /* No EtherType: an 802.11 control or management frame. */
                fprintf(stderr, "Ignoring non IP{4,6} packet!\n");
                continue;
            }
            ethhdr = (ether_type_hdr *)(pktdata + ether_type_offset);
            if (ntohs(ethhdr->ether_type) != 0x0800 /* IPv4 */
                    && ntohs(ethhdr->ether_type) != 0x86dd) { /* IPv6 */
                fprintf(stderr, "Ignoring non IP{4,6} packet, got ether_type %hu (%04x)!\n",
                        ntohs(ethhdr->ether_type), ntohs(ethhdr->ether_type));
                continue;
            }
            iphdr = (struct ip*)((char*)ethhdr + sizeof(*ethhdr));
        }

        if (iphdr && iphdr->ip_v == 6) {
            /* ipv6 */
            uint8_t nxt;
            const uint8_t* hdr;

            ip6hdr = (struct ip6_hdr*)(void*)iphdr;
            nxt = ip6hdr->ip6_nxt;
            hdr = (const uint8_t*)ip6hdr + sizeof(*ip6hdr);
            /* Step over the hop-by-hop, routing and destination options
             * headers (next header[1], length in 8 octets, less 1[1]).
             * A fragment is not UDP to play. */
            while ((nxt == IPPROTO_HOPOPTS || nxt == IPPROTO_ROUTING
                    || nxt == IPPROTO_DSTOPTS) && hdr + 8 <= pktend) {
                nxt = hdr[0];
                hdr += (hdr[1] + 1) * 8;
            }
            if (nxt != IPPROTO_UDP || hdr + sizeof(*udphdr) > pktend) {
                fprintf(stderr, "prepare_pcap.c: Ignoring non UDP packet!\n");
                continue;
            }
            udphdr = (struct udphdr*)(void*)hdr;
        } else {
            /* ipv4 */
            if (iphdr->ip_p != IPPROTO_UDP) {
                fprintf(stderr, "prepare_pcap.c: Ignoring non UDP packet!\n");
                continue;
            }
            udphdr = (struct udphdr*)((char*)iphdr + (iphdr->ip_hl << 2));
        }

        pktlen = ntohs(udphdr->uh_ulen);
        if (pktlen > PCAP_MAXPACKET) {
            ERROR("Packet %d with size 0x%lx is too big! "
                  "Recompile with bigger PCAP_MAXPACKET in prepare_pcap.h",
                  n_pkts, pktlen);
        }

        /* BUG: inefficient */
        pkts->pkts = (pcap_pkt *)realloc(pkts->pkts, sizeof(*(pkts->pkts)) * (n_pkts + 1));
        if (!pkts->pkts)
            ERROR("Can't re-allocate memory for pcap pkt");
        pkt_index = pkts->pkts + n_pkts;
        pkt_index->pktlen = pktlen;
        pkt_index->ts = pkthdr->ts;
        pkt_index->data = (unsigned char *) malloc(pktlen); /* BUG: inefficient */
        if (!pkt_index->data)
            ERROR("Can't allocate memory for pcap pkt data");
        memcpy(pkt_index->data, udphdr, pktlen);

        udphdr->uh_sum = 0;

        /* compute a partial udp checksum */
        /* not including port that will be changed */
        /* when sending RTP */
        pkt_index->partial_check = check((uint16_t*)&udphdr->uh_ulen, pktlen - 4) + ntohs(IPPROTO_UDP + pktlen);
        if (max_length < pktlen)
            max_length = pktlen;
        if (base > ntohs(udphdr->uh_dport))
            base = ntohs(udphdr->uh_dport);
        n_pkts++;
    }
    pkts->max = pkts->pkts + n_pkts;
    pkts->max_length = max_length;
    pkts->base = base;
    pcap_close(pcap);

    return 0;
}

struct rtphdr {
/* Bit-fields are always assigned to the first available bit, possibly
 * constrained by other factors, such as alignment. That means that they
 * start at the low order bit for little-endian, and the high order bit
 * for big-endian. This is the "right" way to do things. It is very
 * unusual for a compiler to do this differently. */
#if BYTE_ORDER == LITTLE_ENDIAN
    uint8_t csicnt:4;
    uint8_t extension:1;
    uint8_t padding:1;
    uint8_t version:2;

    uint8_t payload_type:7;
    uint8_t marker:1;
#elif BYTE_ORDER == BIG_ENDIAN
    uint8_t version:2;
    uint8_t padding:1;
    uint8_t extension:1;
    uint8_t csicnt:4;

    uint8_t marker:1;
    uint8_t payload_type:7;
#else
#error "Please fix endian macros"
#endif

    uint16_t seqno;
    uint32_t timestamp;
    uint32_t ssrcid;
};

struct rtpevent {
    uint8_t event_id;

#if BYTE_ORDER == LITTLE_ENDIAN
    uint8_t volume:6;
    uint8_t reserved:1;
    uint8_t end_of_event:1;
#elif BYTE_ORDER == BIG_ENDIAN
    uint8_t end_of_event:1;
    uint8_t reserved:1;
    uint8_t volume:6;
#else
#error "Please fix endian macros"
#endif

    uint16_t duration;
};

struct dtmfpacket {
    struct udphdr udp;
    struct rtphdr rtp;
    struct rtpevent dtmf;
};

struct rtpnoop {
#if BYTE_ORDER == LITTLE_ENDIAN
    uint32_t reserved:31;
    uint32_t request_rtcp:1;
#elif BYTE_ORDER == BIG_ENDIAN
    uint32_t request_rtcp:1;
    uint32_t reserved:31;
#else
#error "Please fix endian macros"
#endif
};

struct nooppacket {
    struct udphdr udp;
    struct rtphdr rtp;
    struct rtpnoop noop;
};

static u_long dtmf_ssrcid = 0;

static void fill_default_udphdr(struct udphdr* udp, u_long pktlen)
{
    udp->uh_ulen = htons(pktlen);
    udp->uh_sum = 0;
    udp->uh_sport = 0;
    udp->uh_dport = 0;
}

static void fill_default_rtphdr(struct rtphdr* rtp, int marker, int seqno, int ts,
                                uint8_t payload_type)
{
    rtp->version = 2;
    rtp->padding = 0;
    rtp->extension = 0;
    rtp->csicnt = 0;
    rtp->marker = marker;
    rtp->payload_type = payload_type;
    rtp->seqno = htons(seqno);
    rtp->timestamp = htonl(ts);
    rtp->ssrcid = htonl(dtmf_ssrcid);
}

static void fill_default_dtmf(struct dtmfpacket* dtmfpacket, int marker, int seqno,
                              uint32_t ts, char digit, int eoe, unsigned long duration,
                              uint8_t payload_type)
{
    const u_long pktlen = sizeof(*dtmfpacket);

    fill_default_udphdr(&dtmfpacket->udp, pktlen);
    fill_default_rtphdr(&dtmfpacket->rtp, marker, seqno, ts, payload_type);

    dtmfpacket->dtmf.event_id = digit;
    dtmfpacket->dtmf.end_of_event = eoe;
    dtmfpacket->dtmf.reserved = 0;
    dtmfpacket->dtmf.volume = 10;
    dtmfpacket->dtmf.duration = htons(duration * 8);
}

static void fill_default_noop(struct nooppacket* nooppacket, int seqno, int ts,
                              uint8_t payload_type)
{
    const u_long pktlen = sizeof(*nooppacket);

    fill_default_udphdr(&nooppacket->udp, pktlen);
    /* 97 for noop, unless the events use it */
    fill_default_rtphdr(&nooppacket->rtp, 0, seqno, ts, payload_type == 97 ? 96 : 97);

    nooppacket->noop.request_rtcp = 0;
    nooppacket->noop.reserved = 0;
}

static void prepare_dtmf_digit_start(
        pcap_pkts* pkts, int* n_pkts, uint16_t start_seq_no, int n_digits,
        unsigned char uc_digit, unsigned long tone_len, unsigned long ts_offset, unsigned timestamp_start,
        uint8_t payload_type)
{
    const u_long pktlen = sizeof(struct dtmfpacket);
    unsigned long cur_tone_len = 0;
    int marked = 0;

    while (cur_tone_len < tone_len) {
        unsigned long ts = ts_offset + (n_digits + 1) * tone_len * 2 + cur_tone_len;
        pcap_pkt* pkt_index;
        struct dtmfpacket* dtmfpacket;

        /* BUG: inefficient */
        pkts->pkts = realloc(pkts->pkts, sizeof(*pkts->pkts) * (*n_pkts + 1));
        if (!pkts->pkts) {
            ERROR("Can't re-allocate memory for dtmf pcap pkt");
        }

        pkt_index = pkts->pkts + *n_pkts;
        pkt_index->pktlen = pktlen;
        pkt_index->ts.tv_sec = ts / 1000;
        pkt_index->ts.tv_usec = (ts % 1000) * 1000;
        pkt_index->data = malloc(pktlen); /* BUG: inefficient */
        if (!pkt_index->data) {
            ERROR("Can't allocate memory for pcap pkt data");
        }

        dtmfpacket = (struct dtmfpacket*)pkt_index->data;

        fill_default_dtmf(dtmfpacket, !marked,
                          *n_pkts + start_seq_no, n_digits * tone_len * 2 * 8 + timestamp_start,
                          uc_digit, 0, cur_tone_len, payload_type);
        marked = 1; /* set marker once per event */

        pkt_index->partial_check = check(&dtmfpacket->udp.uh_ulen, pktlen - 4) + ntohs(IPPROTO_UDP + pktlen);

        (*n_pkts)++;
        cur_tone_len += 20;
    }
}

static void prepare_dtmf_digit_end(
        pcap_pkts* pkts, int* n_pkts, uint16_t start_seq_no, int n_digits,
        unsigned char uc_digit, unsigned long tone_len, unsigned long ts_offset, unsigned timestamp_start,
        uint8_t payload_type)
{
    const u_long pktlen = sizeof(struct dtmfpacket);
    int i;

    for (i = 0; i < 3; i++) {
        unsigned long ts = ts_offset + (n_digits + 1) * tone_len * 2 + tone_len + i + 1;
        pcap_pkt* pkt_index;
        struct dtmfpacket* dtmfpacket;

        /* BUG: inefficient */
        pkts->pkts = realloc(pkts->pkts, sizeof(*pkts->pkts) * (*n_pkts + 1));
        if (!pkts->pkts) {
            ERROR("Can't re-allocate memory for dtmf pcap pkt");
        }

        pkt_index = pkts->pkts + *n_pkts;
        pkt_index->pktlen = pktlen;
        pkt_index->ts.tv_sec = ts / 1000;
        pkt_index->ts.tv_usec = (ts % 1000) * 1000;
        pkt_index->data = malloc(pktlen);
        if (!pkt_index->data) {
            ERROR("Can't allocate memory for pcap pkt data");
        }

        dtmfpacket = (struct dtmfpacket*)pkt_index->data;
        fill_default_dtmf(dtmfpacket, 0,
                          *n_pkts + start_seq_no, n_digits * tone_len * 2 * 8 + timestamp_start,
                          uc_digit, 1, tone_len, payload_type);

        pkt_index->partial_check = check(&dtmfpacket->udp.uh_ulen, pktlen - 4) + ntohs(IPPROTO_UDP + pktlen);

        (*n_pkts)++;
    }
}

static void prepare_noop(
        pcap_pkts* pkts, int* n_pkts, uint16_t* start_seq_no,
        unsigned long *ts_offset, unsigned *timestamp_start, uint8_t payload_type)
{
    const u_long pktlen = sizeof(struct nooppacket); /* not dtmfpacket */
    int i;

    for (i = 0; i < 20; i++) { /* 400ms of nothingness */
        unsigned long ts = *ts_offset;
        pcap_pkt* pkt_index;
        struct nooppacket* nooppacket;

        *ts_offset += 20;

        /* BUG: inefficient */
        pkts->pkts = realloc(pkts->pkts, sizeof(*pkts->pkts) * (*n_pkts + 1));
        if (!pkts->pkts) {
            ERROR("Can't re-allocate memory for noop pcap pkt");
        }

        pkt_index = pkts->pkts + *n_pkts;
        pkt_index->pktlen = pktlen;
        pkt_index->ts.tv_sec = ts / 1000;
        pkt_index->ts.tv_usec = (ts % 1000) * 1000;
        pkt_index->data = malloc(pktlen);
        if (!pkt_index->data) {
            ERROR("Can't allocate memory for pcap pkt data");
        }

        nooppacket = (struct nooppacket*)pkt_index->data;
        fill_default_noop(nooppacket, *n_pkts + *start_seq_no, *timestamp_start + ts * 8,
                          payload_type);

        pkt_index->partial_check = check(&nooppacket->udp.uh_ulen, pktlen - 4) + ntohs(IPPROTO_UDP + pktlen);

        (*n_pkts)++;
    }

    /* RTP timestamps count 8 kHz samples, packet times milliseconds */
    *timestamp_start += *ts_offset * 8;
}

/* The RFC 2833 event of a DTMF digit, or -1 if it is none */
static int dtmf_event(char digit)
{
    static const char events[] = "0123456789*#ABCD";
    const char* event = digit ? strchr(events, digit) : NULL;

    return event ? event - events : -1;
}

/* Parse an integer field from min to max into *value, which an empty
 * field leaves as it is. Returns 0 if the field is invalid. */
static int parse_dtmf_field(const char* field, long min, long max, long* value)
{
    char* end;
    long parsed;

    if (!*field) {
        return 1;
    }
    parsed = strtol(field, &end, 10);
    if (end == field || *end || parsed < min || parsed > max) {
        return 0;
    }
    *value = parsed;
    return 1;
}

/* Split play_dtmf's "digits[,tone_length[,payload_type]]" in place,
 * leaving the digits in args, and parse the tone length and payload
 * type. An invalid field keeps its default; the description of the
 * first problem is returned, NULL if there is none.
 */
const char* parse_dtmf(char* args, unsigned long* tone_len, uint8_t* payload_type)
{
    const char* error = NULL;
    char* length = strchr(args, ',');
    char* pt = NULL;
    const char* digit;
    long value;

    if (length) {
        *length++ = '\0';
        pt = strchr(length, ',');
        if (pt) {
            *pt++ = '\0';
        }
    }

    /* check from the end, so that the first problem is the one left */
    value = 96; /* telephone-event, as in the SDP */
    if (pt && !parse_dtmf_field(pt, 0, 127, &value)) {
        error = "the payload type is not 0 to 127 (default 96)";
    }
    *payload_type = value;
    value = 200;
    if (length && !parse_dtmf_field(length, 50, 2000, &value)) {
        error = "the tone length is not 50 to 2000 ms (default 200)";
    }
    *tone_len = value;
    digit = args;
    while (*digit && dtmf_event(*digit) < 0) {
        digit++;
    }
    if (!*digit) {
        error = "no digit to send (0-9, *, #, A-D)";
    }
    return error;
}

/* prepare a dtmf pcap of the digits (see parse_dtmf)
 */
int prepare_dtmf(const char* digits, unsigned long tone_len, uint8_t payload_type,
                 pcap_pkts* pkts, uint16_t start_seq_no)
{
    const u_long pktlen = sizeof(struct dtmfpacket);
    int n_pkts = 0;
    int n_digits = 0;
    int needs_filler = 0; /* warm up the stream */
    const char* digit;

    unsigned long ts_offset = 0; /* packet timestamp */
    unsigned timestamp_start = 24000; /* RTP timestamp, should be random */

    /* generate random ssrc */
    if (dtmf_ssrcid == 0) {
        dtmf_ssrcid = rand();
    }

    /* If we see the DTMF as part of the entire audio stream, we'd need
     * to reuse the SSRC, but it's legal to start a new stream (new
     * SSRC) like we do.  Note that the new SSRC that will cause some
     * devices to not pick up on the first event as quickly: we can work
     * around that by adding a few empty RTP packets with this SSRC
     * first. */
    dtmf_ssrcid++;
    /* Because we need to warm up the stream (puncture NAT, make phone
     * accept the SSRC(?)), we add a few filler packets first. */
    needs_filler = 1;

    pkts->pkts = NULL;

    for (digit = digits; *digit; digit++) {
        int event = dtmf_event(*digit);

        if (event < 0) {
            continue;
        }

        if (needs_filler) {
            prepare_noop(pkts, &n_pkts, &start_seq_no, &ts_offset,
                         &timestamp_start, payload_type);
            needs_filler = 0;
        }

        prepare_dtmf_digit_start(pkts, &n_pkts, start_seq_no, n_digits, event,
                                 tone_len, ts_offset, timestamp_start, payload_type);
        prepare_dtmf_digit_end(pkts, &n_pkts, start_seq_no, n_digits, event,
                               tone_len, ts_offset, timestamp_start, payload_type);

        n_digits++;
    }

    pkts->max = pkts->pkts + n_pkts;
    pkts->max_length = pktlen;
    pkts->base = 0;

    return n_pkts;
}
