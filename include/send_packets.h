/*
 * send_packets.h: from tcpreplay tools by Aaron Turner
 * http://tcpreplay.sourceforge.net/
 * send_packets.h is under BSD license (see below)
 * SIPp is under GPL license
 *
 * Copyright (c) 2001-2004 Aaron Turner.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the names of the copyright owners nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
 * IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#ifndef _SIPP_SEND_PACKETS_H_
#define _SIPP_SEND_PACKETS_H_

#include <time.h>
#include <sys/time.h>
#include <math.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "prepare_pcap.h"

inline void timerdiv(struct timeval* tvp, float div);
inline void float2timer(float time, struct timeval* tvp);

#ifndef TIMEVAL_TO_TIMESPEC
#define TIMEVAL_TO_TIMESPEC(tv, ts) { \
            (ts)->tv_sec = (tv)->tv_sec; \
            (ts)->tv_nsec = (tv)->tv_usec * 1000; }
#endif
/* zero out a timer */
#ifndef timerclear
#define timerclear(tvp)         (tvp)->tv_sec = (tvp)->tv_usec = 0
#endif
/* is timer non-zero? */
#ifndef timerisset
#define timerisset(tvp)         ((tvp)->tv_sec || (tvp)->tv_usec)
#endif
/* add tvp and uvp and store in vvp */
#ifndef timeradd
#define timeradd(tvp, uvp, vvp) \
        do {                                                        \
                (vvp)->tv_sec = (tvp)->tv_sec + (uvp)->tv_sec;      \
                (vvp)->tv_usec = (tvp)->tv_usec + (uvp)->tv_usec;   \
                if ((vvp)->tv_usec >= 1000000) {                    \
                        (vvp)->tv_sec++;                            \
                        (vvp)->tv_usec -= 1000000;                  \
                }                                                   \
        } while (0)
#endif
/* subtract uvp from tvp and store in vvp */
#ifndef timersub
#define timersub(tvp, uvp, vvp)                                     \
        do {                                                        \
                (vvp)->tv_sec = (tvp)->tv_sec - (uvp)->tv_sec;      \
                (vvp)->tv_usec = (tvp)->tv_usec - (uvp)->tv_usec;   \
                if ((vvp)->tv_usec < 0) {                           \
                        (vvp)->tv_sec--;                            \
                        (vvp)->tv_usec += 1000000;                  \
                }                                                   \
        } while (0)
#endif
/* compare tvp and uvp using cmp */
#ifndef timercmp
#define timercmp(tvp, uvp, cmp)                                     \
        (((tvp)->tv_sec == (uvp)->tv_sec) ?                         \
        ((tvp)->tv_usec cmp (uvp)->tv_usec) :                       \
        ((tvp)->tv_sec cmp (uvp)->tv_sec))
#endif
/* multiply tvp by x and store in uvp */
#define timermul(tvp, uvp, x)                                       \
        do {                                                        \
                (uvp)->tv_sec = (tvp)->tv_sec * x;                  \
                (uvp)->tv_usec = (tvp)->tv_usec * x;                \
                while((uvp)->tv_usec > 1000000) {                   \
                        (uvp)->tv_sec++;                            \
                        (uvp)->tv_usec -= 1000000;                  \
                }                                                   \
        } while(0)
/* device tvp by x.  store in tvp */
#define timerdiv2(tvp, x)                                           \
        do {                                                        \
                (tvp)->tv_sec = (tvp)->tv_sec / x;                  \
                (tvp)->tv_usec = (tvp)->tv_usec / x;                \
        } while(0)

/* call specific vars for RTP sending */
typedef struct {
    /* pointer to a RTP pkts container */
    pcap_pkts* pcap;
    struct sockaddr_storage to;
    struct sockaddr_storage from;

    /* non-zero if the *pcap is freed when done playing or aborted */
    int free_pcap_when_done;
    /* -pcap_call_ssrc: what its SSRCs change with, 0 to send them as captured */
    uint32_t ssrc_change;
    uint16_t last_seq_no;

    /* the play in progress: the next packet to send (NULL before the
     * first one), the slot the play started on, and how long after it
     * the next one is due, in microseconds */
    pcap_pkt* next;
    unsigned long long start_us;
    unsigned long long next_us;
} play_args_t;

#ifdef __cplusplus
extern "C"
{
#endif
    int parse_play_args(const char*, const char*, pcap_pkts*);
    int parse_dtmf_play_args(const char*, pcap_pkts*, uint16_t start_seq_no);
    void free_pcaps(pcap_pkts* pkts);
    /* A raw socket to send pcap plays from the address of from */
    int send_packets_socket(const struct sockaddr_storage* from);
    /* Send the packets of a play that are due at now_us (see
     * getmicroseconds()) on a send_packets_socket(). 1 if more are to
     * come, the next at *due_us (in 1 ms if the socket cannot take one
     * now); 0 if the play is over or failed. */
    int send_packets_due(int sock, play_args_t* play, unsigned long long now_us,
                         unsigned long long* due_us);
    /* End a play: free its pcap if it owns it */
    void send_packets_end(play_args_t* play);
    /* Counts a played RTP packet of the given payload size */
    void rtp_pcap_count(unsigned long bytes);
#ifdef __cplusplus
}
#endif
#endif/*_SIPP_SEND_PACKETS_H_*/
