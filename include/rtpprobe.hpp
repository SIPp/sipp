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
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307, USA
 */

/* The RTP round-trip probe, apattern/vpattern 7: each packet's payload
 * carries a magic byte, a 64-bit tag that names the call and media, and
 * a microsecond send stamp, then 0xAA fill. An echoing peer returns it,
 * and the sender times the round trip, even when the peer rewrites the
 * RTP header. */

#ifndef __RTPPROBE__
#define __RTPPROBE__

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

#define RTPPROBE_PATTERN_ID 7
#define RTPPROBE_MAGIC 0x53
/* magic, tag and stamp */
#define RTPPROBE_LEN 13

/* Resolution of the RTT histogram: each octave in this many buckets, so a
 * percentile is reported at most 1/16 (6.25%) high, over 1 us .. 2^26 us
 * (about 67 s). */
#define RTPPROBE_HIST_SUB 16
#define RTPPROBE_HIST_OCTAVES 26
#define RTPPROBE_HIST_BUCKETS (RTPPROBE_HIST_OCTAVES * RTPPROBE_HIST_SUB)
/* the stamps kept to tell a duplicate from a reordered one */
#define RTPPROBE_RING 64

/* The tag of a call's audio or video probe: the process salt in the high
 * half, and the call number with its media bit in the low half, so
 * distinct (call, media) pairs are unique in a process (calls below 2^31).
 * Across processes a collision needs the same salt. */
uint64_t rtpprobe_tag(unsigned long number, bool video);
/* Write a probe's marker and stamp over the start of its payload. */
void rtpprobe_write(unsigned char *payload, uint64_t tag, uint32_t stamp);
/* The tag and stamp of a payload, if it carries them. */
bool rtpprobe_parse(const unsigned char *payload, size_t len, uint64_t *tag, uint32_t *stamp);
/* The payload offset of an RTP packet, past its CSRC list and header
 * extension, or -1 if it has none: a peer that adds either does not hide
 * the marker. */
long rtpprobe_payload_offset(const unsigned char *pkt, size_t len);

/* Round-trip times in microseconds, counted in buckets, so a window, call
 * or run covers every sample in bounded memory. */
struct rtpprobe_histogram_t {
    uint32_t counts[RTPPROBE_HIST_BUCKETS] = {};
    uint64_t total = 0;

    void add(uint32_t us);
    void merge(const rtpprobe_histogram_t &other);
    void clear();
    /* The nearest-rank percentile, as the upper bound of its bucket. */
    uint32_t percentile(unsigned pct) const;
};

/* A call's audio or video probe, over all its probe streams: the echoes
 * that came back, their round trips, and the duplicates and reorders
 * among them. Only its playback thread uses it. */
struct rtpprobe_check_t {
    rtpprobe_check_t(uint64_t tag, unsigned interval_ms);

    /* A probe stream of the same call: a new tag starts the ordering
     * state afresh, while the totals go on. */
    void set_tag(uint64_t new_tag);
    /* The stamp of the next probe sent: unique and ordered, though two
     * sends share a microsecond. */
    uint32_t next_stamp(uint32_t now_us);
    /* Start the window clock, and write the windows that ended. */
    void tick(unsigned long long now_ms, unsigned long call, bool video);
    /* An echo: true if it is ours and not a duplicate. */
    bool observe(const unsigned char *payload, size_t len, uint32_t recv_us, unsigned long long now_ms,
                 unsigned long call, bool video);
    /* The call ended: its partial window, its total row and the run's
     * totals. */
    void finish(unsigned long call, bool video, unsigned long long now_ms);

    uint64_t tag;
    unsigned long long sent = 0;
    unsigned long long matched = 0;
    unsigned long long duplicates = 0;
    unsigned long long late = 0;

private:
    void flush_window(unsigned long long end_ms, unsigned window_ms, unsigned long call, bool video);

    bool has_high = false;
    uint32_t high = 0;
    uint32_t seen[RTPPROBE_RING] = {};
    unsigned seen_len = 0;
    unsigned seen_pos = 0;
    bool stamped = false;
    uint32_t last_stamp = 0;
    rtpprobe_histogram_t samples;
    uint32_t min_us = 0;
    uint32_t max_us = 0;
    unsigned long long sum_us = 0;
    bool has_last_rtt = false;
    uint32_t last_rtt_us = 0;
    double jitter_us = 0;
    /* -rtp_rtt_interval's window: 0 for only the call's total */
    unsigned interval_ms;
    unsigned long long window_start_ms = 0;
    rtpprobe_histogram_t window_samples;
    uint32_t window_min_us = 0;
    uint32_t window_max_us = 0;
    unsigned long long window_sum_us = 0;
    bool window_has_last_rtt = false;
    uint32_t window_last_rtt_us = 0;
    double window_jitter_us = 0;
    unsigned long long window_sent = 0;
    unsigned long long window_matched = 0;
    unsigned long long window_duplicates = 0;
    unsigned long long window_late = 0;
};

/* What one echoed media stream carried, for -trace_probe_tags: the probe
 * tag and how many packets had it. */
struct rtpprobe_echo_t {
    rtpprobe_echo_t(unsigned long call, std::string call_id) : call(call), call_id(std::move(call_id)) {}

    /* A packet the echo returned, without SRTP. */
    void observe(const unsigned char *plain, size_t len);
    /* The call ended: its row, if it carried one tag. */
    void finish(bool video, unsigned long long now_ms);

    unsigned long call;
    std::string call_id;
    bool has_tag = false;
    uint64_t tag = 0;
    unsigned long long packets = 0;
    bool conflict = false;
    /* the fill was checked once; later markers only compare the tag */
    bool fill_checked = false;
};

/* The window of a probe, ms: -rtp_rtt_interval's with -trace_rtp_rtt,
 * else 0. */
unsigned rtpprobe_interval_ms();
/* Write the rows of what finished to -trace_rtp_rtt's and
 * -trace_probe_tags' files, and drop them without the flags. */
void rtpprobe_write_rows();
/* Close the files, and write no more rows: the files grew too big. */
void rtpprobe_stop_traces();
/* At exit: the last rows, and the run's summary on stdout and in
 * -trace_logs' file if a probe ran. */
void rtpprobe_report();

#endif
