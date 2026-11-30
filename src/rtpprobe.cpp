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

#include <algorithm>
#include <cstdio>
#include <mutex>
#include <random>
#include <vector>
#include <fcntl.h>
#include <unistd.h>

#include "sipp.hpp"
#include "rtpprobe.hpp"

/* One probe's round trips, for -trace_rtp_rtt: a window's, or the call's
 * total (window_ms 0). */
struct rtpprobe_row_t {
    unsigned long long date_ms;
    unsigned long call;
    bool video;
    uint64_t tag;
    unsigned window_ms;
    unsigned long long sent;
    unsigned long long matched;
    double min_ms;
    double avg_ms;
    double p95_ms;
    double max_ms;
    /* RFC 3550-style smoothed |difference| of successive round trips */
    double jitter_ms;
    unsigned long long duplicates;
    unsigned long long late;
    unsigned long long missing;
};

/* The tag an echoed media stream carried, for -trace_probe_tags */
struct rtpprobe_echo_row_t {
    unsigned long long date_ms;
    unsigned long call;
    bool video;
    uint64_t tag;
    unsigned long long packets;
    std::string call_id;
};

/* The run's probe totals, for the exit summary */
struct rtpprobe_totals_t {
    unsigned long long calls = 0;
    unsigned long long sent = 0;
    unsigned long long matched = 0;
    unsigned long long duplicates = 0;
    unsigned long long late = 0;
    unsigned long long missing = 0;
    uint32_t min_us = 0;
    uint32_t max_us = 0;
    unsigned long long sum_us = 0;
    rtpprobe_histogram_t samples;
};

/* What the playback threads finished, for the main thread to write */
static std::mutex rows_mutex;
static std::vector<rtpprobe_row_t> rtt_rows;
static std::vector<rtpprobe_echo_row_t> echo_rows;
static rtpprobe_totals_t totals;

static FILE *rtt_file = nullptr;
static FILE *tags_file = nullptr;

/* The process's probe salt: fixed for the process, different between
 * processes. */
static uint32_t rtpprobe_salt()
{
    static const uint32_t salt = std::random_device()();
    return salt;
}

uint64_t rtpprobe_tag(unsigned long number, bool video)
{
    return ((uint64_t)rtpprobe_salt() << 32) | ((uint64_t)(uint32_t)number << 1) | (video ? 1 : 0);
}

void rtpprobe_write(unsigned char *payload, uint64_t tag, uint32_t stamp)
{
    payload[0] = RTPPROBE_MAGIC;
    for (int i = 0; i < 8; i++) {
        payload[1 + i] = (unsigned char)(tag >> (56 - 8 * i));
    }
    for (int i = 0; i < 4; i++) {
        payload[9 + i] = (unsigned char)(stamp >> (24 - 8 * i));
    }
}

bool rtpprobe_parse(const unsigned char *payload, size_t len, uint64_t *tag, uint32_t *stamp)
{
    if (len < RTPPROBE_LEN || payload[0] != RTPPROBE_MAGIC) {
        return false;
    }
    *tag = 0;
    for (int i = 0; i < 8; i++) {
        *tag = *tag << 8 | payload[1 + i];
    }
    *stamp = 0;
    for (int i = 0; i < 4; i++) {
        *stamp = *stamp << 8 | payload[9 + i];
    }
    return true;
}

long rtpprobe_payload_offset(const unsigned char *pkt, size_t len)
{
    if (len < 12 || pkt[0] >> 6 != 2) {
        return -1;
    }
    size_t offset = 12 + 4 * (pkt[0] & 0x0F);
    if (pkt[0] & 0x10) {
        /* one extension header word, then its declared 32-bit words */
        if (len < offset + 4) {
            return -1;
        }
        offset += 4 + 4 * (size_t)(pkt[offset + 2] << 8 | pkt[offset + 3]);
    }
    return offset <= len ? (long)offset : -1;
}

/* The octave and sub-bucket a microsecond value falls in */
static unsigned rtpprobe_bucket(uint32_t us)
{
    if (us <= 1) {
        return 0;
    }
    unsigned e = 31 - __builtin_clz(us);
    if (e >= RTPPROBE_HIST_OCTAVES) {
        return RTPPROBE_HIST_BUCKETS - 1;
    }
    uint32_t base = 1u << e;
    unsigned sub = (unsigned)(((uint64_t)(us - base) * RTPPROBE_HIST_SUB) >> e);
    return std::min<unsigned>(e * RTPPROBE_HIST_SUB + sub, RTPPROBE_HIST_BUCKETS - 1);
}

/* The upper bound of a bucket, microseconds */
static uint32_t rtpprobe_bucket_upper(unsigned i)
{
    if (i == 0) {
        return 1;
    }
    unsigned e = i / RTPPROBE_HIST_SUB;
    unsigned sub = i % RTPPROBE_HIST_SUB;
    uint64_t base = 1ULL << e;
    uint64_t upper = base + ((sub + 1) * base + RTPPROBE_HIST_SUB - 1) / RTPPROBE_HIST_SUB;
    return (uint32_t)std::min<uint64_t>(upper, UINT32_MAX);
}

void rtpprobe_histogram_t::add(uint32_t us)
{
    uint32_t &c = counts[rtpprobe_bucket(us)];
    if (c != UINT32_MAX) {
        c++;
    }
    total++;
}

void rtpprobe_histogram_t::merge(const rtpprobe_histogram_t &other)
{
    for (unsigned i = 0; i < RTPPROBE_HIST_BUCKETS; i++) {
        counts[i] = (uint32_t)std::min<uint64_t>((uint64_t)counts[i] + other.counts[i], UINT32_MAX);
    }
    total += other.total;
}

void rtpprobe_histogram_t::clear()
{
    std::fill(std::begin(counts), std::end(counts), 0);
    total = 0;
}

uint32_t rtpprobe_histogram_t::percentile(unsigned pct) const
{
    if (!total) {
        return 0;
    }
    uint64_t rank = std::max<uint64_t>((total * pct + 99) / 100, 1);
    uint64_t seen = 0;
    for (unsigned i = 0; i < RTPPROBE_HIST_BUCKETS; i++) {
        seen += counts[i];
        if (counts[i] && seen >= rank) {
            return rtpprobe_bucket_upper(i);
        }
    }
    return rtpprobe_bucket_upper(RTPPROBE_HIST_BUCKETS - 1);
}

rtpprobe_check_t::rtpprobe_check_t(uint64_t tag, unsigned interval_ms) : tag(tag), interval_ms(interval_ms) {}

void rtpprobe_check_t::set_tag(uint64_t new_tag)
{
    if (tag != new_tag) {
        tag = new_tag;
        has_high = false;
        seen_len = 0;
        seen_pos = 0;
    }
}

uint32_t rtpprobe_check_t::next_stamp(uint32_t now_us)
{
    /* A catch-up send in the same pass may share the microsecond: the
     * next stamp is then one later. */
    uint32_t diff = now_us - last_stamp;
    last_stamp = stamped && (diff == 0 || diff >= 0x80000000) ? last_stamp + 1 : now_us;
    stamped = true;
    return last_stamp;
}

void rtpprobe_check_t::tick(unsigned long long now_ms, unsigned long call, bool video)
{
    if (!interval_ms) {
        return;
    }
    if (!window_start_ms) {
        window_start_ms = std::max(now_ms, 1ULL);
        return;
    }
    if (now_ms < window_start_ms + interval_ms) {
        return;
    }
    flush_window(window_start_ms + interval_ms, interval_ms, call, video);
    /* Empty windows write nothing: skip them in one step instead of
     * looping once per interval through a long stall. */
    window_start_ms += (now_ms - window_start_ms) / interval_ms * interval_ms;
}

void rtpprobe_check_t::flush_window(unsigned long long end_ms, unsigned window_ms, unsigned long call, bool video)
{
    unsigned long long w_sent = sent - window_sent;
    unsigned long long w_matched = matched - window_matched;
    if (w_sent || w_matched) {
        rtpprobe_row_t row = {end_ms, call, video, tag, window_ms, w_sent, w_matched, window_min_us / 1000.0,
                              w_matched ? (double)window_sum_us / w_matched / 1000.0 : 0.0,
                              window_samples.percentile(95) / 1000.0, window_max_us / 1000.0, window_jitter_us / 1000.0,
                              duplicates - window_duplicates, late - window_late,
                              /* the echo of a window's last packet can come in
                               * the next one: a window can match more than it
                               * sent */
                              w_sent > w_matched ? w_sent - w_matched : 0};
        std::lock_guard lock(rows_mutex);
        rtt_rows.push_back(row);
    }
    window_start_ms = end_ms;
    window_samples.clear();
    window_min_us = window_max_us = 0;
    window_sum_us = 0;
    window_has_last_rtt = false;
    window_jitter_us = 0;
    window_sent = sent;
    window_matched = matched;
    window_duplicates = duplicates;
    window_late = late;
}

bool rtpprobe_check_t::observe(const unsigned char *payload, size_t len, uint32_t recv_us, unsigned long long now_ms,
                               unsigned long call, bool video)
{
    tick(now_ms, call, video);
    uint64_t echo_tag;
    uint32_t stamp;
    if (!rtpprobe_parse(payload, len, &echo_tag, &stamp) || echo_tag != tag) {
        return false;
    }
    if (std::find(seen, seen + seen_len, stamp) != seen + seen_len) {
        duplicates++;
        return false;
    }
    seen[seen_pos] = stamp;
    seen_pos = (seen_pos + 1) % RTPPROBE_RING;
    seen_len = std::min(seen_len + 1, (unsigned)RTPPROBE_RING);
    /* a stamp older than the newest one is a reordered, not a new, packet */
    if (has_high && stamp - high >= 0x80000000) {
        late++;
    } else {
        has_high = true;
        high = stamp;
    }
    uint32_t rtt = recv_us - stamp;
    matched++;
    sum_us += rtt;
    min_us = matched == 1 ? rtt : std::min(min_us, rtt);
    max_us = matched == 1 ? rtt : std::max(max_us, rtt);
    samples.add(rtt);
    /* the window's own figures, for its row */
    bool first_in_window = matched == window_matched + 1;
    window_min_us = first_in_window ? rtt : std::min(window_min_us, rtt);
    window_max_us = first_in_window ? rtt : std::max(window_max_us, rtt);
    window_sum_us += rtt;
    window_samples.add(rtt);
    /* RFC 3550-style jitter on successive distinct round trips (their
     * variation, not one-way jitter): the call's goes on, a window's
     * starts over */
    if (has_last_rtt) {
        jitter_us += ((double)(rtt > last_rtt_us ? rtt - last_rtt_us : last_rtt_us - rtt) - jitter_us) / 16.0;
    }
    has_last_rtt = true;
    last_rtt_us = rtt;
    if (window_has_last_rtt) {
        double d = rtt > window_last_rtt_us ? rtt - window_last_rtt_us : window_last_rtt_us - rtt;
        window_jitter_us += (d - window_jitter_us) / 16.0;
    }
    window_has_last_rtt = true;
    window_last_rtt_us = rtt;
    return true;
}

void rtpprobe_check_t::finish(unsigned long call, bool video, unsigned long long now_ms)
{
    if (interval_ms && window_start_ms && now_ms >= window_start_ms) {
        unsigned long long end = std::max(now_ms, window_start_ms + 1);
        flush_window(end, (unsigned)std::min<unsigned long long>(end - window_start_ms, UINT32_MAX), call, video);
    }
    rtpprobe_row_t row = {now_ms,
                          call,
                          video,
                          tag,
                          0,
                          sent,
                          matched,
                          min_us / 1000.0,
                          matched ? (double)sum_us / matched / 1000.0 : 0.0,
                          samples.percentile(95) / 1000.0,
                          max_us / 1000.0,
                          jitter_us / 1000.0,
                          duplicates,
                          late,
                          sent > matched ? sent - matched : 0};
    std::lock_guard lock(rows_mutex);
    rtt_rows.push_back(row);
    /* the run's totals, from the exact microseconds */
    bool first = !totals.matched;
    totals.calls++;
    totals.sent += sent;
    totals.matched += matched;
    totals.duplicates += duplicates;
    totals.late += late;
    totals.missing += row.missing;
    totals.sum_us += sum_us;
    if (matched) {
        totals.min_us = first ? min_us : std::min(totals.min_us, min_us);
        totals.max_us = std::max(totals.max_us, max_us);
    }
    totals.samples.merge(samples);
}

void rtpprobe_echo_t::observe(const unsigned char *plain, size_t len)
{
    long offset = rtpprobe_payload_offset(plain, len);
    uint64_t echo_tag;
    uint32_t stamp;
    if (offset < 0 || !rtpprobe_parse(plain + offset, len - offset, &echo_tag, &stamp)) {
        return;
    }
    if (!fill_checked) {
        /* Media that merely starts with the magic is not a probe. Padding:
         * the last byte counts the padded bytes, itself included. */
        size_t end = plain[0] & 0x20 ? len - std::min<size_t>(len, plain[len - 1]) : len;
        if (end < (size_t)offset + RTPPROBE_LEN ||
            std::any_of(plain + offset + RTPPROBE_LEN, plain + end, [](unsigned char b) { return b != 0xAA; })) {
            return;
        }
        fill_checked = true;
    }
    packets++;
    if (!has_tag && !conflict) {
        has_tag = true;
        tag = echo_tag;
    } else if (has_tag && tag != echo_tag) {
        /* two tags on one media stream: do not guess a pair */
        has_tag = false;
        conflict = true;
    }
}

void rtpprobe_echo_t::finish(bool video, unsigned long long now_ms)
{
    if (!has_tag || conflict) {
        return;
    }
    std::lock_guard lock(rows_mutex);
    echo_rows.push_back({now_ms, call, video, tag, packets, call_id});
}

unsigned rtpprobe_interval_ms()
{
    if (!dumpRtpRtt) {
        return 0;
    }
    return rtp_rtt_interval == LONG_MIN ? 250 : (unsigned)rtp_rtt_interval;
}

/* A trace file, created with its header on its first row: -1 if it cannot
 * be. */
static FILE *rtpprobe_open(FILE **file, const char *name, const char *kind, const char *what, const char *header)
{
    if (!*file) {
        std::string path =
            name ? name : std::string(scenario_file) + "_" + std::to_string((long)getpid()) + "_" + kind + ".csv";
        /* not world-writable, whatever the umask */
        int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        *file = fd == -1 ? nullptr : fdopen(fd, "w");
        if (fd != -1 && !*file) {
            close(fd);
        }
        if (!*file) {
            WARNING("Unable to open %s file '%s'", what, path.c_str());
            return nullptr;
        }
        fprintf(*file, "%s\n", header);
    }
    return *file;
}

void rtpprobe_write_rows()
{
    std::vector<rtpprobe_row_t> rows;
    std::vector<rtpprobe_echo_row_t> echoes;
    {
        std::lock_guard lock(rows_mutex);
        rows.swap(rtt_rows);
        echoes.swap(echo_rows);
    }
    const char *d = stat_delimiter;
    if (!rows.empty() && dumpRtpRtt) {
        std::string header = std::string("date_ms") + d + "call" + d + "stream" + d + "window_ms" + d + "sent" + d +
                             "matched" + d + "min_ms" + d + "avg_ms" + d + "p95_ms" + d + "max_ms" + d + "jitter_ms" +
                             d + "duplicates" + d + "late" + d + "missing" + d + "tag";
        if (FILE *f = rtpprobe_open(&rtt_file, rtp_rtt_file, "rtp_rtt", "RTP RTT", header.c_str())) {
            for (const rtpprobe_row_t &r : rows) {
                fprintf(f, "%llu%s%lu%s%s%s%u%s%llu%s%llu%s%.3f%s%.3f%s%.3f%s%.3f%s%.3f%s%llu%s%llu%s%llu%s%llu\n",
                        r.date_ms, d, r.call, d, r.video ? "video" : "audio", d, r.window_ms, d, r.sent, d, r.matched,
                        d, r.min_ms, d, r.avg_ms, d, r.p95_ms, d, r.max_ms, d, r.jitter_ms, d, r.duplicates, d, r.late,
                        d, r.missing, d, (unsigned long long)r.tag);
            }
            fflush(f);
        }
    }
    if (!echoes.empty() && dumpProbeTags) {
        std::string header =
            std::string("date_ms") + d + "call" + d + "stream" + d + "tag" + d + "packets" + d + "call_id";
        if (FILE *f = rtpprobe_open(&tags_file, probe_tags_file, "probe_tags", "probe tag", header.c_str())) {
            for (const rtpprobe_echo_row_t &r : echoes) {
                fprintf(f, "%llu%s%lu%s%s%s%llu%s%llu%s%s\n", r.date_ms, d, r.call, d, r.video ? "video" : "audio", d,
                        (unsigned long long)r.tag, d, r.packets, d, r.call_id.c_str());
            }
            fflush(f);
        }
    }
}

void rtpprobe_stop_traces()
{
    dumpRtpRtt = false;
    dumpProbeTags = false;
    for (FILE **f : {&rtt_file, &tags_file}) {
        if (*f) {
            fclose(*f);
            *f = nullptr;
        }
    }
}

/* The exit summary's line, from the run's probe totals */
static std::string rtpprobe_summary(const rtpprobe_totals_t &t)
{
    char line[512];
    snprintf(line, sizeof(line),
             "RTP RTT probe: %llu probe streams, %llu sent, %llu matched, min %.3f ms, avg %.3f ms, p95 %.3f ms, "
             "max %.3f ms, %llu duplicates, %llu late, %llu missing",
             t.calls, t.sent, t.matched, t.min_us / 1000.0, t.matched ? (double)t.sum_us / t.matched / 1000.0 : 0.0,
             t.samples.percentile(95) / 1000.0, t.max_us / 1000.0, t.duplicates, t.late, t.missing);
    return line;
}

void rtpprobe_report()
{
    rtpprobe_write_rows();
    std::string line;
    {
        std::lock_guard lock(rows_mutex);
        if (!totals.calls) {
            return;
        }
        line = rtpprobe_summary(totals);
    }
    printf("%s\n", line.c_str());
    LOG_MSG("%s\n", line.c_str());
}

#ifdef GTEST
#include "gtest/gtest.h"

/* The rows of one call, taken from the run's queue: the tests run in one
 * process, so another call's rows are left alone. */
static std::vector<rtpprobe_row_t> rtpprobe_take_rows_of(unsigned long call)
{
    std::lock_guard lock(rows_mutex);
    std::vector<rtpprobe_row_t> mine, rest;
    for (const rtpprobe_row_t &r : rtt_rows) {
        (r.call == call ? mine : rest).push_back(r);
    }
    rtt_rows.swap(rest);
    return mine;
}

static std::vector<unsigned char> rtpprobe_payload(uint64_t tag, uint32_t stamp)
{
    std::vector<unsigned char> v(160, 0xAA);
    rtpprobe_write(v.data(), tag, stamp);
    return v;
}

static bool rtpprobe_observe(rtpprobe_check_t &p, uint64_t tag, uint32_t stamp, uint32_t recv_us,
                             unsigned long long now_ms, unsigned long call)
{
    std::vector<unsigned char> v = rtpprobe_payload(tag, stamp);
    return p.observe(v.data(), v.size(), recv_us, now_ms, call, false);
}

TEST(RtpProbe, a_probe_packet_carries_its_tag_and_stamp)
{
    std::vector<unsigned char> v = rtpprobe_payload(0x11223344A1B2C3D4ULL, 0x01020304);
    uint64_t tag;
    uint32_t stamp;
    ASSERT_TRUE(rtpprobe_parse(v.data(), v.size(), &tag, &stamp));
    EXPECT_EQ(tag, 0x11223344A1B2C3D4ULL);
    EXPECT_EQ(stamp, 0x01020304u);
    EXPECT_TRUE(std::all_of(v.begin() + RTPPROBE_LEN, v.end(), [](unsigned char b) { return b == 0xAA; }));
    EXPECT_FALSE(rtpprobe_parse(v.data(), RTPPROBE_LEN - 1, &tag, &stamp));
}

TEST(RtpProbe, tags_are_unique_per_call_and_media)
{
    std::vector<uint64_t> tags;
    for (unsigned long number = 0; number < 1000; number++) {
        tags.push_back(rtpprobe_tag(number, false));
        tags.push_back(rtpprobe_tag(number, true));
    }
    std::sort(tags.begin(), tags.end());
    EXPECT_EQ(std::adjacent_find(tags.begin(), tags.end()), tags.end());
}

TEST(RtpProbe, the_payload_offset_follows_csrc_and_the_header_extension)
{
    std::vector<unsigned char> plain(40, 0x80);
    EXPECT_EQ(rtpprobe_payload_offset(plain.data(), plain.size()), 12);
    std::vector<unsigned char> csrc(40, 0x82);
    EXPECT_EQ(rtpprobe_payload_offset(csrc.data(), csrc.size()), 20);
    std::vector<unsigned char> ext(12, 0x90);
    ext.insert(ext.end(), {0xBE, 0xDE, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0});
    EXPECT_EQ(rtpprobe_payload_offset(ext.data(), ext.size()), 12 + 4 + 8);
    std::vector<unsigned char> truncated(14, 0x90);
    EXPECT_EQ(rtpprobe_payload_offset(truncated.data(), truncated.size()), -1);
}

TEST(RtpProbe, stamps_stay_unique_and_ordered)
{
    rtpprobe_check_t p(7, 0);
    EXPECT_EQ(p.next_stamp(1000), 1000u);
    EXPECT_EQ(p.next_stamp(1000), 1001u);
    EXPECT_EQ(p.next_stamp(999), 1002u);
    EXPECT_EQ(p.next_stamp(2000), 2000u);
}

TEST(RtpProbe, a_probe_counts_duplicates_reorders_and_round_trips)
{
    rtpprobe_check_t p(7, 0);
    EXPECT_TRUE(rtpprobe_observe(p, 7, 1000, 1100, 0, 1));
    EXPECT_TRUE(rtpprobe_observe(p, 7, 1020, 1120, 0, 1));
    EXPECT_EQ(p.matched, 2u);
    /* the same stamp again is a duplicate, not a new echo */
    EXPECT_FALSE(rtpprobe_observe(p, 7, 1000, 1150, 0, 1));
    EXPECT_EQ(p.duplicates, 1u);
    /* an older distinct stamp is a reorder */
    EXPECT_TRUE(rtpprobe_observe(p, 7, 1005, 1080, 0, 1));
    EXPECT_EQ(p.matched, 3u);
    EXPECT_EQ(p.late, 1u);
    /* another process's tag is ignored */
    EXPECT_FALSE(rtpprobe_observe(p, 8, 1040, 1060, 0, 1));
    p.sent = 4;
    p.finish(1, false, 1);
    std::vector<rtpprobe_row_t> rows = rtpprobe_take_rows_of(1);
    ASSERT_EQ(rows.size(), 1u);
    const rtpprobe_row_t &row = rows[0];
    EXPECT_EQ(row.sent, 4u);
    EXPECT_EQ(row.matched, 3u);
    EXPECT_EQ(row.missing, 1u);
    EXPECT_NEAR(row.min_ms, 0.075, 1e-9);
    EXPECT_NEAR(row.max_ms, 0.100, 1e-9);
    EXPECT_NEAR(row.avg_ms, 0.0916666667, 1e-6);
    /* RTTs 100, 100, 75 us: the only non-zero |difference| is 25 us */
    EXPECT_NEAR(row.jitter_ms, 0.0015625, 1e-9);
}

TEST(RtpProbe, a_probe_writes_a_row_each_window_and_a_total)
{
    rtpprobe_check_t p(7, 1000);
    p.sent = 2;
    EXPECT_TRUE(rtpprobe_observe(p, 7, 1000, 1100, 100, 42));
    EXPECT_TRUE(rtpprobe_observe(p, 7, 1020, 1160, 200, 42));
    /* the third probe is sent, but its echo lands in the next window: the
     * first window flushes with one sent-but-unanswered probe */
    p.sent = 3;
    EXPECT_TRUE(rtpprobe_observe(p, 7, 2000, 2100, 1200, 42));
    p.sent = 4;
    p.finish(42, false, 2500);
    std::vector<rtpprobe_row_t> rows = rtpprobe_take_rows_of(42);
    ASSERT_EQ(rows.size(), 3u);
    const rtpprobe_row_t &first = rows[0], &last = rows[1], &total = rows[2];
    EXPECT_EQ(first.window_ms, 1000u);
    EXPECT_EQ(first.date_ms, 1100u);
    EXPECT_EQ(first.sent, 3u);
    EXPECT_EQ(first.matched, 2u);
    EXPECT_EQ(first.missing, 1u);
    EXPECT_EQ(last.window_ms, 1400u);
    EXPECT_EQ(last.sent, 1u);
    EXPECT_EQ(last.matched, 1u);
    EXPECT_EQ(total.window_ms, 0u);
    EXPECT_EQ(total.sent, 4u);
    EXPECT_EQ(total.matched, 3u);
    /* window 1 sees 100 then 140 us; window 2 starts over */
    EXPECT_NEAR(first.jitter_ms, 0.0025, 1e-9);
    EXPECT_EQ(last.jitter_ms, 0.0);
    /* the call's jitter goes on across the boundary */
    EXPECT_NEAR(total.jitter_ms, 0.00484375, 1e-9);
    /* empty windows write nothing */
    p.tick(9000, 42, false);
    EXPECT_TRUE(rtpprobe_take_rows_of(42).empty());
}

TEST(RtpProbe, a_call_p95_covers_every_sample_not_just_the_newest)
{
    rtpprobe_check_t p(7, 0);
    /* 30 slow round trips (10 ms) first, then 270 fast ones (1 ms) */
    for (uint32_t i = 0; i < 30; i++) {
        EXPECT_TRUE(rtpprobe_observe(p, 7, i, i + 10000, 0, 91));
    }
    for (uint32_t i = 30; i < 300; i++) {
        EXPECT_TRUE(rtpprobe_observe(p, 7, i, i + 1000, 0, 91));
    }
    p.sent = 300;
    p.finish(91, false, 0);
    std::vector<rtpprobe_row_t> rows = rtpprobe_take_rows_of(91);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_NEAR(rows[0].p95_ms, 10.0, 0.7);
}

TEST(RtpProbe, a_window_p95_covers_every_sample_in_the_window)
{
    rtpprobe_check_t p(7, 1000);
    /* 270 fast round trips first, then 30 slow ones */
    for (uint32_t i = 0; i < 270; i++) {
        EXPECT_TRUE(rtpprobe_observe(p, 7, i, i + 1000, 100, 92));
    }
    for (uint32_t i = 270; i < 300; i++) {
        EXPECT_TRUE(rtpprobe_observe(p, 7, i, i + 10000, 100, 92));
    }
    p.sent = 300;
    p.finish(92, false, 500);
    std::vector<rtpprobe_row_t> rows = rtpprobe_take_rows_of(92);
    auto window = std::find_if(rows.begin(), rows.end(), [](const rtpprobe_row_t &r) { return r.window_ms > 0; });
    ASSERT_NE(window, rows.end());
    EXPECT_NEAR(window->p95_ms, 10.0, 0.7);
}

TEST(RtpProbe, an_echo_notes_the_probe_tag_of_its_media)
{
    auto packet = [](uint64_t tag, unsigned char fill) {
        std::vector<unsigned char> v = {0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        v.insert(v.end(), 160, fill);
        if (fill == 0xAA) {
            rtpprobe_write(v.data() + 12, tag, 1000);
        }
        return v;
    };
    rtpprobe_echo_t e(42, "abc@host");
    std::vector<unsigned char> v = packet(7, 0xAA);
    e.observe(v.data(), v.size());
    e.observe(v.data(), v.size());
    EXPECT_TRUE(e.has_tag);
    EXPECT_EQ(e.tag, 7u);
    EXPECT_EQ(e.packets, 2u);
    /* media that merely starts with the magic is not a probe */
    rtpprobe_echo_t other(43, "def@host");
    v = packet(7, 0x55);
    v[12] = RTPPROBE_MAGIC;
    other.observe(v.data(), v.size());
    EXPECT_EQ(other.packets, 0u);
    /* a second, different tag voids the record rather than guessing a pair */
    v = packet(8, 0xAA);
    e.observe(v.data(), v.size());
    EXPECT_FALSE(e.has_tag);
    EXPECT_TRUE(e.conflict);
}

TEST(RtpProbe, the_summary_counts_probe_streams_not_calls)
{
    rtpprobe_totals_t t;
    t.calls = 2;
    t.sent = t.matched = 10;
    t.min_us = 100;
    t.max_us = 200;
    t.sum_us = 1500;
    t.samples.add(100);
    t.samples.add(200);
    EXPECT_NE(rtpprobe_summary(t).find("2 probe streams"), std::string::npos);
}
#endif
