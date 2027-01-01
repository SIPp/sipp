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
 *
 *  Author : Deon van der Westhuysen - June 2012 - Vodacom PTY LTD
 */
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>

#include "sipp.hpp"
#include <unistd.h>
#include <poll.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <pthread.h>
#include "rtpstream.hpp"
#include "poller.hpp"
#include "srtp_channel.hpp"
#include "srtp_stream.hpp"

#include <sys/time.h>
#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <vector>
#include <errno.h>
#include <sstream>
#include <fcntl.h>

/* stub to add extra debugging/logging... */
static void debugprint(const char* format, ...)
{
#if 0
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
#endif
}

static unsigned long tid_self() {
    return reinterpret_cast<unsigned long>(pthread_self());
}

struct free_delete {
    void operator()(void* x) { free(x); }
};
template<class T> using my_unique_ptr = std::unique_ptr<T, free_delete>;

#define RTPSTREAM_FILESPERBLOCK       16
#define RTPSTREAM_THREADBLOCKSIZE     16
#define MAX_UDP_RECV_BUFFER           8192
#define MAX_UDP_SEND_BUFFER           8192
#define RTCP_DRAIN_MS                 1000
/* what waits on a shared port for a stream that is not read */
#define RTPSTREAM_UNREAD_BYTES 4096
/* a playback thread's stack: its RTP, SRTP and pcap plays and echoes run
 * in 64 KB, where the 8 MB default of hundreds of threads would take
 * gigabytes of address space */
#define RTPSTREAM_THREAD_STACK        (256 * 1024)

#define TI_NULL_AUDIOIP               0x001
#define TI_NULL_VIDEOIP               0x002
#define TI_NULLIP                     (TI_NULL_AUDIOIP | TI_NULL_VIDEOIP)
#define TI_PAUSERTP                   0x004
#define TI_ECHORTP                    0x008  /* Not currently implemented */
#define TI_KILLTASK                   0x010
#define TI_RECONNECTSOCKET            0x020
#define TI_PLAYFILE                   0x040
#define TI_PAUSERTPAPATTERN           0x080
#define TI_PLAYAPATTERN               0x100
#define TI_PAUSERTPVPATTERN           0x200
#define TI_PLAYVPATTERN               0x400
#define TI_CONFIGFLAGS                (TI_KILLTASK | TI_RECONNECTSOCKET | TI_PLAYFILE | TI_PLAYAPATTERN | TI_PLAYVPATTERN)

#define PATTERN1        0xAA
#define PATTERN2        0xBB
#define PATTERN3        0xCC
#define PATTERN4        0xDD
#define PATTERN5        0xEE
#define PATTERN6        0xFF
#define NUMPATTERNS 7 /* 7: the RTT probe, 0xAA filled */

struct rtp_header_t
{
    uint16_t         flags;
    uint16_t         seq;
    uint32_t         timestamp;
    uint32_t         ssrc_id;
};

/* The part of a packet buffer that a packet of the stream fills: clearing
 * all of it for each packet kept all of its pages in use, in each thread */
static size_t rtpstream_packet_len(int bytes_per_packet)
{
    size_t len = sizeof(rtp_header_t) + (bytes_per_packet > 0 ? bytes_per_packet : 0);
    return std::min(len, (size_t) MAX_UDP_SEND_BUFFER);
}

/* A packet buffer of a stream: its header and payload */
static size_t rtpstream_buffer_len(int bytes_per_packet)
{
    return sizeof(rtp_header_t) + (bytes_per_packet > 0 ? bytes_per_packet : 0);
}

/* The authentication tag of a channel's SRTP packets: none for the
 * negative error JLSRTP returns for an HMAC it does not know */
static size_t rtpstream_tag_len(const SrtpStream *channel)
{
    int len = channel->getAuthenticationTagSize();
    return len > 0 ? len : 0;
}

/* Count an RTP packet that came on a call's audio or video port, when a
 * scenario has <rtp_stats> or <rtp_dtmf>: its payload is past the CSRCs
 * and the header extension, and before the padding. An audio packet with
 * a payload type of <rtp_dtmf> is an RFC 4733 event: its first packet
 * adds a digit, the others have its timestamp. Called under the task's
 * mutex. */
static void rtpstream_count_received(taskentry_t* taskinfo, bool video,
                                     const unsigned char* packet, size_t len)
{
    rtpstream_received_t& received = taskinfo->received[video];
    if (!rtp_stats_used || len < sizeof(rtp_header_t) || (packet[0] >> 6) != 2) {
        return;
    }
    size_t start = sizeof(rtp_header_t) + 4 * (packet[0] & 0x0f);
    if ((packet[0] & 0x10) && start + 4 <= len) {
        start += 4 + 4 * ((packet[start + 2] << 8) | packet[start + 3]);
    }
    size_t end = len;
    if (packet[0] & 0x20) {
        end -= std::min<size_t>(packet[len - 1], len);
    }
    uint8_t pt = packet[1] & 0x7f;
    if (!received.packets++) {
        received.first_pt = pt;
        if (start < end) {
            received.first_payload.assign((const char *)packet + start, end - start);
        }
    }
    static const char events[] = "0123456789*#ABCD";
    if (video || !rtp_dtmf_payload_types[pt] || start + 4 > end || packet[start] >= 16) {
        return;
    }
    uint32_t timestamp = ((uint32_t)packet[4] << 24) | (packet[5] << 16) | (packet[6] << 8) | packet[7];
    if (!received.dtmf.empty() && received.dtmf.back().first == pt && received.dtmf_timestamp == timestamp) {
        return;
    }
    received.dtmf.emplace_back(pt, events[packet[start]]);
    received.dtmf_timestamp = timestamp;
}

/* Made by rtpstream_start_task() with its thread, deleted by
 * rtpstream_shutdown() when the thread exits */
struct threaddata_t
{
    explicit threaddata_t(unsigned int max_tasks) : max_tasks(max_tasks), tasklist(max_tasks) {}
    ~threaddata_t()
    {
        for (int fd : wake_fds) {
            if (fd != -1) {
                close(fd);
            }
        }
#ifdef PCAPPLAY
        if (pcap_socket != -1) {
            close(pcap_socket);
        }
#endif
        for (int fd : arrived_fds) {
            if (fd != -1) {
                close(fd);
            }
        }
    }

    pthread_t id{};
    std::mutex tasklist_mutex;
    int             busy_list_index = -1;
    unsigned int    max_tasks;
    /* The tasks its loops walk, each added one included: they walk
     * without the mutex that adding one takes, and read it with acquire
     * loads, which see the task that the release store counts. */
    std::atomic<unsigned int> num_tasks{0};
    int             del_pending = 0; /* tasks to delete, under the mutex */
    std::atomic<bool> exit_flag{false}; /* rtpstream_shutdown() stops it */
    /* How far ahead of the run the thread counts time, in ms: its
     * streams and plays go on the same multiples, of their packet time
     * and of 20 ms, and those of the next thread 1 ms later, so that the
     * threads do not all wake up in the same millisecond. */
    unsigned long shift_ms = 0;
    int             wake_fds[2] = {-1, -1}; /* a pipe to wake the thread up */
    /* The pipe (key 0) and the RTP sockets it echoes on (a task and 1
     * for video), which it keeps up to date and not poll() all of at
     * each wake-up, as many as it has calls each time. */
    Poller          poller;
#ifdef PCAPPLAY
    int             pcap_socket = -1; /* the raw socket of its pcap plays */
#endif
    std::vector<taskentry_t*> tasklist; /* max_tasks of them */
    /* -rtp_shared_port: the watched streams that packets came for, and a
     * pipe (key 1) that wakes the thread up for the first of them */
    std::mutex arrived_mutex;
    std::vector<RtpSharedStream *> arrived;
    int arrived_fds[2] = {-1, -1};
};

void rtpstream_shared_arrived(RtpSharedStream *stream)
{
    threaddata_t *threaddata = ((taskentry_t *)stream->owner)->parent_thread;
    bool first;
    {
        std::lock_guard lock(threaddata->arrived_mutex);
        first = threaddata->arrived.empty();
        threaddata->arrived.push_back(stream);
    }
    if (first && write(threaddata->arrived_fds[1], "", 1) < 0 && errno != EAGAIN) {
        WARNING_NO("Could not wake an RTP playback thread up");
    }
}

/* The time of a playback thread, in ms */
static unsigned long rtpstream_thread_ms(const threaddata_t* threaddata)
{
    return getmilliseconds() + (threaddata ? threaddata->shift_ms : 0);
}

struct cached_file_t
{
    char    filename[RTPSTREAM_MAX_FILENAMELEN];
    char    *bytes;
    int64_t filesize;
};

struct cached_pattern_t
{
    int     id;
    char    *bytes;
    int64_t filesize;
};

cached_file_t  *cached_files = nullptr;
cached_pattern_t *cached_patterns = nullptr;
int            num_cached_files = 0;
int            num_cached_patterns = 0;
int            next_rtp_port = 0;

threaddata_t  **ready_threads = nullptr;
threaddata_t  **busy_threads = nullptr;
int           num_busy_threads = 0;
int           num_ready_threads = 0;
int           busy_threads_max = 0;
int           ready_threads_max = 0;

enum class Where {
    Local,
    Remote
};
enum class Type {
    Audio,
    Video,
};

class DebugFile
{
public:
    ~DebugFile()
    {
        if (fp)
        {
            fclose(fp);
        }
    }

    /* A file that can't be created is warned about once: the run goes
     * on without it. */
    bool open(const char* filename)
    {
        std::lock_guard lock(mutex);
        if (fp) return true;
        int fd = ::open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        FILE *f = fd < 0 ? nullptr : fdopen(fd, "w");
        if (!f) {
            if (fd >= 0) {
                ::close(fd);
            }
            if (!warned) {
                warned = true;
                WARNING_NO("Unable to create debug file '%s'", filename);
            }
            return false;
        }
        fp = f;
        return true;
    }

    void close()
    {
        std::lock_guard lock(mutex);
        if (fp)
        {
            fclose(fp);
            fp = nullptr;
        }
    }

    void printHex(
        char const* note,
        char const* string,
        unsigned int size,
        unsigned long long extrainfo,
        int moreinfo
    ) const;
    void printHexUS(
        char const* note,
        unsigned char const* string,
        unsigned int size,
        unsigned long long extrainfo,
        int moreinfo
    ) const
    {
        printHex(note, reinterpret_cast<char const*>(string), size, extrainfo, moreinfo);
    }
    void printf(const char* format, ...) const
    {
        if (!fp)
        {
            return;
        }
        std::lock_guard lock(mutex);
        if (!fp)
        {
            return;
        }
        va_list args;
        va_start(args, format);
        // fprintf(fp, "TID: %lu ", tid_self());
        vfprintf(fp, format, args);
        va_end(args);
    }

protected:
    /* checked before locking, so a closed file costs no lock */
    std::atomic<FILE*> fp{nullptr};
    mutable std::mutex mutex;
    bool warned = false;
};

class RtpEchoDebugFile : public DebugFile
{
public:
    RtpEchoDebugFile(Type type) : type(type) {}

    bool open()
    {
        if (fp)
        {
            return true;
        }
        std::ostringstream oss;
        oss << "debugrefile" << (type == Type::Audio ? "audio" : "video") << '_' << time(NULL) << ".log";
        return DebugFile::open(oss.str().c_str());
    }
    void printReceived(unsigned char const* data, unsigned int size) const;

private:
    Type type;
};

class SrtpDebugFile : public DebugFile
{
public:
    SrtpDebugFile(Where where, Type type) :
        where(where),
        type(type) {}

    bool open()
    {
        if (fp)
        {
            return true;
        }
        const bool isClient = (sendMode == MODE_CLIENT);
        if (!isClient && sendMode != MODE_SERVER)
        {
            return false;
        }
        std::ostringstream oss;
        oss << "debug"
            << (where == Where::Local ? 'l' : 'r')
            << "srtp"
            << (type == Type::Audio ? 'a' : 'v')
            << "file_"
            << (isClient ? "uac" : "uas");
        return DebugFile::open(oss.str().c_str());
    }
    void printCrypto(const SrtpInfoParams &p) const;

private:
    Where where;
    Type type;
};

static DebugFile debugafile;
static DebugFile debugvfile;
static SrtpDebugFile debuglsrtpafile(Where::Local, Type::Audio);
static SrtpDebugFile debugrsrtpafile(Where::Remote, Type::Audio);
static SrtpDebugFile debuglsrtpvfile(Where::Local, Type::Video);
static SrtpDebugFile debugrsrtpvfile(Where::Remote, Type::Video);
static RtpEchoDebugFile debugrefileaudio(Type::Audio);
static RtpEchoDebugFile debugrefilevideo(Type::Video);

// RTPSTREAM ECHO -- a call's audio or video echo, which its playback
// thread does; guarded by the task's mutex
struct rtpecho_t
{
    /* none for plain RTP */
    std::unique_ptr<SrtpStream> rx;
    std::unique_ptr<SrtpStream> tx;
    bool error = false; /* failed to receive */
};

// RTPSTREAM PLAYBACK -- a call's UAC SRTP contexts, which its playback
// thread sends and receives with; guarded by the task's mutex
struct rtpsrtp_t
{
    SrtpStream tx;
    SrtpStream rx;
};

//===================================================================================================

static unsigned long long getThreadId(pthread_t p)
{
    unsigned long long retVal = -1;

#if defined(__APPLE__)
    int rc = -1;
    uint64_t thread_id = 0;
    rc = pthread_threadid_np(p, &thread_id);
    if (rc == 0)
    {
        retVal = thread_id;
    }
    else
    {
        retVal = -1;
    }
#elif defined(__CYGWIN__)
    retVal = -1; // CygWin uses dummy thread IDs in pthread_t
#else  // !__APPLE__ && !__CYGWIN__
    retVal = (unsigned long long)p;
#endif // __APPLE__

    return retVal;
}

void DebugFile::printHex(
    char const* note,
    char const* string,
    unsigned int size,
    unsigned long long extrainfo,
    int moreinfo
) const
{
    if (!rtpcheck_debug || !fp)
    {
        return;
    }
    std::lock_guard lock(mutex);
    if (!fp || !note || !string)
    {
        return;
    }
    fprintf(fp, "TID: %lu %s %u 0x%llx %d [", tid_self(), note, size, extrainfo, moreinfo);
    for (unsigned int i = 0; i < size; i++)
    {
        fprintf(fp, "%02X", 0xFF & string[i]);
    }
    fprintf(fp, "]\n");
}

void RtpEchoDebugFile::printReceived(unsigned char const* data, unsigned int size) const
{
    if (!fp)
    {
        return;
    }
    std::lock_guard lock(mutex);
    if (!fp || !data)
    {
        return;
    }
    fprintf(fp, "DATA SUCCESSFULLY RECEIVED [%s] nr = %u...",
        type == Type::Audio ? "AUDIO" : "VIDEO",
        size);
    for (int i = 0; i < 12; i++)
    {
        fprintf(fp, "%02X", 0xFF & data[i]);
    }
    fprintf(fp, "\n");
}

void SrtpDebugFile::printCrypto(const SrtpInfoParams &p) const
{
    std::lock_guard lock(mutex);
    if (!fp)
    {
        return;
    }
    fprintf(fp, "found                     : %d\n", p.found);
    fprintf(fp, "primary_cryptotag         : %d\n", p.primary_cryptotag);
    fprintf(fp, "secondary_cryptotag       : %d\n", p.secondary_cryptotag);
    fprintf(fp, "primary_cryptosuite       : %s\n", p.primary_cryptosuite);
    fprintf(fp, "secondary_cryptosuite     : %s\n", p.secondary_cryptosuite);
    fprintf(fp, "primary_cryptokeyparams   : %s\n", p.primary_cryptokeyparams);
    fprintf(fp, "secondary_cryptokeyparams : %s\n", p.secondary_cryptokeyparams);
    fprintf(fp, "primary_unencrypted_srtp  : %d\n", p.primary_unencrypted_srtp);
    fprintf(fp, "secondary_unencrypted_srtp: %d\n", p.secondary_unencrypted_srtp);
}

int set_bit(unsigned long* context, int value)
{
    int retVal = -1;

    if (context != nullptr)
    {
        if (value > 0)
        {
            *context |= (1 << (value - 1));
            retVal = value;
        }
        else
        {
            retVal = 0;
        }
    }
    else
    {
        retVal = -1;
    }

    return retVal;
}

int clear_bit(unsigned long* context, int value)
{
    int retVal = -1;

    if (context != nullptr)
    {
        if (value > 0)
        {
            *context &= ~(1 << (value - 1));
            retVal = value;
        }
        else
        {
            retVal = 0;
        }
    }
    else
    {
        retVal = -1;
    }

    return retVal;
}

/* code checked */
taskentry_t::~taskentry_t()
{
    /* close sockets associated with this call */
    if (shared[0] || shared[1]) {
        /* they are all calls' */
        audio_rtp_socket = video_rtp_socket = -1;
        delete shared[0];
        delete shared[1];
    }
    if (audio_rtp_socket != -1) {
        close(audio_rtp_socket);
    }
    if (audio_rtcp_socket != -1) {
        close(audio_rtcp_socket);
    }
    if (video_rtp_socket != -1) {
        close(video_rtp_socket);
    }
    if (video_rtcp_socket != -1) {
        close(video_rtcp_socket);
    }

    delete audio_echo;
    delete video_echo;
    for (int video = 0; video < 2; video++) {
        delete probe[video];
        delete echo_probe[video];
    }
    delete audio_srtp;
    delete video_srtp;
#ifdef PCAPPLAY
    delete[] pcap_plays;
#endif
}

/* Copy size bytes of a file that plays in a loop into dest, from
 * offset on: from its start again at its end, as often as it takes
 * for a file shorter than a packet. */
static void rtpstream_copy_loop(char* dest, int size, const char* file, int64_t file_size, int64_t offset)
{
    while (size > 0)
    {
        int count = (int)std::min<int64_t>(size, file_size - offset);
        memcpy(dest, file + offset, count);
        dest += count;
        size -= count;
        offset = 0;
    }
}

/* Give the verdict of the RTP check of a task's audio or video pattern,
 * setting the pattern's bit in *rtpresult if it failed, and start the
 * check over: at the end of the task, or when it plays something else. */
static void rtpstream_check_verdict(taskentry_t* taskinfo, bool video, unsigned long* rtpresult)
{
    unsigned long& packets = video ? taskinfo->video_check_packets : taskinfo->audio_check_packets;
    unsigned long& failures = video ? taskinfo->video_check_failures : taskinfo->audio_check_failures;
    DebugFile const& debugfile = video ? debugvfile : debugafile;
    unsigned long &echoes = taskinfo->probe_echoes[video];

    /* a probe fails by the packets whose echo did not come back */
    if ((video ? taskinfo->video_pattern_id : taskinfo->audio_pattern_id) == RTPPROBE_PATTERN_ID) {
        failures = packets > echoes ? packets - echoes : 0;
    }
    echoes = 0;
    if (packets > 0)
    {
        debugfile.printHex("----RTP CHECK VERDICT----", "", 0, failures, packets);
        if ((double)failures / (double)packets >= (video ? videotolerance : audiotolerance))
        {
            set_bit(rtpresult, video ? taskinfo->video_pattern_id : taskinfo->audio_pattern_id);
        }
    }
    packets = 0;
    failures = 0;
}

/* The timestamp of a stream's packet at the last multiple of its packet
 * time, where its timestamps start, and stay while it is paused. Its
 * first packet goes at once, stamped up to a packet time earlier, and
 * the others on the multiples of the packet time, with those of the
 * other streams of its thread: they go in one wake-up of the thread.
 * Streams stamped from when they started went at different phases, and
 * the thread woke up for about each packet. */
static unsigned long rtpstream_grid_ms(unsigned long timenow_ms, int ms_per_packet)
{
    return ms_per_packet > 0 ? timenow_ms - timenow_ms % ms_per_packet : timenow_ms;
}

static unsigned long long rtpstream_grid_timestamp(unsigned long timenow_ms, int ms_per_packet,
                                                   int ticks_per_ms)
{
    return (unsigned long long) rtpstream_grid_ms(timenow_ms, ms_per_packet) * ticks_per_ms;
}

/* A pattern starts: if it is 7, the call's probe of the media, whose
 * totals go on over its probe streams */
static void rtpstream_start_probe(taskentry_t *taskinfo, bool video)
{
    if ((video ? taskinfo->video_pattern_id : taskinfo->audio_pattern_id) != RTPPROBE_PATTERN_ID) {
        return;
    }
    uint64_t tag = rtpprobe_tag(taskinfo->call_number, video);
    if (taskinfo->probe[video]) {
        taskinfo->probe[video]->set_tag(tag);
    } else {
        taskinfo->probe[video] = new rtpprobe_check_t(tag, rtpprobe_interval_ms());
    }
}

/* The call ended: the rows of its probes, and of the tags its echo
 * carried */
static void rtpstream_end_probes(taskentry_t *taskinfo)
{
    unsigned long long now_ms = getmilliseconds();
    for (int video = 0; video < 2; video++) {
        if (taskinfo->probe[video]) {
            taskinfo->probe[video]->finish(taskinfo->call_number, video, now_ms);
            delete taskinfo->probe[video];
            taskinfo->probe[video] = nullptr;
        }
    }
    std::lock_guard lock(taskinfo->mutex);
    for (int video = 0; video < 2; video++) {
        if (taskinfo->echo_probe[video]) {
            taskinfo->echo_probe[video]->finish(video, now_ms);
            delete taskinfo->echo_probe[video];
            taskinfo->echo_probe[video] = nullptr;
        }
    }
}

/* code checked */
static void rtpstream_process_task_flags(taskentry_t* taskinfo, unsigned long* rtpresult)
{
    /* Clear the flag before connecting: the call's thread sets it
     * again, without the mutex, for a socket it adds meanwhile, which
     * clearing it afterwards left unconnected. */
    if ((taskinfo->flags.fetch_and(~TI_RECONNECTSOCKET) & TI_RECONNECTSOCKET) && !rtp_shared_port) {
        int remote_addr_len;
        int rc = -1;

        remote_addr_len = media_ip_is_ipv6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);

        /* enter critical section to lock address updates */
        /* may want to leave this out -- low chance of race condition */
        std::lock_guard lock(taskinfo->mutex);

        /* If we have valid ip and port numbers for audio rtp stream */
        if (!(taskinfo->flags & TI_NULL_AUDIOIP))
        {
            if (taskinfo->audio_rtcp_socket != -1) {
                rc = connect(taskinfo->audio_rtcp_socket, (struct sockaddr *) & (taskinfo->remote_audio_rtcp_addr), remote_addr_len);
                if (rc < 0) {
                    debugprint("closing audio rtcp socket %d due to error %d in rtpstream_process_task_flags taskinfo = %p\n",
                               taskinfo->audio_rtcp_socket.load(), errno, taskinfo);
                    close(taskinfo->audio_rtcp_socket);
                    taskinfo->audio_rtcp_socket = -1;
                }
            }

            if (taskinfo->audio_rtp_socket != -1) {
                if (!taskinfo->audio_srtp_echo_active) {
                    rc = connect(taskinfo->audio_rtp_socket, (struct sockaddr *) & (taskinfo->remote_audio_rtp_addr), remote_addr_len);
                    if (rc < 0) {
                        debugprint("closing audio rtp socket %d due to error %d in rtpstream_process_task_flags taskinfo = %p\n",
                                   taskinfo->audio_rtp_socket.load(), errno, taskinfo);
                        close(taskinfo->audio_rtp_socket);
                        taskinfo->audio_rtp_socket = -1;
                    }
                } else {
                    /* Do NOT perform connect() when doing SRTP echo */
                }
            }
        }

        /* If we have valid ip and port numbers for video rtp stream */
        if (!(taskinfo->flags & TI_NULL_VIDEOIP))
        {
            if (taskinfo->video_rtcp_socket != -1) {
                rc = connect(taskinfo->video_rtcp_socket, (struct sockaddr *) & (taskinfo->remote_video_rtcp_addr), remote_addr_len);
                if (rc < 0) {
                    debugprint("closing video rtcp socket %d due to error %d in rtpstream_process_task_flags taskinfo = %p\n",
                               taskinfo->video_rtcp_socket.load(), errno, taskinfo);
                    close(taskinfo->video_rtcp_socket);
                    taskinfo->video_rtcp_socket = -1;
                }
            }
            if (taskinfo->video_rtp_socket != -1) {
                if (!taskinfo->video_srtp_echo_active) {
                    rc = connect(taskinfo->video_rtp_socket, (struct sockaddr *) & (taskinfo->remote_video_rtp_addr), remote_addr_len);
                    if (rc < 0) {
                        debugprint("closing video rtp socket %d due to error %d in rtpstream_process_task_flags taskinfo = %p\n",
                                   taskinfo->video_rtp_socket.load(), errno, taskinfo);
                        close(taskinfo->video_rtp_socket);
                        taskinfo->video_rtp_socket = -1;
                    }
                } else {
                    /* Do NOT perform connect() when doing SRTP echo */
                }
            }
        }
    }

    /* Take a new play under the mutex, for rtpstream_is_playing() to see
     * it either in the flags or in the loop counts. */
    std::lock_guard lock(taskinfo->mutex);
    if (taskinfo->flags & (TI_PLAYFILE | TI_PLAYAPATTERN | TI_PLAYVPATTERN)) {
        /* it starts now, not at the task's next wake-up */
        taskinfo->nextwake_ms = 0;
    }
    if (taskinfo->flags & TI_PLAYFILE) {
        rtpstream_check_verdict(taskinfo, false, rtpresult);
        /* copy playback information */
        taskinfo->audio_pattern_id = taskinfo->new_audio_pattern_id;
        taskinfo->audio_loop_count = taskinfo->new_audio_loop_count;
        taskinfo->audio_file_bytes_start = taskinfo->new_audio_file_bytes;
        taskinfo->audio_current_file_bytes = taskinfo->new_audio_file_bytes;
        taskinfo->audio_file_num_bytes = taskinfo->new_audio_file_size;
        taskinfo->audio_file_bytes_left = taskinfo->new_audio_file_size;
        taskinfo->audio_payload_type = taskinfo->new_audio_payload_type;

        taskinfo->audio_ms_per_packet = taskinfo->new_audio_ms_per_packet;
        taskinfo->audio_bytes_per_packet = taskinfo->new_audio_bytes_per_packet;
        taskinfo->audio_timeticks_per_packet = taskinfo->new_audio_timeticks_per_packet;
        taskinfo->audio_timeticks_per_ms = taskinfo->audio_timeticks_per_packet/taskinfo->audio_ms_per_packet;

        taskinfo->last_audio_timestamp = rtpstream_grid_timestamp(rtpstream_thread_ms(taskinfo->parent_thread), taskinfo->audio_ms_per_packet,
                                                                  taskinfo->audio_timeticks_per_ms);
        taskinfo->flags &= ~TI_PLAYFILE;
    }

    if (taskinfo->flags & TI_PLAYAPATTERN)
    {
        rtpstream_check_verdict(taskinfo, false, rtpresult);
        /* copy playback information */
        taskinfo->audio_pattern_id = taskinfo->new_audio_pattern_id;
        taskinfo->audio_loop_count = taskinfo->new_audio_loop_count;
        taskinfo->audio_file_bytes_start = taskinfo->new_audio_file_bytes;
        taskinfo->audio_current_file_bytes = taskinfo->new_audio_file_bytes;
        taskinfo->audio_file_num_bytes = taskinfo->new_audio_file_size;
        taskinfo->audio_file_bytes_left = taskinfo->new_audio_file_size;
        taskinfo->audio_payload_type = taskinfo->new_audio_payload_type;
        taskinfo->audio_seq_check = taskinfo->audio_seq_out;
        rtpstream_start_probe(taskinfo, false);

        taskinfo->audio_ms_per_packet = taskinfo->new_audio_ms_per_packet;
        taskinfo->audio_bytes_per_packet = taskinfo->new_audio_bytes_per_packet;
        taskinfo->audio_timeticks_per_packet = taskinfo->new_audio_timeticks_per_packet;
        taskinfo->audio_timeticks_per_ms = taskinfo->audio_timeticks_per_packet/taskinfo->audio_ms_per_packet;

        taskinfo->last_audio_timestamp = rtpstream_grid_timestamp(rtpstream_thread_ms(taskinfo->parent_thread), taskinfo->audio_ms_per_packet,
                                                                  taskinfo->audio_timeticks_per_ms);
        taskinfo->flags &= ~TI_PLAYAPATTERN;
    }

    if (taskinfo->flags & TI_PLAYVPATTERN)
    {
        rtpstream_check_verdict(taskinfo, true, rtpresult);
        /* copy playback information */
        taskinfo->video_pattern_id = taskinfo->new_video_pattern_id;
        taskinfo->video_loop_count = taskinfo->new_video_loop_count;
        taskinfo->video_file_bytes_start = taskinfo->new_video_file_bytes;
        taskinfo->video_current_file_bytes = taskinfo->new_video_file_bytes;
        taskinfo->video_file_num_bytes = taskinfo->new_video_file_size;
        taskinfo->video_file_bytes_left = taskinfo->new_video_file_size;
        taskinfo->video_payload_type = taskinfo->new_video_payload_type;
        rtpstream_start_probe(taskinfo, true);

        taskinfo->video_ms_per_packet = taskinfo->new_video_ms_per_packet;
        taskinfo->video_bytes_per_packet = taskinfo->new_video_bytes_per_packet;
        taskinfo->video_timeticks_per_packet = taskinfo->new_video_timeticks_per_packet;
        taskinfo->video_timeticks_per_ms = taskinfo->video_timeticks_per_packet/taskinfo->video_ms_per_packet;

        taskinfo->last_video_timestamp = rtpstream_grid_timestamp(rtpstream_thread_ms(taskinfo->parent_thread), taskinfo->video_ms_per_packet,
                                                                  taskinfo->video_timeticks_per_ms);
        taskinfo->flags &= ~TI_PLAYVPATTERN;
    }
}

/* The millisecond to wake up in for a stream's next packet. A packet
 * goes in the millisecond of its timestamp, so the next one is the packet
 * after the last one if that goes now. When paused, the stream only keeps
 * its timestamp up to date, on the multiples of its packet time. */
static unsigned long rtpstream_next_packet_ms(unsigned long timenow_ms, bool paused,
                                              unsigned long long last_timestamp,
                                              unsigned long long target_timestamp,
                                              int ms_per_packet, int ticks_per_packet,
                                              int ticks_per_ms)
{
    if (paused) {
        return timenow_ms + ms_per_packet - timenow_ms % ms_per_packet;
    }
    if (last_timestamp <= target_timestamp) {
        last_timestamp += ticks_per_packet;
    }
    return (last_timestamp + ticks_per_ms - 1) / ticks_per_ms;
}

/* the datagrams that one recvmmsg() reads at most */
#define RTPSTREAM_RECV_BATCH 8

/* What RtpstreamReader reads into, kept by a thread for its next reads.
 * Mapped, and not from the heap, so that only the pages that datagrams
 * come into are in memory: mostly that of the first ones of a batch,
 * where the heap kept all of them in memory, in each thread. */
class RtpstreamBuffer
{
public:
    ~RtpstreamBuffer()
    {
        release();
    }

    /* n bytes, or nullptr if they cannot be mapped */
    unsigned char *get(size_t n)
    {
        if (n > size) {
            release();
            void *p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) {
                return nullptr;
            }
            data = (unsigned char *)p;
            size = n;
        }
        return data;
    }

private:
    void release()
    {
        if (data) {
            munmap(data, size);
            data = nullptr;
            size = 0;
        }
    }

    unsigned char *data = nullptr;
    size_t size = 0;
};

/* The datagrams waiting on a socket, of up to size bytes each, read a
 * batch at a time into buffer: one recvmmsg() for what one recv() a
 * datagram took, and without the last recv(), the one that found none
 * left. */
class RtpstreamReader
{
public:
    /* Read from sock, datagrams of up to size bytes. One reader is kept
     * per thread: its message headers stay as they are for as long as its
     * buffer does. */
    void reset(int new_sock, RtpSharedStream *new_shared, RtpstreamBuffer &buffer, size_t new_size)
    {
        sock = new_sock;
        shared = new_shared;
#ifdef HAVE_RECVMMSG
        unsigned char *new_data = buffer.get(RTPSTREAM_RECV_BATCH * new_size);
        if (new_data != data || new_size != size) {
            data = new_data;
            size = new_size;
            memset(msgs, 0, sizeof(msgs));
            for (int i = 0; data && i < RTPSTREAM_RECV_BATCH; i++) {
                iovs[i].iov_base = data + i * size;
                iovs[i].iov_len = size;
                msgs[i].msg_hdr.msg_iov = &iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
        }
        count = RTPSTREAM_RECV_BATCH;
        index = RTPSTREAM_RECV_BATCH;
#else
        size = new_size;
        data = buffer.get(size);
#endif
    }

    /* The size of the next datagram, in *packet, or -1 once none is left */
    ssize_t next(const unsigned char **packet)
    {
        if (!data) {
            errno = ENOMEM;
            return -1;
        }
        if (shared) {
            *packet = data;
            return shared->recv(data, size);
        }
#ifdef HAVE_RECVMMSG
        if (index == count) {
            /* fewer than a batch came last time: none were left */
            if (count < RTPSTREAM_RECV_BATCH) {
                return -1;
            }
            int n = recvmmsg(sock, msgs, RTPSTREAM_RECV_BATCH, MSG_DONTWAIT, nullptr);
            count = n > 0 ? n : 0;
            index = 0;
            if (!count) {
                return -1;
            }
        }
        *packet = data + index * size;
        return msgs[index++].msg_len;
#else
        *packet = data;
        return recv(sock, data, size, 0);
#endif
    }

private:
    int sock = -1;
    RtpSharedStream *shared = nullptr; /* instead of the socket */
    unsigned char *data = nullptr;
    size_t size = 0;
#ifdef HAVE_RECVMMSG
    struct mmsghdr msgs[RTPSTREAM_RECV_BATCH];
    struct iovec iovs[RTPSTREAM_RECV_BATCH];
    /* the datagrams of the last batch, and the next one of them: a full
     * batch, all read, before the first */
    int count = RTPSTREAM_RECV_BATCH;
    int index = RTPSTREAM_RECV_BATCH;
#endif
};

/* Send a packet of a call's audio or video to its peer, from the socket
 * connected to it or from the shared one. Called under the task's mutex. */
static ssize_t rtpstream_send(taskentry_t *taskinfo, bool video, const void *data, size_t len)
{
    const int sock = video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket;
    if (!taskinfo->shared[video]) {
        return send(sock, data, len, 0);
    }
    const struct sockaddr_storage &remote = video ? taskinfo->remote_video_rtp_addr : taskinfo->remote_audio_rtp_addr;
    return sendto(sock, data, len, 0, (const struct sockaddr *)&remote, socklen_from_addr(&remote));
}

/* Read a packet of a call's audio or video, if one waits */
static ssize_t rtpstream_recv(taskentry_t *taskinfo, bool video, void *buf, size_t size,
                              struct sockaddr_storage *from = nullptr, sipp_socklen_t *from_len = nullptr)
{
    if (taskinfo->shared[video]) {
        return taskinfo->shared[video]->recv(buf, size, from, from_len);
    }
    const int sock = video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket;
    return recvfrom(sock, buf, size, MSG_DONTWAIT, (sockaddr *)(void *)from, from_len);
}

/* The probe of a call's audio or video when pattern 7 plays, or nullptr */
static rtpprobe_check_t *rtpstream_probing(const taskentry_t *taskinfo, bool video)
{
    int id = video ? taskinfo->video_pattern_id : taskinfo->audio_pattern_id;
    int loops = video ? taskinfo->video_loop_count : taskinfo->audio_loop_count;
    return id == RTPPROBE_PATTERN_ID && loops ? taskinfo->probe[video] : nullptr;
}

/* A packet that came back to a call's audio or video probe, of up to
 * srtp_len bytes with SRTP: its round trip, if it is the echo of one */
static void rtpstream_probe_echo(taskentry_t *taskinfo, bool video, const unsigned char *packet, size_t len,
                                 SrtpStream *rx, size_t srtp_len)
{
    static thread_local std::vector<unsigned char> srtp_in, header, payload, plain;
    uint32_t recv_us = (uint32_t)getmicroseconds();
    const unsigned char *data = packet;
    if (rx) {
        if (len < sizeof(rtp_header_t)) {
            return;
        }
        srtp_in.assign(srtp_len, 0);
        memcpy(srtp_in.data(), packet, std::min(len, srtp_len));
        header.clear();
        payload.clear();
        if (rx->processIncomingPacket(ntohs(((rtp_header_t *)srtp_in.data())->seq), srtp_in, header, payload)) {
            return;
        }
        plain.assign(header.begin(), header.end());
        plain.insert(plain.end(), payload.begin(), payload.end());
        data = plain.data();
        len = plain.size();
    }
    long offset = rtpprobe_payload_offset(data, len);
    if (offset >= 0 && taskinfo->probe[video]->observe(data + offset, len - offset, recv_us, getmilliseconds(),
                                                       taskinfo->call_number, video)) {
        taskinfo->probe_echoes[video]++;
    }
}

/**** todo - check code ****/
static unsigned long rtpstream_playrtptask(taskentry_t* taskinfo,
                                           unsigned long  timenow_ms,
                                           unsigned long* comparison_acheck,
                                           unsigned long* comparison_vcheck,
                                           unsigned int taskindex)
{
    int                  rc;
    unsigned long        next_wake;
    unsigned long long   target_timestamp;
    int                  compresult;
    /* packet buffers, kept by the playback thread for its next packet */
    static thread_local std::vector<unsigned char> rtp_header;
    static thread_local std::vector<unsigned char> payload_data;
    static thread_local std::vector<unsigned char> audio_out;
    static thread_local std::vector<unsigned char> audio_in;
    static thread_local std::vector<unsigned char> video_out;
    static thread_local std::vector<unsigned char> video_in;
    /* A packet read whole, however bigger than the call's own: rtp_stats
     * takes its payload, the rest of the play what fits the call's size */
    static thread_local RtpstreamBuffer packet_in;
    unsigned short host_flags = 0;
    unsigned short host_seqnum = 0;
    unsigned int host_timestamp = 0;
    unsigned int host_ssrc = 0;
    unsigned int audio_in_size = 0;
    unsigned int video_in_size = 0;
    unsigned short audio_seq_in = 0;
    unsigned short video_seq_in = 0;
    bool audio_echo = false; /* an echo came in */
    bool video_echo = false;
    bool paused;

    /* the packets sent and received, sized to the stream's: 8 KB buffers
     * on the stack each kept a page of every playback thread in memory */
    static thread_local std::vector<char> udp_recv_audio;
    static thread_local std::vector<char> udp_send_audio;
    static thread_local std::vector<char> udp_recv_video;
    static thread_local std::vector<char> udp_send_video;
    /* what an RTCP datagram is read into: none of it, which drops all of it */
    char rtcp_discard;

    *comparison_acheck = 0;
    *comparison_vcheck = 0;

    /* RTCP, which is only read to keep its socket from filling up: once a
     * second, rather than a read a packet that finds nothing */
    const bool drain_rtcp = timenow_ms >= taskinfo->rtcp_drain_ms;
    if (drain_rtcp)
    {
        taskinfo->rtcp_drain_ms = timenow_ms + RTCP_DRAIN_MS;
    }

    debugafile.printHex("----AUDIO RTP SOCKET----", "", 0, taskindex, taskinfo->audio_rtp_socket);
    debugvfile.printHex("----VIDEO RTP SOCKET----", "", 0, taskindex, taskinfo->video_rtp_socket);

    /* OK, now to play - sockets are supposed to be non-blocking */
    /* no support for video stream at this stage. will need some work */

    /* The next wake-up with no packet to send: on the multiples of 100
     * ms, those of all the tasks of the thread at once. 100 ms after
     * each task's own, a thread that only echoes, whose tasks started
     * at different times, walked all of them every few milliseconds. */
    next_wake = timenow_ms + 100 - timenow_ms % 100;

    if (taskinfo->audio_rtp_socket != -1)
    {
        /* are we playing back an audio file/pattern? */
        if (taskinfo->audio_loop_count)
        {
            target_timestamp = timenow_ms * taskinfo->audio_timeticks_per_ms;
            paused = taskinfo->flags.load(std::memory_order_relaxed) &
                     (TI_NULL_AUDIOIP | TI_PAUSERTP | TI_PAUSERTPAPATTERN);
            /* when paused, and as it resumes, set timestamp so stream
             * appears to be up to date: resuming with the timestamp of
             * the pass before sent that packet, and the current one right
             * after it */
            const bool resumed = !paused && taskinfo->audio_was_paused;
            taskinfo->audio_was_paused = paused;
            if (paused || resumed) {
                std::lock_guard lock(taskinfo->mutex);
                taskinfo->last_audio_timestamp = rtpstream_grid_timestamp(timenow_ms, taskinfo->audio_ms_per_packet,
                                                                          taskinfo->audio_timeticks_per_ms);
            }
            /* Waking up on the multiples of the packet time, and sending
             * a packet in the millisecond after its timestamp, sent a whole
             * packet time late each packet of a stream that started on one,
             * unless the thread was late itself. */
            next_wake = rtpstream_next_packet_ms(timenow_ms, paused, taskinfo->last_audio_timestamp,
                                                 target_timestamp, taskinfo->audio_ms_per_packet,
                                                 taskinfo->audio_timeticks_per_packet,
                                                 taskinfo->audio_timeticks_per_ms);

            if (!paused && taskinfo->last_audio_timestamp <= target_timestamp)
            {
                /* need to send rtp payload - build rtp packet header... */
                udp_send_audio.resize(rtpstream_buffer_len(taskinfo->audio_bytes_per_packet));
                udp_recv_audio.resize(udp_send_audio.size());
                rtp_header_t *send_audio_hdr = (rtp_header_t *)udp_send_audio.data();
                send_audio_hdr->flags = htons(0x8000 | taskinfo->audio_payload_type);
                send_audio_hdr->seq = htons(taskinfo->audio_seq_out);
                send_audio_hdr->timestamp = htonl((uint32_t) (taskinfo->last_audio_timestamp & 0XFFFFFFFF));
                send_audio_hdr->ssrc_id = htonl(taskinfo->audio_ssrc_id);
                /* add payload data to the packet - handle buffer wraparound */
                rtpstream_copy_loop(udp_send_audio.data() + sizeof(rtp_header_t), taskinfo->audio_bytes_per_packet,
                                    taskinfo->audio_file_bytes_start, taskinfo->audio_file_num_bytes,
                                    taskinfo->audio_file_num_bytes - taskinfo->audio_file_bytes_left);
                /* an RTT probe is stamped just before it goes */
                rtpprobe_check_t *probe = rtpstream_probing(taskinfo, false);
                if (probe) {
                    rtpprobe_write((unsigned char *)udp_send_audio.data() + sizeof(rtp_header_t), probe->tag,
                                   probe->next_stamp((uint32_t)getmicroseconds()));
                }

                std::lock_guard lock(taskinfo->mutex);
                SrtpStream *tx = taskinfo->audio_srtp && taskinfo->audio_srtp->tx.getCryptoTag() != 0
                                     ? &taskinfo->audio_srtp->tx
                                     : nullptr;
                SrtpStream *rx = taskinfo->audio_srtp && taskinfo->audio_srtp->rx.getCryptoTag() != 0
                                     ? &taskinfo->audio_srtp->rx
                                     : nullptr;
                if (tx)
                {
                    // GRAB RTP HEADER
                    rtp_header.resize(sizeof(rtp_header_t), 0);
                    memcpy(rtp_header.data(), udp_send_audio.data(), sizeof(rtp_header_t) /*12*/);
                    // GRAB RTP PAYLOAD DATA
                    payload_data.resize(taskinfo->audio_bytes_per_packet, 0);
                    memcpy(payload_data.data(), udp_send_audio.data() + sizeof(rtp_header_t), taskinfo->audio_bytes_per_packet);

                    // ENCRYPT
                    rc = tx->processOutgoingPacket(taskinfo->audio_seq_out, rtp_header, payload_data, audio_out);
                    debugafile.printHex("TXUACAUDIO -- processOutgoingPacket() rc == ", "", 0, rc, 0);
                }
                else
                {
                    // NOENCRYPTION
                    audio_out.resize(sizeof(rtp_header_t) + taskinfo->audio_bytes_per_packet, 0);
                    memcpy(audio_out.data(), udp_send_audio.data(), sizeof(rtp_header_t) + taskinfo->audio_bytes_per_packet);
                }

                /* now send the actual packet */
                rc = rtpstream_send(taskinfo, false, audio_out.data(), audio_out.size());
                if (rc < 0 && errno == ECONNREFUSED) {
                    /* The port unreachable of an earlier packet, as the peer
                     * has not opened its port yet: reported once, and this
                     * packet was not sent. Send it, and play on. */
                    rc = rtpstream_send(taskinfo, false, audio_out.data(), audio_out.size());
                }
                if (rc < 0)
                {
                    debugafile.printHex("SEND FAILED: ", "", 0, rc, errno);

                    /* handle sending errors */
                    if ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR))
                    {
                        next_wake = timenow_ms + 2; /* retry after short sleep */
                    }
                    else
                    {
                        /* this looks like a permanent error  - should we ignore ENETUNREACH? */
                        debugprint("closing rtp socket %d due to error %d in rtpstream_new_call callinfo=%p\n", taskinfo->audio_rtp_socket.load(), errno);
                        if (!taskinfo->shared[false]) {
                            close(taskinfo->audio_rtp_socket);
                        }
                        taskinfo->audio_rtp_socket = -1;
                    }
                }
                else
                {
                    /* statistics - only count successful sends */
                    rtpstream_abytes_out.fetch_add(taskinfo->audio_bytes_per_packet + sizeof(rtp_header_t), std::memory_order_relaxed);
                    rtpstream_apckts.fetch_add(1, std::memory_order_relaxed); // GLOBAL RTP packet counter
                    if (taskinfo->audio_pattern_id > 0)
                    {
                        taskinfo->audio_check_packets++; // the pattern packets the RTP check checks
                    }
                    if (probe) {
                        /* close its window on the send clock, even when
                         * nothing comes back */
                        probe->tick(getmilliseconds(), taskinfo->call_number, false);
                        probe->sent++;
                    }

                    debugafile.printHexUS("SIPP SUCCESS SEND LOG: ", audio_out.data(), audio_out.size(), rc, rtpstream_apckts);

                    /* this is temp code - will have to reorganize if/when we include echo functionality */
                    /* just keep listening on rtp socket (is this really required?) - ignore any errors */
                    if (rx)
                    {
                        audio_in_size = sizeof(rtp_header_t) + taskinfo->audio_bytes_per_packet + rtpstream_tag_len(rx);
                    }
                    else
                    {
                        // NOENCRYPTION
                        audio_in_size = sizeof(rtp_header_t) + taskinfo->audio_bytes_per_packet;
                    }

                    /* Read what comes back only when something looks at it:
                     * the SRTP decrypt, the pattern check, <rtp_stats> or
                     * the debug file. Left unread, as 3.6 left it, the
                     * socket's queue fills once and the kernel drops each
                     * later packet as it comes, for less than a read of
                     * each costs. */
                    const bool read_in = rx || taskinfo->audio_pattern_id > 0 || rtp_stats_used || rtpcheck_debug;
                    if (read_in == taskinfo->audio_rcvbuf_small) {
                        /* The queue of a socket that is not read holds
                         * rtp_buffsize of kernel memory per call, 64 KB by
                         * default: give it the least the kernel allows, a
                         * few packets, and the full size back when a later
                         * play reads it. A failed resize leaves the flag
                         * as it was, to try again on the next packet. */
                        int rcvbuf = read_in ? rtp_buffsize : 1;
                        if (taskinfo->shared[false]) {
                            taskinfo->shared[false]->set_limit(read_in ? rtp_buffsize : RTPSTREAM_UNREAD_BYTES);
                            taskinfo->audio_rcvbuf_small = !read_in;
                        } else if (!setsockopt(taskinfo->audio_rtp_socket, SOL_SOCKET, SO_RCVBUF, &rcvbuf,
                                               sizeof(rcvbuf))) {
                            taskinfo->audio_rcvbuf_small = !read_in;
                        }
                    }
                    static thread_local RtpstreamReader reader;
                    const unsigned char *packet;
                    if (read_in) {
                        audio_in.assign(audio_in_size, 0);
                        reader.reset(taskinfo->audio_rtp_socket, taskinfo->shared[false], packet_in,
                                     std::max<size_t>(media_bufsize, audio_in_size));
                    }
                    while (read_in && (rc = reader.next(&packet)) >= 0) {
                        audio_echo = true;
                        memcpy(audio_in.data(), packet, std::min<size_t>(rc, audio_in_size));
                        /* for now we will just ignore any received data or receive errors */
                        /* separate code path for RTP echo */
                        rtpstream_abytes_in.fetch_add(rc, std::memory_order_relaxed);
                        rtpstream_count_received(taskinfo, false, packet, rc);
                        debugafile.printHexUS("SIPP SUCCESS RECV LOG: ", audio_in.data(), audio_in.size(), rc, rtpstream_apckts);
                        if (probe) {
                            rtpstream_probe_echo(taskinfo, false, packet, rc, rx, audio_in_size);
                        }
                    }

                    if (probe) {
                        /* its echoes are counted as they come, not compared */
                        *comparison_acheck = 0;
                    } else if (audio_echo) {
                        if (rx)
                        {
                            // DECRYPT
                            rtp_header.clear();
                            payload_data.clear();

                            audio_seq_in = ntohs(((rtp_header_t*)audio_in.data())->seq);
                            rc = rx->processIncomingPacket(audio_seq_in, audio_in, rtp_header, payload_data);
                            debugafile.printHex("RXUACAUDIO -- processIncomingPacket() rc == ", "", 0, rc, 0);

                            host_flags = ntohs(((rtp_header_t*)audio_in.data())->flags);
                            host_seqnum = ntohs(((rtp_header_t*)audio_in.data())->seq);
                            host_timestamp = ntohl(((rtp_header_t*)audio_in.data())->timestamp);
                            host_ssrc = ntohl(((rtp_header_t*)audio_in.data())->ssrc_id);

                            audio_in[0] = (host_flags >> 8) & 0xFF;
                            audio_in[1] = host_flags & 0xFF;
                            audio_in[2] = (host_seqnum >> 8) & 0xFF;
                            audio_in[3] = host_seqnum & 0xFF;
                            audio_in[4] = (host_timestamp >> 24) & 0xFF;
                            audio_in[5] = (host_timestamp >> 16) & 0xFF;
                            audio_in[6] = (host_timestamp >> 8) & 0xFF;
                            audio_in[7] = host_timestamp & 0xFF;
                            audio_in[8] = (host_ssrc >> 24) & 0xFF;
                            audio_in[9] = (host_ssrc >> 16) & 0xFF;
                            audio_in[10] = (host_ssrc >> 8) & 0xFF;
                            audio_in[11] = host_ssrc & 0xFF;

                            memset(udp_recv_audio.data(), 0, rtpstream_packet_len(taskinfo->audio_bytes_per_packet));
                            memcpy(udp_recv_audio.data(), rtp_header.data(), rtp_header.size());
                            memcpy(udp_recv_audio.data() + sizeof(rtp_header_t), payload_data.data(), payload_data.size());
                        }
                        else
                        {
                            // NOENCRYPTION
                            host_seqnum = ntohs(((rtp_header_t *)audio_in.data())->seq);

                            /* only the pattern check reads the packet */
                            if (taskinfo->audio_pattern_id > 0) {
                                memset(udp_recv_audio.data(), 0,
                                       rtpstream_packet_len(taskinfo->audio_bytes_per_packet));
                                memcpy(udp_recv_audio.data(), audio_in.data(), audio_in.size());
                            }
                        }

                        // VALIDATION TEST
                        if (audio_echo)
                        {
                            taskinfo->audio_seq_echoed = host_seqnum;
                        }
                        compresult = 0;
                        if (taskinfo->audio_pattern_id > 0 &&
                            (!audio_echo || (unsigned short) (host_seqnum - taskinfo->audio_seq_check) < 0x8000))
                        {
                            compresult = memcmp(udp_send_audio.data() + sizeof(rtp_header_t),
                                                udp_recv_audio.data() + sizeof(rtp_header_t),
                                                taskinfo->audio_bytes_per_packet /* PAYLOAD comparison ONLY -- header EXCLUDED*/);
                        }
                        /* else not the echo of a pattern packet: nothing to check */
                        if (compresult == 0)
                        {
                            // SUCCESS
                            debugafile.printHex("COMPARISON OK ", "", 0, taskinfo->audio_comparison_errors, rtpstream_apckts);
                            *comparison_acheck = 0;
                        }
                        else
                        {
                            // FAILURE
                            taskinfo->audio_comparison_errors++;
                            debugafile.printHex("COMPARISON FAILED", "", 0, taskinfo->audio_comparison_errors, rtpstream_apckts);
                            *comparison_acheck = 1;
                        }
                    } else if (taskinfo->audio_pattern_id < 1 ||
                               taskinfo->audio_seq_echoed == (unsigned short)(taskinfo->audio_seq_out - 1)) {
                        /* no pattern to check, or the echo of the previous
                         * packet came in already: this one's is on its way */
                        *comparison_acheck = 0;
                    } else {
                        taskinfo->audio_comparison_errors++;
                        debugafile.printHex("NODATA", "", 0, taskinfo->audio_comparison_errors, rtpstream_apckts);
                        *comparison_acheck = 1;
                    }

                    /* advance playback pointer to next packet */
                    taskinfo->audio_seq_out++;
                    /* must change if timer ticks per packet can be fractional */
                    taskinfo->last_audio_timestamp += taskinfo->audio_timeticks_per_packet;
                    taskinfo->audio_file_bytes_left -= taskinfo->audio_bytes_per_packet;
                    if (taskinfo->audio_file_bytes_left > 0)
                    {
                        taskinfo->audio_current_file_bytes += taskinfo->audio_bytes_per_packet;
                    }
                    else
                    {
                        /* from the start of the file again: more than once
                         * in a packet, for a file shorter than a packet */
                        do
                        {
                            taskinfo->audio_file_bytes_left += taskinfo->audio_file_num_bytes;
                            if (taskinfo->audio_loop_count > 0)
                            {
                                /* one less loop to play. -1 (infinite loops) will stay as is */
                                taskinfo->audio_loop_count--;
                            }
                        } while (taskinfo->audio_file_bytes_left <= 0);
                        taskinfo->audio_current_file_bytes = taskinfo->audio_file_bytes_start + taskinfo->audio_file_num_bytes - taskinfo->audio_file_bytes_left;
                    }
                    if (taskinfo->last_audio_timestamp <= target_timestamp)
                    {
                        /* no sleep if we are behind */
                        next_wake = timenow_ms;
                    }
                } /* if (rc < 0) */
            } /* if (taskinfo->last_audio_timestamp <= target_timestamp) */
            else
            {
                debugafile.printHex("TIMESTAMP NOT QUITE RIGHT...", "", 0, 0, 0);
                *comparison_acheck = -1;
            }
        } /* if (taskinfo->audio_loop_count) */
        else
        {
          /* not busy playing back a file -  put possible rtp echo code here. */
        }
    } // if (taskinfo->audio_rtp_socket != -1)

    if (drain_rtcp && taskinfo->audio_rtcp_socket != -1)
    {
        /* just keep listening on rtcp socket (is this really required?) - ignore any errors */
        while ((rc = recv(taskinfo->audio_rtcp_socket, &rtcp_discard, 0, 0)) >= 0)
        {
            /*
             * rtpstream_abytes_in += rc;
             */
        }
    }

    if (taskinfo->video_rtp_socket != -1)
    {
        /* are we playing back a video file/pattern? */
        if (taskinfo->video_loop_count)
        {
            target_timestamp = timenow_ms * taskinfo->video_timeticks_per_ms;
            paused = taskinfo->flags.load(std::memory_order_relaxed) &
                     (TI_NULL_VIDEOIP | TI_PAUSERTP | TI_PAUSERTPVPATTERN);
            /* when paused, and as it resumes, as for audio */
            const bool resumed = !paused && taskinfo->video_was_paused;
            taskinfo->video_was_paused = paused;
            if (paused || resumed) {
                std::lock_guard lock(taskinfo->mutex);
                taskinfo->last_video_timestamp = rtpstream_grid_timestamp(timenow_ms, taskinfo->video_ms_per_packet,
                                                                          taskinfo->video_timeticks_per_ms);
            }
            /* Keep an earlier wakeup the audio stream asked for: overwriting
             * it made audio go out at the video packet rate. */
            next_wake = std::min(next_wake, rtpstream_next_packet_ms(timenow_ms, paused, taskinfo->last_video_timestamp,
                                                                     target_timestamp, taskinfo->video_ms_per_packet,
                                                                     taskinfo->video_timeticks_per_packet,
                                                                     taskinfo->video_timeticks_per_ms));

            if (!paused && taskinfo->last_video_timestamp <= target_timestamp)
            {
                /* need to send rtp payload - build rtp packet header... */
                udp_send_video.resize(rtpstream_buffer_len(taskinfo->video_bytes_per_packet));
                udp_recv_video.resize(udp_send_video.size());
                rtp_header_t *send_video_hdr = (rtp_header_t *)udp_send_video.data();
                send_video_hdr->flags = htons(0x8000 | taskinfo->video_payload_type);
                send_video_hdr->seq = htons(taskinfo->video_seq_out);
                send_video_hdr->timestamp = htonl((uint32_t) (taskinfo->last_video_timestamp & 0XFFFFFFFF));
                send_video_hdr->ssrc_id = htonl(taskinfo->video_ssrc_id);
                /* add payload data to the packet - handle buffer wraparound */
                rtpstream_copy_loop(udp_send_video.data() + sizeof(rtp_header_t), taskinfo->video_bytes_per_packet,
                                    taskinfo->video_file_bytes_start, taskinfo->video_file_num_bytes,
                                    taskinfo->video_file_num_bytes - taskinfo->video_file_bytes_left);
                /* an RTT probe is stamped just before it goes */
                rtpprobe_check_t *probe = rtpstream_probing(taskinfo, true);
                if (probe) {
                    rtpprobe_write((unsigned char *)udp_send_video.data() + sizeof(rtp_header_t), probe->tag,
                                   probe->next_stamp((uint32_t)getmicroseconds()));
                }

                std::lock_guard lock(taskinfo->mutex);
                SrtpStream *tx = taskinfo->video_srtp && taskinfo->video_srtp->tx.getCryptoTag() != 0
                                     ? &taskinfo->video_srtp->tx
                                     : nullptr;
                SrtpStream *rx = taskinfo->video_srtp && taskinfo->video_srtp->rx.getCryptoTag() != 0
                                     ? &taskinfo->video_srtp->rx
                                     : nullptr;
                if (tx)
                {
                    // GRAB RTP HEADER
                    rtp_header.resize(sizeof(rtp_header_t), 0);
                    memcpy(rtp_header.data(), udp_send_video.data(), sizeof(rtp_header_t) /*12*/);
                    // GRAB RTP PAYLOAD DATA
                    payload_data.resize(taskinfo->video_bytes_per_packet, 0);
                    memcpy(payload_data.data(), udp_send_video.data() + sizeof(rtp_header_t), taskinfo->video_bytes_per_packet);

                    // ENCRYPT
                    rc = tx->processOutgoingPacket(taskinfo->video_seq_out, rtp_header, payload_data, video_out);
                    debugvfile.printHex("TXUACVIDEO -- processOutgoingPacket() rc == ", "", 0, rc, 0);
                }
                else
                {
                    // NOENCRYPTION
                    video_out.resize(sizeof(rtp_header_t) + taskinfo->video_bytes_per_packet, 0);
                    memcpy(video_out.data(), udp_send_video.data(), sizeof(rtp_header_t) + taskinfo->video_bytes_per_packet);
                }

                /* now send the actual packet */
                rc = rtpstream_send(taskinfo, true, video_out.data(), video_out.size());
                if (rc < 0 && errno == ECONNREFUSED) {
                    /* The port unreachable of an earlier packet, as the peer
                     * has not opened its port yet: reported once, and this
                     * packet was not sent. Send it, and play on. */
                    rc = rtpstream_send(taskinfo, true, video_out.data(), video_out.size());
                }
                if (rc < 0)
                {
                    debugvfile.printHex("SEND FAILED: ", "", 0, rc, errno);

                    /* handle sending errors */
                    if ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR))
                    {
                        next_wake = timenow_ms + 2; /* retry after short sleep */
                    }
                    else
                    {
                        /* this looks like a permanent error  - should we ignore ENETUNREACH? */
                        debugprint("closing rtp socket %d due to error %d in rtpstream_new_call callinfo=%p\n", taskinfo->video_rtp_socket.load(), errno);
                        if (!taskinfo->shared[true]) {
                            close(taskinfo->video_rtp_socket);
                        }
                        taskinfo->video_rtp_socket = -1;
                    }
                }
                else
                {
                    /* statistics - only count successful sends */
                    rtpstream_vbytes_out.fetch_add(taskinfo->video_bytes_per_packet + sizeof(rtp_header_t), std::memory_order_relaxed);
                    rtpstream_vpckts.fetch_add(1, std::memory_order_relaxed); // GLOBAL RTP packet counter
                    taskinfo->video_check_packets++; // the packets the RTP check checks
                    if (probe) {
                        /* close its window on the send clock, even when
                         * nothing comes back */
                        probe->tick(getmilliseconds(), taskinfo->call_number, true);
                        probe->sent++;
                    }

                    debugvfile.printHexUS("SIPP SUCCESS SEND LOG: ", video_out.data(), video_out.size(), rc, rtpstream_vpckts);

                    /* this is temp code - will have to reorganize if/when we include echo functionality */
                    /* just keep listening on rtp socket (is this really required?) - ignore any errors */
                    if (rx)
                    {
                        video_in_size = sizeof(rtp_header_t) + taskinfo->video_bytes_per_packet + rtpstream_tag_len(rx);
                    }
                    else
                    {
                        // NOENCRYPTION
                        video_in_size = sizeof(rtp_header_t) + taskinfo->video_bytes_per_packet;
                    }

                    video_in.assign(video_in_size, 0);
                    static thread_local RtpstreamReader reader;
                    reader.reset(taskinfo->video_rtp_socket, taskinfo->shared[true], packet_in,
                                 std::max<size_t>(media_bufsize, video_in_size));
                    const unsigned char *packet;
                    while ((rc = reader.next(&packet)) >= 0) {
                        video_echo = true;
                        memcpy(video_in.data(), packet, std::min<size_t>(rc, video_in_size));
                        /* for now we will just ignore any received data or receive errors */
                        /* separate code path for RTP echo */
                        rtpstream_vbytes_in.fetch_add(rc, std::memory_order_relaxed);
                        rtpstream_count_received(taskinfo, true, packet, rc);
                        debugvfile.printHexUS("SIPP SUCCESS RECV LOG: ", video_in.data(), video_in.size(), rc, rtpstream_vpckts);
                        if (probe) {
                            rtpstream_probe_echo(taskinfo, true, packet, rc, rx, video_in_size);
                        }
                    }

                    if (probe) {
                        /* its echoes are counted as they come, not compared */
                        *comparison_vcheck = 0;
                    } else if (video_echo) {

                        if (rx)
                        {
                            // DECRYPT
                            rtp_header.clear();
                            payload_data.clear();
                            video_seq_in = ntohs(((rtp_header_t*)video_in.data())->seq);
                            rc = rx->processIncomingPacket(video_seq_in, video_in, rtp_header, payload_data);
                            debugvfile.printHex("RXUACVIDEO -- processIncomingPacket() rc == ", "", 0, rc, 0);

                            host_flags = ntohs(((rtp_header_t*)video_in.data())->flags);
                            host_seqnum = ntohs(((rtp_header_t*)video_in.data())->seq);
                            host_timestamp = ntohl(((rtp_header_t*)video_in.data())->timestamp);
                            host_ssrc = ntohl(((rtp_header_t*)video_in.data())->ssrc_id);

                            video_in[0] = (host_flags >> 8) & 0xFF;
                            video_in[1] = host_flags & 0xFF;
                            video_in[2] = (host_seqnum >> 8) & 0xFF;
                            video_in[3] = host_seqnum & 0xFF;
                            video_in[4] = (host_timestamp >> 24) & 0xFF;
                            video_in[5] = (host_timestamp >> 16) & 0xFF;
                            video_in[6] = (host_timestamp >> 8) & 0xFF;
                            video_in[7] = host_timestamp & 0xFF;
                            video_in[8] = (host_ssrc >> 24) & 0xFF;
                            video_in[9] = (host_ssrc >> 16) & 0xFF;
                            video_in[10] = (host_ssrc >> 8) & 0xFF;
                            video_in[11] = host_ssrc & 0xFF;

                            memset(udp_recv_video.data(), 0, rtpstream_packet_len(taskinfo->video_bytes_per_packet));
                            memcpy(udp_recv_video.data(), rtp_header.data(), rtp_header.size());
                            memcpy(udp_recv_video.data() + sizeof(rtp_header_t), payload_data.data(), payload_data.size());
                        }
                        else
                        {
                            // NOENCRYPTION
                            host_flags = ntohs(((rtp_header_t*)video_in.data())->flags);
                            host_seqnum = ntohs(((rtp_header_t*)video_in.data())->seq);
                            host_timestamp = ntohl(((rtp_header_t*)video_in.data())->timestamp);
                            host_ssrc = ntohl(((rtp_header_t*)video_in.data())->ssrc_id);

                            video_in[0] = (host_flags >> 8) & 0xFF;
                            video_in[1] = host_flags & 0xFF;
                            video_in[2] = (host_seqnum >> 8) & 0xFF;
                            video_in[3] = host_seqnum & 0xFF;
                            video_in[4] = (host_timestamp >> 24) & 0xFF;
                            video_in[5] = (host_timestamp >> 16) & 0xFF;
                            video_in[6] = (host_timestamp >> 8) & 0xFF;
                            video_in[7] = host_timestamp & 0xFF;
                            video_in[8] = (host_ssrc >> 24) & 0xFF;
                            video_in[9] = (host_ssrc >> 16) & 0xFF;
                            video_in[10] = (host_ssrc >> 8) & 0xFF;
                            video_in[11] = host_ssrc & 0xFF;

                            memset(udp_recv_video.data(), 0, rtpstream_packet_len(taskinfo->video_bytes_per_packet));
                            memcpy(udp_recv_video.data(), video_in.data(), video_in.size());
                        }

                        // VALIDATION TEST
                        compresult = 0;
                        compresult = memcmp(udp_send_video.data() + sizeof(rtp_header_t),
                                            udp_recv_video.data() + sizeof(rtp_header_t),
                                            taskinfo->video_bytes_per_packet /* PAYLOAD comparison ONLY -- header EXCLUDED*/);
                        if (compresult == 0)
                        {
                            // SUCCESS
                            debugvfile.printHex("COMPARISON OK ", "", 0, taskinfo->video_comparison_errors, rtpstream_vpckts);
                            *comparison_vcheck = 0;
                        }
                        else
                        {
                            // FAILURE
                            taskinfo->video_comparison_errors++;
                            debugvfile.printHex("COMPARISON FAILED", "", 0, taskinfo->video_comparison_errors, rtpstream_vpckts);
                            *comparison_vcheck = 1;
                        }
                    } else {
                        taskinfo->video_comparison_errors++;
                        debugvfile.printHex("NODATA", "", 0, taskinfo->video_comparison_errors, rtpstream_vpckts);
                        *comparison_vcheck = 1;
                    }

                    /* advance playback pointer to next packet */
                    taskinfo->video_seq_out++;
                    /* must change if timer ticks per packet can be fractional */
                    taskinfo->last_video_timestamp += taskinfo->video_timeticks_per_packet;
                    taskinfo->video_file_bytes_left -= taskinfo->video_bytes_per_packet;
                    if (taskinfo->video_file_bytes_left > 0)
                    {
                        taskinfo->video_current_file_bytes += taskinfo->video_bytes_per_packet;
                    }
                    else
                    {
                        /* from the start of the file again: more than once
                         * in a packet, for a file shorter than a packet */
                        do
                        {
                            taskinfo->video_file_bytes_left += taskinfo->video_file_num_bytes;
                            if (taskinfo->video_loop_count > 0)
                            {
                                /* one less loop to play. -1 (infinite loops) will stay as is */
                                taskinfo->video_loop_count--;
                            }
                        } while (taskinfo->video_file_bytes_left <= 0);
                        taskinfo->video_current_file_bytes = taskinfo->video_file_bytes_start + taskinfo->video_file_num_bytes - taskinfo->video_file_bytes_left;
                    }
                    if (taskinfo->last_video_timestamp <= target_timestamp)
                    {
                        /* no sleep if we are behind */
                        next_wake = timenow_ms;
                    }
                } /* if (rc < 0) */
            } /* if (taskinfo->last_video_timestamp <= target_timestamp) */
            else
            {
                debugvfile.printHex("TIMESTAMP NOT QUITE RIGHT...", "", 0, 0, 0);
                *comparison_vcheck = -1;
            }
        } /* if (taskinfo->video_loop_count) */
        else
        {
          /* not busy playing back a file -  put possible rtp echo code here. */
        }
    }

    if (drain_rtcp && taskinfo->video_rtcp_socket != -1)
    {
        /* just keep listening on rtcp socket (is this really required?) - ignore any errors */
        while ((rc = recv(taskinfo->video_rtcp_socket, &rtcp_discard, 0, 0)) >= 0)
        {
            /*
             * rtpstream_vbytes_in += rc;
             */
        }
    }

    return next_wake;
}

/* rtp_echo buffers of a playback thread, for all its calls */
struct rtpecho_buffers_t
{
    std::vector<unsigned char> msg;
    std::vector<unsigned char> rtp_header;
    std::vector<unsigned char> payload_data;
    std::vector<unsigned char> packet_in;
    std::vector<unsigned char> packet_out;
};

/* the packets to echo for a call at a time: one, as its poller, level-
 * triggered, returns the socket again while more wait, and a read that
 * finds none left would be one more system call a packet */
#define RTPECHO_MAX_BURST 1

/* how long the packets to echo gather once some came, rather than the
 * thread waking up for each one */
#define RTPECHO_GATHER_US 1000

/* Watch a call's audio or video RTP socket for the echo: fd, or -1 for
 * none. The thread calls it for a task after anything that closes one of
 * the task's sockets, in the same pass over the task, so the number of a
 * closed socket is not another's yet. */
static void rtpstream_watch_echo(threaddata_t* threaddata, taskentry_t* taskinfo, bool video, int fd)
{
    if (RtpSharedStream *shared = taskinfo->shared[video]) {
        /* the shared port's thread tells of its packets, but not of those
         * that came before */
        shared->watch(fd != -1);
        if (fd != -1 && shared->waiting()) {
            rtpstream_shared_arrived(shared);
        }
        return;
    }
    int& watched = taskinfo->echo_watched[video];
    if (watched == fd) {
        return;
    }
    if (watched != -1) {
        threaddata->poller.remove(watched);
        watched = -1;
    }
    if (fd != -1 && threaddata->poller.add(fd, POLLER_IN, (uintptr_t) taskinfo | video)) {
        watched = fd;
    }
}

/* rtp_echo: send the packets waiting on a call's audio or video RTP
 * socket back to where they came from, through its UAS SRTP contexts;
 * false if there is nothing more to watch on it */
static bool rtpstream_echotask(taskentry_t* taskinfo, bool video, rtpecho_buffers_t& buffers)
{
    const RtpEchoDebugFile& debugrefile = video ? debugrefilevideo : debugrefileaudio;
    const char* media = video ? "VIDEO" : "AUDIO";
    std::vector<unsigned char>& msg = buffers.msg;
    ssize_t nr;
    ssize_t ns;
    sipp_socklen_t len;
    struct sockaddr_storage remote_rtp_addr;
    int rc = 0;
    bool watch = true;
    std::vector<unsigned char>& rtp_header = buffers.rtp_header;
    std::vector<unsigned char>& payload_data = buffers.payload_data;
    std::vector<unsigned char>& packet_in = buffers.packet_in;
    std::vector<unsigned char>& packet_out = buffers.packet_out;
    unsigned short seq_num = 0;
    unsigned short host_flags = 0;
    unsigned short host_seqnum = 0;
    unsigned int host_timestamp = 0;
    unsigned int host_ssrc = 0;

    std::lock_guard lock(taskinfo->mutex);
    rtpecho_t* echo = video ? taskinfo->video_echo : taskinfo->audio_echo;
    int sock = video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket;
    if (!(video ? taskinfo->video_srtp_echo_active : taskinfo->audio_srtp_echo_active) || !echo || sock == -1)
    {
        return false;
    }
    SrtpStream *rx = echo->rx.get();
    SrtpStream *tx = echo->tx.get();

    for (int i = 0; i < RTPECHO_MAX_BURST; i++)
    {
        len = sizeof(remote_rtp_addr);
        /* SRTP comes in the size its payload is set for, plain RTP in
         * up to the echo buffer's */
        packet_in.resize(rx ? sizeof(rtp_header_t) + rx->getSrtpPayloadSize() + rtpstream_tag_len(rx) : msg.size(), 0);
        nr = rtpstream_recv(taskinfo, video, packet_in.data(), packet_in.size(), &remote_rtp_addr, &len);

        if (nr < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                // No more data to be read
                break;
            }
            if (errno == ECONNREFUSED)
            {
                // An ICMP port unreachable for an earlier echo: the peer
                // has closed its port, typically as its call ends.
                debugrefile.printf("%s echo peer port unreachable (ECONNREFUSED)...\n", media);
                continue;
            }
            // Other error occurred during read
            debugrefile.printf("Error on RTP echo reception - unable to perform rtpstream %s echo - errno = %d\n", media, errno);
            echo->error = true;
            watch = false;
            break;
        }

        // Good to go -- buffer should contain "nr" bytes
        seq_num = (packet_in[2] << 8) | packet_in[3];

        debugrefile.printReceived(packet_in.data(), nr);
        rtpstream_count_received(taskinfo, video, packet_in.data(), nr);
        /* The packet to echo, without SRTP. */
        size_t plain_len = nr;
        if (rx)
        {
            rtp_header.clear();
            payload_data.clear();

            // DECRYPT
            rx->setSSRC(ntohl(((rtp_header_t*)packet_in.data())->ssrc_id)); // set incoming SSRC id
            rc = rx->processIncomingPacket(seq_num, packet_in, rtp_header, payload_data);
            debugrefile.printf("RXUAS%s -- processIncomingPacket() rc == %d\n", media, rc);

            host_flags = ntohs(((rtp_header_t*)packet_in.data())->flags);
            host_seqnum = ntohs(((rtp_header_t*)packet_in.data())->seq);
            host_timestamp = ntohl(((rtp_header_t*)packet_in.data())->timestamp);
            host_ssrc = ntohl(((rtp_header_t*)packet_in.data())->ssrc_id);

            packet_in[0] = (host_flags >> 8) & 0xFF;
            packet_in[1] = host_flags & 0xFF;
            packet_in[2] = (host_seqnum >> 8) & 0xFF;
            packet_in[3] = host_seqnum & 0xFF;
            packet_in[4] = (host_timestamp >> 24) & 0xFF;
            packet_in[5] = (host_timestamp >> 16) & 0xFF;
            packet_in[6] = (host_timestamp >> 8) & 0xFF;
            packet_in[7] = host_timestamp & 0xFF;
            packet_in[8] = (host_ssrc >> 24) & 0xFF;
            packet_in[9] = (host_ssrc >> 16) & 0xFF;
            packet_in[10] = (host_ssrc >> 8) & 0xFF;
            packet_in[11] = host_ssrc & 0xFF;

            memcpy(msg.data(), rtp_header.data(), rtp_header.size());
            memcpy(msg.data() + sizeof(rtp_header_t), payload_data.data(), payload_data.size());
            plain_len = sizeof(rtp_header_t) + payload_data.size();
        }
        else
        {
            memcpy(msg.data(), packet_in.data(), nr);
        }
        if (taskinfo->echo_probe[video]) {
            /* -trace_probe_tags: the tag the sender stamped, for pairing */
            taskinfo->echo_probe[video]->observe(msg.data(), plain_len);
        }

        if (tx)
        {
            packet_out.clear();

            // ZERO WHAT THE PACKET DID NOT FILL
            if (plain_len < sizeof(rtp_header_t) + tx->getSrtpPayloadSize())
            {
                memset(msg.data() + plain_len, 0, sizeof(rtp_header_t) + tx->getSrtpPayloadSize() - plain_len);
            }

            // GRAB RTP HEADER
            rtp_header.resize(sizeof(rtp_header_t), 0);
            memcpy(rtp_header.data(), msg.data(), sizeof(rtp_header_t) /*12*/);
            // GRAB RTP PAYLOAD DATA
            payload_data.resize(tx->getSrtpPayloadSize(), 0);
            memcpy(payload_data.data(), msg.data() + sizeof(rtp_header_t), tx->getSrtpPayloadSize());

            // ENCRYPT
            tx->setSSRC(ntohl(((rtp_header_t*)packet_in.data())->ssrc_id)); // set incoming SSRC id
            rc = tx->processOutgoingPacket(seq_num, rtp_header, payload_data, packet_out);
            debugrefile.printf("TXUAS%s -- processOutgoingPacket() rc == %d\n", media, rc);
        }
        else
        {
            /* Plain RTP goes back as it came. */
            packet_out.assign(msg.data(), msg.data() + plain_len);
        }

        ns = sendto(sock, packet_out.data(), packet_out.size(), MSG_DONTWAIT, (sockaddr *) (void *) &remote_rtp_addr, len);

        if (ns < 0) {
            /* nothing went out, so nothing to count */
            debugrefile.printf("Error on RTP echo transmission [%s] seq_num = [%u] -- errno = %d\n",
                               media, seq_num, errno);
            continue;
        }
        if (ns != nr) {
            debugrefile.printf("DATA SUCCESSFULLY SENT [%s] seq_num = [%u] -- MISMATCHED RECV/SENT BYTE COUNT -- errno = %d nr = %d ns = %d\n",
                               media, seq_num, errno, int(nr), int(ns));
        } else {
            debugrefile.printf("DATA SUCCESSFULLY SENT [%s] seq_num = [%u]...\n", media, seq_num);
        }

        if (video) {
            rtp2_pckts.fetch_add(1, std::memory_order_relaxed);
            rtp2_bytes.fetch_add(ns, std::memory_order_relaxed);
        } else {
            rtp_pckts.fetch_add(1, std::memory_order_relaxed);
            rtp_bytes.fetch_add(ns, std::memory_order_relaxed);
        }
    }

    return watch;
}

/* The audio or video of a call its thread reads for <rtp_stats>, when
 * nothing else does: the playback reads the echoes of what it sends,
 * the echo what it sends back */
static bool rtpstream_listens(taskentry_t* taskinfo, bool video)
{
    return rtp_stats_used &&
           !(video ? taskinfo->video_srtp_echo_active : taskinfo->audio_srtp_echo_active) &&
           !(video ? taskinfo->video_loop_count : taskinfo->audio_loop_count);
}

/* Count the packets waiting on a call's audio or video RTP socket; false
 * if there is nothing more to watch on it */
static bool rtpstream_listentask(taskentry_t* taskinfo, bool video, rtpecho_buffers_t& buffers)
{
    std::lock_guard lock(taskinfo->mutex);
    int sock = video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket;
    if (sock == -1 || !rtpstream_listens(taskinfo, video)) {
        return false;
    }
    buffers.packet_in.resize(buffers.msg.size());
    ssize_t nr = rtpstream_recv(taskinfo, video, buffers.packet_in.data(), buffers.packet_in.size());
    if (nr >= 0) {
        rtpstream_count_received(taskinfo, video, buffers.packet_in.data(), nr);
    }
    return nr >= 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED;
}

/* Read the echoes of a call's audio or video probe as they come, and not
 * only after its next packet, which made each round trip a packet time
 * long; false if there is nothing more to watch on it */
static bool rtpstream_probetask(taskentry_t *taskinfo, bool video, rtpecho_buffers_t &buffers)
{
    std::lock_guard lock(taskinfo->mutex);
    int sock = video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket;
    if (sock == -1 || !rtpstream_probing(taskinfo, video)) {
        return false;
    }
    rtpsrtp_t *srtp = video ? taskinfo->video_srtp : taskinfo->audio_srtp;
    SrtpStream *rx = srtp && srtp->rx.getCryptoTag() != 0 ? &srtp->rx : nullptr;
    size_t srtp_len = sizeof(rtp_header_t) +
                      (video ? taskinfo->video_bytes_per_packet : taskinfo->audio_bytes_per_packet) +
                      (rx ? rtpstream_tag_len(rx) : 0);
    buffers.packet_in.resize(buffers.msg.size());
    ssize_t nr;
    while ((nr = rtpstream_recv(taskinfo, video, buffers.packet_in.data(), buffers.packet_in.size())) >= 0) {
        (video ? rtpstream_vbytes_in : rtpstream_abytes_in).fetch_add(nr, std::memory_order_relaxed);
        rtpstream_count_received(taskinfo, video, buffers.packet_in.data(), nr);
        rtpstream_probe_echo(taskinfo, video, buffers.packet_in.data(), nr, rx, srtp_len);
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED;
}

#ifdef PCAPPLAY
/* Send the packets of a call's pcap plays that are due, and bring
 * *waketime_us forward to when the next one is */
static void rtpstream_playpcaptask(taskentry_t* taskinfo, threaddata_t* threaddata,
                                   unsigned long long* waketime_us)
{
    unsigned long long due_us;

    std::lock_guard lock(taskinfo->mutex);
    for (int i = 0; taskinfo->pcap_plays && i < RTPSTREAM_PCAP_STREAMS; i++)
    {
        play_args_t& play = taskinfo->pcap_plays[i];
        if (!play.pcap)
        {
            continue;
        }
        if (send_packets_due(threaddata->pcap_socket, &play,
                             getmicroseconds() + threaddata->shift_ms * 1000ULL, &due_us))
        {
            if (*waketime_us > due_us)
            {
                *waketime_us = due_us;
            }
        }
        else
        {
            send_packets_end(&play);
        }
    }
}
#endif

/* -rtp_shared_port: echo, count or time the packets that came for the
 * watched streams of the thread's calls, as it does those of the sockets
 * it polls */
static void rtpstream_read_arrived(threaddata_t *threaddata, rtpecho_buffers_t &buffers)
{
    char drained[64];
    while (read(threaddata->arrived_fds[0], drained, sizeof(drained)) > 0) {}
    std::vector<RtpSharedStream *> arrived;
    {
        std::lock_guard lock(threaddata->arrived_mutex);
        arrived.swap(threaddata->arrived);
    }
    for (RtpSharedStream *stream : arrived) {
        taskentry_t *taskinfo = (taskentry_t *)stream->owner;
        const bool video = stream->video;
        stream->taken();
        /* no more than wait now, for the other calls to have their turn */
        for (size_t left = stream->waiting_count(); left > 0; left--) {
            if (!rtpstream_echotask(taskinfo, video, buffers) && !rtpstream_listentask(taskinfo, video, buffers) &&
                !rtpstream_probetask(taskinfo, video, buffers)) {
                /* nothing more to watch on it, until the next pass */
                stream->watch(false);
                break;
            }
        }
    }
}

/* code checked */
static void* rtpstream_playback_thread(void* params)
{
    threaddata_t   *threaddata = (threaddata_t *) params;
    taskentry_t    *taskinfo;
    unsigned int   taskindex;

    unsigned long  timenow_ms;
    unsigned long long waketime_us;
    long long      sleeptime_us;
    int            timeout_ms;
    char           wake_buffer[64];

    unsigned long  comparison_acheck;
    unsigned long  comparison_vcheck;
    unsigned long  rtpresult;
    /* the RTP sockets of the calls to echo or listen to, and their call,
     * video or not */
    PollerEvent    echo_events[64];
    rtpecho_buffers_t echo_buffers;

    comparison_acheck = 0;
    comparison_vcheck = 0;
    rtpresult = 0; /* the patterns that failed their RTP check, a bit each */
    echo_buffers.msg.resize(media_bufsize);
    /* the times are the thread's, and its sleeps the run's */
    const unsigned long long shift_us = threaddata->shift_ms * 1000ULL;

    rtpstream_numthreads++;

    while (!threaddata->exit_flag.load(std::memory_order_acquire))
    {
        timenow_ms = rtpstream_thread_ms(threaddata);
        waketime_us = (timenow_ms + 100) * 1000ULL; /* default sleep 100ms */
        /* iterate through tasks and handle playback and other actions */
        taskindex = 0;
        while (taskindex < threaddata->num_tasks.load(std::memory_order_acquire))
        {
            debugafile.printHex("----DEBUG CURRENTTASK/NUMTASKS----", "", 0, taskindex, threaddata->num_tasks.load(std::memory_order_acquire));
            debugvfile.printHex("----DEBUG CURRENTTASK/NUMTASKS----", "", 0, taskindex, threaddata->num_tasks.load(std::memory_order_acquire));
            taskinfo = threaddata->tasklist[taskindex];
            /* acquire: with what the call stored before it set a flag */
            int flags = taskinfo->flags.load(std::memory_order_acquire);
            if (flags & TI_CONFIGFLAGS)
            {
                if (flags & TI_KILLTASK)
                {
                    /* remove this task entry and release its resources: the
                     * last one takes its place, and is walked next */
                    {
                        std::lock_guard list_lock(threaddata->tasklist_mutex);
                        threaddata->tasklist[taskindex] = threaddata->tasklist[--threaddata->num_tasks];
                        threaddata->del_pending--;
                    }
                    /* the call ended: the verdict of its RTP check */
                    rtpstream_check_verdict(taskinfo, false, &rtpresult);
                    rtpstream_check_verdict(taskinfo, true, &rtpresult);
                    rtpstream_end_probes(taskinfo);
                    rtpstream_watch_echo(threaddata, taskinfo, false, -1);
                    rtpstream_watch_echo(threaddata, taskinfo, true, -1);
                    if (rtp_shared_port) {
                        /* no more come for it: the call took it off the port */
                        std::lock_guard lock(threaddata->arrived_mutex);
                        std::vector<RtpSharedStream *> &arrived = threaddata->arrived;
                        arrived.erase(std::remove_if(arrived.begin(), arrived.end(),
                                                     [taskinfo](const RtpSharedStream *stream) {
                                                         return stream->owner == taskinfo;
                                                     }),
                                      arrived.end());
                    }
                    delete taskinfo;
                    continue;
                }
                /* handle any other config related flags */
                rtpstream_process_task_flags(taskinfo, &rtpresult);
            }

            /* should we update current time inbetween tasks? */
            if (taskinfo->nextwake_ms <= timenow_ms)
            {
                /* task needs to execute now */
                taskinfo->nextwake_ms = rtpstream_playrtptask(taskinfo, timenow_ms, &comparison_acheck, &comparison_vcheck, taskindex);

                if (comparison_acheck == 1)
                {
                    taskinfo->audio_check_failures++;
                    debugafile.printHex("----FAILED RTP CHECK----", "", 0, taskinfo->audio_check_failures, rtpstream_apckts);
                }
                else
                {
                    debugafile.printHex("----PASSED RTP CHECK----", "", 0, taskinfo->audio_check_failures, rtpstream_apckts);
                }

                if (comparison_vcheck == 1)
                {
                    taskinfo->video_check_failures++;
                    debugvfile.printHex("----FAILED RTP CHECK----", "", 0, taskinfo->video_check_failures, rtpstream_vpckts);
                }
                else
                {
                    debugvfile.printHex("----PASSED RTP CHECK----", "", 0, taskinfo->video_check_failures, rtpstream_vpckts);
                }
            }
            if (waketime_us > taskinfo->nextwake_ms * 1000ULL)
            {
                waketime_us = taskinfo->nextwake_ms * 1000ULL;
            }
#ifdef PCAPPLAY
            rtpstream_playpcaptask(taskinfo, threaddata, &waketime_us);
#endif

            /* watch the sockets of the calls to echo, or to listen to */
            {
                std::lock_guard lock(taskinfo->mutex);
                rtpstream_watch_echo(threaddata, taskinfo, false,
                                     taskinfo->audio_srtp_echo_active || rtpstream_listens(taskinfo, false) ||
                                             rtpstream_probing(taskinfo, false)
                                         ? taskinfo->audio_rtp_socket.load()
                                         : -1);
                rtpstream_watch_echo(threaddata, taskinfo, true,
                                     taskinfo->video_srtp_echo_active || rtpstream_listens(taskinfo, true) ||
                                             rtpstream_probing(taskinfo, true)
                                         ? taskinfo->video_rtp_socket.load()
                                         : -1);
            }
            taskindex++;
        }
        /* sleep until the next iteration of the playback loop, echoing
         * the packets that arrive meanwhile on the sockets that have one */
        for (;;)
        {
            sleeptime_us = (long long) (waketime_us - getmicroseconds() - shift_us);
            /* the wait counts in milliseconds: sleep the rest without it */
            timeout_ms = sleeptime_us > 0 ? (int) (sleeptime_us / 1000) : 0;
            int ready = 0;
            if (timeout_ms > 0 || threaddata->poller.size() > 1)
            {
                ready = threaddata->poller.wait(timeout_ms, echo_events, 64);
            }
            if (ready > 0)
            {
                bool woken = false;
                for (int i = 0; i < ready; i++)
                {
                    taskentry_t* echo_task = (taskentry_t*) (uintptr_t) (echo_events[i].key & ~(uint64_t) 1);
                    bool video = echo_events[i].key & 1;
                    if (!echo_task && video) {
                        rtpstream_read_arrived(threaddata, echo_buffers);
                    } else if (!echo_task) {
                        woken = true;
                    } else if (!rtpstream_echotask(echo_task, video, echo_buffers) &&
                               !rtpstream_listentask(echo_task, video, echo_buffers) &&
                               !rtpstream_probetask(echo_task, video, echo_buffers)) {
                        /* nothing more to watch on it, until the next pass */
                        rtpstream_watch_echo(threaddata, echo_task, video, -1);
                    }
                }
                if (woken)
                {
                    /* a new play, pcap play or echo: start it now */
                    while (read(threaddata->wake_fds[0], wake_buffer, sizeof(wake_buffer)) > 0)
                    {
                    }
                    break;
                }
                if (timeout_ms > 0)
                {
                    sleeptime_us = (long long) (waketime_us - getmicroseconds() - shift_us);
                    if (sleeptime_us > 0)
                    {
                        usleep(sleeptime_us < RTPECHO_GATHER_US ? sleeptime_us : RTPECHO_GATHER_US);
                    }
                    continue;
                }
            }
            if (timeout_ms == 0)
            {
                sleeptime_us = (long long) (waketime_us - getmicroseconds() - shift_us);
                if (sleeptime_us > 0)
                {
                    usleep(sleeptime_us);
                }
                break;
            }
        }
    }

    /* the verdicts of the calls still here */
    for (taskindex = 0; taskindex < threaddata->num_tasks.load(std::memory_order_acquire); taskindex++)
    {
        taskinfo = threaddata->tasklist[taskindex];
        rtpstream_check_verdict(taskinfo, false, &rtpresult);
        rtpstream_check_verdict(taskinfo, true, &rtpresult);
        rtpstream_end_probes(taskinfo);
    }

    /* Free the tasks of the calls that ended, and leave the others to
     * their calls: rtpstream_shutdown() waits for the thread to exit, and
     * then deletes its data. */
    for (taskindex = 0; taskindex < threaddata->num_tasks.load(std::memory_order_acquire); taskindex++)
    {
        taskinfo = threaddata->tasklist[taskindex];
        if (taskinfo->flags & TI_KILLTASK) {
            delete taskinfo;
        } else {
            taskinfo->parent_thread = nullptr; /* no longer associated with a thread */
        }
    }
    rtpstream_numthreads--;

    // PTHREAD EXIT...
    debugafile.printHex("PLAYBACK THREAD EXITING...", "", 0, rtpresult, 0);
    debugvfile.printHex("PLAYBACK THREAD EXITING...", "", 0, rtpresult, 0);
    pthread_exit((void*) rtpresult);

    return nullptr;
}

/* Wake a playback thread up, if there is one, to start a new play, pcap
 * play or echo now and not after its sleep of up to 100 ms; a full pipe
 * means it wakes up anyway */
static void rtpstream_wake(threaddata_t* threaddata)
{
    if (threaddata && write(threaddata->wake_fds[1], "", 1) < 0 && errno != EAGAIN) {
        WARNING_NO("Could not wake an RTP playback thread up");
    }
}

/* code checked */
static int rtpstream_start_task(rtpstream_callinfo_t* callinfo)
{
    int           ready_index;
    threaddata_t  **threadlist;
    threaddata_t  *threaddata;
    pthread_t     threadID;

    /* safety check... */
    if (!callinfo->taskinfo) {
        return 0;
    }

    /* we count on the fact that only one thread can add/remove playback tasks */
    /* thus we don't have mutexes to protect the thread list objects.          */
    for (ready_index = 0; ready_index < num_ready_threads; ready_index++) {
        /* ready threads have a spare task slot or should have one very shortly */
        /* if we find a task with no spare slots, just skip to the next one.    */
        if (ready_threads[ready_index]->num_tasks < ready_threads[ready_index]->max_tasks) {
            /* we found a thread with an open task slot. */
            break;
        }
    }

    if (ready_index == num_ready_threads) {
        /* did not find a thread with spare task slots, thus we create one here */
        if (num_ready_threads >= ready_threads_max) {
            /* need to allocate more memory for thread list */
            ready_threads_max += RTPSTREAM_THREADBLOCKSIZE;
            threadlist = (threaddata_t **) realloc(ready_threads, sizeof(*ready_threads) * ready_threads_max);
            if (!threadlist) {
                /* could not allocate bigger block... worry [about it later] */
                ready_threads_max -= RTPSTREAM_THREADBLOCKSIZE;
                return 0;
            }
            ready_threads = threadlist;
        }
        /* create and initialise data structure for new thread */
        int wake_fds[2];
        if (pipe(wake_fds)) {
            return 0;
        }
        threaddata = new threaddata_t(rtp_tasks_per_thread);
        /* each thread 1 ms after the one before, over 20 ms */
        static unsigned int threads_made = 0;
        threaddata->shift_ms = threads_made++ % 20;
        bool nonblocking = true;
        for (int i = 0; i < 2; i++) {
            threaddata->wake_fds[i] = wake_fds[i];
            /* a wake-up must not block the call's thread, nor its drain the playback thread */
            nonblocking = nonblocking && fcntl(wake_fds[i], F_SETFL, O_NONBLOCK) == 0;
        }
        if (rtp_shared_port) {
            nonblocking = nonblocking && !pipe(threaddata->arrived_fds) &&
                          !fcntl(threaddata->arrived_fds[0], F_SETFL, O_NONBLOCK) &&
                          !fcntl(threaddata->arrived_fds[1], F_SETFL, O_NONBLOCK) &&
                          threaddata->poller.add(threaddata->arrived_fds[0], POLLER_IN, 1);
        }
        if (!nonblocking || !threaddata->poller.valid() || !threaddata->poller.add(wake_fds[0], POLLER_IN, 0)) {
            delete threaddata;
            return 0;
        }
        /* create the thread itself */
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, RTPSTREAM_THREAD_STACK);
        int rc = pthread_create(&threadID, &attr, rtpstream_playback_thread, threaddata);
        pthread_attr_destroy(&attr);
        if (rc) {
            /* error creating the thread */
            delete threaddata;
            return 0;
        }

        threaddata->id = threadID;

        debugafile.printHex("CREATED THREAD: ", "", 0, getThreadId(threadID), 0);
        debugvfile.printHex("CREATED THREAD: ", "", 0, getThreadId(threadID), 0);

        /* Add thread to list of ready (spare capacity) threads */
        ready_threads[num_ready_threads++] = threaddata;
    }

    /* now add new task to a spare slot in our thread tasklist */
    threaddata = ready_threads[ready_index];
    callinfo->taskinfo->parent_thread = threaddata;
    bool full;
    {
        std::lock_guard list_lock(threaddata->tasklist_mutex);
        /* The task first, then the count: a count ahead of its task was a
         * null one. */
        unsigned int num_tasks = threaddata->num_tasks.load(std::memory_order_relaxed);
        threaddata->tasklist[num_tasks] = callinfo->taskinfo;
        threaddata->num_tasks.store(num_tasks + 1, std::memory_order_release);
        full = threaddata->del_pending == 0 && num_tasks + 1 >= threaddata->max_tasks;
    }

    if (full) {
        /* move this thread to the busy list - no free task slots */
        /* first check if the busy list is big enough to hold new thread */
        if (num_busy_threads >= busy_threads_max) {
            /* need to allocate more memory for thread list */
            busy_threads_max += RTPSTREAM_THREADBLOCKSIZE;
            threadlist = (threaddata_t **) realloc(busy_threads, sizeof(*busy_threads) * busy_threads_max);
            if (!threadlist) {
                /* could not allocate bigger block... leave thread in ready list */
                busy_threads_max -= RTPSTREAM_THREADBLOCKSIZE;
                return 1; /* success, sort of */
            }
            busy_threads = threadlist;
        }
        /* add to busy list */
        threaddata->busy_list_index = num_busy_threads;
        busy_threads[num_busy_threads++] = threaddata;
        /* remove from ready list */
        ready_threads[ready_index] = ready_threads[--num_ready_threads];
    }

    return 1; /* done! */
}

/* code checked */
static void rtpstream_stop_task(rtpstream_callinfo_t* callinfo)
{
    threaddata_t  **threadlist;
    taskentry_t   *taskinfo = callinfo->taskinfo;
    int           busy_index;

    if (taskinfo)
    {
        /* no packet of a shared port for the call after it ends */
        for (RtpSharedStream *shared : taskinfo->shared) {
            if (shared) {
                rtpshared_remove(shared);
            }
        }
#ifdef PCAPPLAY
        /* no pcap packet of the call after it ends */
        {
            std::lock_guard lock(taskinfo->mutex);
            for (int i = 0; taskinfo->pcap_plays && i < RTPSTREAM_PCAP_STREAMS; i++) {
                send_packets_end(&taskinfo->pcap_plays[i]);
            }
        }
#endif
        if (taskinfo->parent_thread)
        {
            /* this call's task is registered with an executing thread */
            /* first move owning thread to the ready list - will be ready soon */
            busy_index = taskinfo->parent_thread->busy_list_index;
            if (busy_index >= 0)
            {
                /* make sure we have enough entries in ready list */
                if (num_ready_threads >= ready_threads_max)
                {
                    /* need to allocate more memory for thread list */
                    ready_threads_max += RTPSTREAM_THREADBLOCKSIZE;
                    threadlist = (threaddata_t **) realloc(ready_threads, sizeof(*ready_threads) * ready_threads_max);
                    if (!threadlist)
                    {
                        /* could not allocate bigger block... reset max threads */
                        /* this is a problem - ready thread gets "lost" on busy list */
                        ready_threads_max -= RTPSTREAM_THREADBLOCKSIZE;
                    }
                    else
                    {
                        ready_threads = threadlist;
                    }
                }

                if (num_ready_threads < ready_threads_max)
                {
                    /* OK, got space on ready list, move to ready list */
                    busy_threads[busy_index]->busy_list_index = -1;
                    ready_threads[num_ready_threads++] = busy_threads[busy_index];
                    num_busy_threads--;
                    /* fill up gap in the busy thread list */
                    if (busy_index != num_busy_threads)
                    {
                        busy_threads[busy_index] = busy_threads[num_busy_threads];
                        busy_threads[busy_index]->busy_list_index = busy_index;
                    }
                }
            }
            /* then ask the thread to destroy this task (and its memory) */
            std::lock_guard list_lock(taskinfo->parent_thread->tasklist_mutex);
            taskinfo->parent_thread->del_pending++;
            taskinfo->flags |= TI_KILLTASK;

            // PTHREAD IS NOT JOINABLE HERE...
        }
        else
        {
            /* no playback thread owner, just free it */
            delete taskinfo;
        }
        callinfo->taskinfo = nullptr;
    }
}

/* code checked */
int rtpstream_new_call(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_new_call callinfo=%p\n", callinfo);

    /* general init */
    memset(callinfo, 0, sizeof(*callinfo));

    // zero remote audio/video ports
    callinfo->remote_audioport = 0;
    callinfo->remote_videoport = 0;

    /* rtp stream members */
    callinfo->audio_ssrc_id = global_ssrc_id++;
    callinfo->video_ssrc_id = global_ssrc_id++;

    return 1;
}

static void rtpstream_set_remote_address(rtpstream_callinfo_t* callinfo, taskentry_t* taskinfo,
                                         struct sockaddr_storage audio_address, int audio_port,
                                         struct sockaddr_storage video_address, int video_port);

/* The task of a call, made on first use */
static taskentry_t* rtpstream_task(rtpstream_callinfo_t* callinfo)
{
    taskentry_t  *taskinfo = callinfo->taskinfo;

    if (taskinfo) {
        return taskinfo;
    }

    taskinfo = new taskentry_t();
    callinfo->taskinfo = taskinfo;

    taskinfo->flags = TI_NULLIP;

    /* rtp stream members */
    taskinfo->audio_ssrc_id = callinfo->audio_ssrc_id;
    taskinfo->video_ssrc_id = callinfo->video_ssrc_id;
    taskinfo->call_number = callinfo->call_number;
    /* no echo yet: not even of the packet before the first (seq 0) */
    taskinfo->audio_seq_echoed = (unsigned short) (taskinfo->audio_seq_out - 2);

    /* the remote media set before */
    if (callinfo->pending_remote) {
        rtpstream_set_remote_address(callinfo, taskinfo,
                                     callinfo->pending_audio_address, callinfo->pending_audio_port,
                                     callinfo->pending_video_address, callinfo->pending_video_port);
    }
    if (callinfo->pending_null_ip) {
        taskinfo->flags |= TI_NULLIP;
    }

    return taskinfo;
}

/* code checked */
void rtpstream_end_call(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_end_call callinfo=%p\n", callinfo);

    /* stop playback thread(s) for this call */
    rtpstream_stop_task(callinfo);

    // zero remote audio/video ports
    callinfo->remote_audioport = 0;
    callinfo->remote_videoport = 0;
}

static inline uint16_t uint16_val(const char *ptr)
{
    // Read as little-endian. Do not dereference as short, since it can be misaligned.
    const unsigned char *p = reinterpret_cast<const unsigned char *>(ptr);
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static inline uint32_t uint_val(const char *ptr)
{
    // Read as little-endian. Do not dereference as int, since it can be misaligned.
    const unsigned char *p = reinterpret_cast<const unsigned char *>(ptr);
    return static_cast<uint32_t>(p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<uint32_t>(p[3]) << 24));
}

/* The audio of a file to play: where it starts in the file and its
 * size, and the fields of a WAV file's fmt chunk (rate 0: none). */
struct wav_audio_t
{
    int64_t  offset;
    int64_t  size;
    unsigned format;
    unsigned channels;
    uint32_t rate;
    unsigned block_align;
    unsigned bits;
};

// wav format details:
// https://www.fatalerrors.org/a/detailed-explanation-of-wav-file-format.html
static wav_audio_t rtpstream_wav_audio(const char *data, int64_t size)
{
    wav_audio_t audio = {0, size, 0, 1, 0, 0, 0};

    /* a file of no RIFF header plays as it is */
    if (size < 42 || memcmp(data, "RIFF", 4))
        return audio;
    if (memcmp(data + 8, "WAVE", 4)) {
        /* a RIFF file of another form plays past its RIFF header */
        audio.offset = 8;
        audio.size = size - 8;
        return audio;
    }
    int64_t pos = 12;
    while (size - pos >= 8) {
        const char *chunk = data + pos;
        const int64_t chunk_size = uint_val(chunk + 4);
        pos += 8;
        if (!memcmp(chunk, "data", 4)) {
            audio.offset = pos;
            audio.size = std::min(chunk_size, size - pos);
            return audio;
        }
        if (!memcmp(chunk, "fmt ", 4) && chunk_size >= 16 && size - pos >= 16) {
            const char *fmt = data + pos;
            audio.format = uint16_val(fmt);
            audio.channels = uint16_val(fmt + 2);
            audio.rate = uint_val(fmt + 4);
            audio.block_align = uint16_val(fmt + 12);
            audio.bits = uint16_val(fmt + 14);
            /* WAVE_FORMAT_EXTENSIBLE: the format is in its SubFormat */
            if (audio.format == 0xFFFE && chunk_size >= 40 && size - pos >= 40)
                audio.format = uint16_val(fmt + 24);
        }
        if (chunk_size > size - pos) {
            /* a chunk past the end of the file: play all of it */
            return {0, size, 0, 1, 0, 0, 0};
        }
        /* each chunk is padded to an even size */
        pos += chunk_size + (chunk_size & 1);
    }
    /* no data chunk: play what is after the last chunk */
    audio.offset = std::min(pos, size);
    audio.size = size - audio.offset;
    return audio;
}

/* Mix the channels of a WAV file's audio down to the one of an RTP
 * stream, in place, and give the size of the mix. The bytes of the
 * file are the payload of the stream, so only linear PCM (format 1),
 * of 8-bit unsigned or 16-bit signed samples, mixes: as the mean of its
 * channels. Of the other formats of whole-byte samples, whose samples
 * do not add up, such as A-law (6) and mu-law (7), the first channel
 * plays. Other formats play as they are. */
static int64_t rtpstream_wav_mix_down(char *bytes, const wav_audio_t &audio,
                                      const char *filename)
{
    const unsigned channels = audio.channels;
    const unsigned sample = audio.bits / 8;

    if (channels <= 1)
        return audio.size;
    if (!sample || audio.bits % 8 || audio.block_align != channels * sample) {
        WARNING("rtp_stream file %s: %u channels of format %u do not mix, playing them as they are",
                filename, channels, audio.format);
        return audio.size;
    }
    const bool pcm = audio.format == 1 && sample <= 2;
    if (!pcm) {
        WARNING("rtp_stream file %s: %u channels of format %u do not mix, playing the first one",
                filename, channels, audio.format);
    }
    const int64_t frames = audio.size / audio.block_align;
    const char *in = bytes;
    char *out = bytes;
    for (int64_t i = 0; i < frames; i++, in += audio.block_align, out += sample) {
        if (!pcm) {
            memmove(out, in, sample);
            continue;
        }
        int64_t sum = 0;
        for (unsigned c = 0; c < channels; c++) {
            sum += sample == 1 ? (unsigned char)in[c] - 128 : (int16_t)uint16_val(in + 2 * c);
        }
        const int mean = (int)(sum / (int)channels);
        if (sample == 1) {
            out[0] = (char)(mean + 128);
        } else {
            out[0] = (char)mean;
            out[1] = (char)((uint16_t)mean >> 8);
        }
    }
    return frames * sample;
}

/* code checked */
int rtpstream_cache_file(char* filename,
                          int mode /* 0: FILE -- 1: PATTERN */,
                          int id,
                          int bytes_per_packet,
                          int stream_type)
{
    int           count = 0;
    cached_file_t *newfilecachelist;
    cached_pattern_t *newpatterncachelist;
    char          *filecontents;
    struct stat   statbuffer;
    FILE          *f;

    debugprint("rtpstream_cache_file filename = %s mode = %d id = %d bytes_per_packet = %d stream_type = %d\n", filename, mode, id, bytes_per_packet, stream_type);

    if (rtpcheck_debug)
    {
        if (stream_type == 0) {
            debugafile.open("debugafile");
        }
        if (stream_type == 1) {
            debugvfile.open("debugvfile");
        }
    }

    if (mode == 1)
    {
        if ((id < 1) || (id > NUMPATTERNS))
        {
            /* invalid pattern ID specified */
            return -1;
        }

        /* cached pattern entries are stored in a dynamically grown array. */
        /* could use a binary (or avl) tree but number of files should  */
        /* be small and doesn't really justify the effort.              */
        while (count < num_cached_patterns) {
            if (cached_patterns[count].id == id &&
                    cached_patterns[count].filesize == bytes_per_packet) {
                /* found the pattern already filled. just return index */
                return count;
            }
            count++;
        }

        if (!(num_cached_patterns%RTPSTREAM_FILESPERBLOCK)) {
            /* Time to allocate more memory for the next block of files */
            newpatterncachelist = (cached_pattern_t*) realloc(cached_patterns, sizeof(*cached_patterns) * (num_cached_patterns + RTPSTREAM_FILESPERBLOCK));
            if (!newpatterncachelist) {
                /* out of memory */
                return -1;
            }
            cached_patterns = newpatterncachelist;
        }

        cached_patterns[num_cached_patterns].bytes = (char*)malloc(bytes_per_packet);
        if (cached_patterns[num_cached_patterns].bytes == nullptr)
        {
            /* out of memory */
            return -1;
        }

        if (id == 1 || id == RTPPROBE_PATTERN_ID) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN1, bytes_per_packet);
        } else if (id == 2) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN2, bytes_per_packet);
        } else if (id == 3) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN3, bytes_per_packet);
        } else if (id == 4) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN4, bytes_per_packet);
        } else if (id == 5) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN5, bytes_per_packet);
        } else if (id == 6) {
            memset(cached_patterns[num_cached_patterns].bytes, PATTERN6, bytes_per_packet);
        }

        cached_patterns[num_cached_patterns].filesize = bytes_per_packet;
        cached_patterns[num_cached_patterns].id = id;

        return num_cached_patterns++; /* one new cached pattern */
    }
    else
    {
        /* cached file entries are stored in a dynamically grown array. */
        /* could use a binary (or avl) tree but number of files should  */
        /* be small and doesn't really justify the effort.              */
        while (count < num_cached_files) {
            if (!strcmp(cached_files[count].filename, filename)) {
                /* found the file already loaded. just return index */
                return count;
            }
            count++;
        }

        /* Allocate memory and load file: the size of the one opened */
        f = fopen(filename, "rb");
        if (!f) {
            /* could not open file */
            return -1;
        }
        if (fstat(fileno(f), &statbuffer) || statbuffer.st_size <= 0 ||
                (uint64_t)statbuffer.st_size > SIZE_MAX) {
            /* could not get file information, nothing to play, or too big */
            fclose(f);
            return -1;
        }

        filecontents = (char *)malloc(statbuffer.st_size);
        if (!filecontents) {
            fclose(f);
            /* could not alloc mem */
            return -1;
        }
        if (fread(filecontents, 1, statbuffer.st_size, f) != (size_t) statbuffer.st_size) {
            /* could not read file */
            free(filecontents);
            fclose(f);
            return -1;
        }
        fclose(f);

        /* Play the audio of a WAV file, mixed down to one channel, in
         * the memory of the file. SIPp does not resample it. */
        const wav_audio_t audio = rtpstream_wav_audio(filecontents, statbuffer.st_size);
        if ((audio.format == 1 || audio.format == 6 || audio.format == 7) &&
                audio.rate != 8000) {
            WARNING("rtp_stream file %s: %u Hz plays at the rate of the payload type, not resampled",
                    filename, audio.rate);
        }
        memmove(filecontents, filecontents + audio.offset, audio.size);
        const int64_t filesize = rtpstream_wav_mix_down(filecontents, audio, filename);
        if (filesize && filesize < statbuffer.st_size) {
            char *shrunk = (char *)realloc(filecontents, filesize);
            if (shrunk) {
                filecontents = shrunk;
            }
        }

        if (!(num_cached_files%RTPSTREAM_FILESPERBLOCK)) {
            /* Time to allocate more memory for the next block of files */
            newfilecachelist = (cached_file_t*) realloc(cached_files, sizeof(*cached_files) * (num_cached_files + RTPSTREAM_FILESPERBLOCK));
            if (!newfilecachelist) {
                /* out of memory */
                free(filecontents);
                return -1;
            }
            cached_files = newfilecachelist;
        }
        cached_files[num_cached_files].bytes = filecontents;
        strncpy(cached_files[num_cached_files].filename, filename, sizeof(cached_files[num_cached_files].filename) - 1);
        cached_files[num_cached_files].filesize = filesize;
        return num_cached_files++;
    }
}

static int rtpstream_setsocketoptions(int sock)
{
    /* set socket non-blocking */
    int flags = fcntl(sock, F_GETFL, 0);
    if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1) {
        return 0;
    }

    /* set buffer size */
    unsigned int buffsize = rtp_buffsize;

    /* Increase buffer sizes for this sockets */
    if(setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (char*)&buffsize, sizeof(buffsize))) {
        return 0;
    }
    if(setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (char*)&buffsize, sizeof(buffsize))) {
        return 0;
    }

    return 1; /* success */
}

/* code checked */
static int rtpstream_get_localport(int* rtpsocket, int* rtcpsocket)
{
    int port_number = 0;
    int tries;
    struct sockaddr_storage address;
    int max_tries = (min_rtp_port < (max_rtp_port - 2)) ? (max_rtp_port - min_rtp_port) : 1;

    debugprint("rtpstream_get_localport\n");

    /* none, if it fails: the caller keeps them in the call's task */
    *rtpsocket = -1;
    *rtcpsocket = -1;

    if (next_rtp_port == 0) {
        next_rtp_port = min_rtp_port;
    }

    /* the media IP, which may have been a host name */
    memcpy(&address, &media_sockaddr, sizeof(address));

    /* create new UDP listen socket */
    *rtpsocket = socket(media_ip_is_ipv6?PF_INET6:PF_INET, SOCK_DGRAM, 0);
    if (*rtpsocket == -1) {
        WARNING("Could not open socket for RTP streaming: %s", strerror(errno));
        return 0;
    }

    for (tries = 0; tries < max_tries; tries++) {
        /* try a sequence of port numbers until we find one where we can bind    */
        /* should normally be the first port we try, unless we have long-running */
        /* calls or somebody else is nicking ports.                              */
        port_number = next_rtp_port;

        /* skip rtp ports in multiples of 2 (allow for rtp plus rtcp) */
        next_rtp_port += 2;
        if (next_rtp_port > (max_rtp_port - 1)) {
            next_rtp_port = min_rtp_port;
        }

        sockaddr_update_port(&address, port_number);
        if (::bind(*rtpsocket, (sockaddr*)&address,
                   socklen_from_addr(&address)) == 0) {
            break;
        }
    }

    /* Exit here if we didn't get a suitable port for rtp stream */
    if (tries == max_tries) {
        close(*rtpsocket);
        *rtpsocket = -1;
        WARNING("Could not bind port for RTP streaming after %d tries", tries);
        return 0;
    }

    if (!rtpstream_setsocketoptions(*rtpsocket)) {
        close(*rtpsocket);
        *rtpsocket = -1;
        WARNING("Could not set socket options for RTP streaming");
        return 0;
    }

    /* create socket for rtcp - ignore any errors, we only bind so we
     * won't send icmp-port-unreachable when rtcp arrives */
    *rtcpsocket = socket(media_ip_is_ipv6?PF_INET6:PF_INET, SOCK_DGRAM, 0);
    if (*rtcpsocket != -1 && port_number > 0) {
        /* try to bind it to our preferred address */
        sockaddr_update_port(&address, port_number + 1);
        if (::bind(*rtcpsocket, (sockaddr *) (void *)&address,
                   socklen_from_addr(&address)) != 0) {
            /* could not bind the rtcp socket to required port. so we delete it */
            close(*rtcpsocket);
            *rtcpsocket = -1;
        } else if (!rtpstream_setsocketoptions(*rtcpsocket)) {
            close(*rtcpsocket);
            *rtcpsocket = -1;
        }
    }

    return port_number;
}

/* Have the shared port know where a call's audio or video comes from */
static void rtpstream_shared_remote(taskentry_t *taskinfo, bool video)
{
    if (taskinfo->shared[video]) {
        rtpshared_set_remote(taskinfo->shared[video],
                             video ? taskinfo->remote_video_rtp_addr : taskinfo->remote_audio_rtp_addr,
                             taskinfo->remote_ssrcs[video]);
    }
}

/* -rtp_shared_port: put a call's audio or video on the port of all calls' */
static int rtpstream_get_sharedport(rtpstream_callinfo_t *callinfo, bool video)
{
    taskentry_t *taskinfo = rtpstream_task(callinfo);
    int &local_port = video ? callinfo->local_videoport : callinfo->local_audioport;

    if (local_port) {
        return local_port;
    }
    const int port = rtpshared_port(video);
    if (!port || (!taskinfo->parent_thread && !rtpstream_start_task(callinfo))) {
        return 0;
    }
    std::lock_guard lock(taskinfo->mutex);
    taskinfo->shared[video] =
        new RtpSharedStream(taskinfo, video, video ? callinfo->video_ssrc_id : callinfo->audio_ssrc_id);
    (video ? taskinfo->video_rtp_socket : taskinfo->audio_rtp_socket) = rtpshared_socket(video);
    rtpstream_shared_remote(taskinfo, video);
    return local_port = port;
}

void rtpstream_set_remote_ssrcs(rtpstream_callinfo_t *callinfo, const std::vector<uint32_t> &audio,
                                const std::vector<uint32_t> &video)
{
    taskentry_t *taskinfo = rtpstream_task(callinfo);
    std::lock_guard lock(taskinfo->mutex);
    taskinfo->remote_ssrcs[0] = audio;
    taskinfo->remote_ssrcs[1] = video;
    rtpstream_shared_remote(taskinfo, false);
    rtpstream_shared_remote(taskinfo, true);
}

/* code checked */
int rtpstream_get_local_audioport(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_get_local_audioport callinfo=%p", callinfo);

    if (rtp_shared_port) {
        return rtpstream_get_sharedport(callinfo, false);
    }

    int   rtp_socket;
    int   rtcp_socket;

    rtpstream_task(callinfo);

    if (callinfo->local_audioport) {
        /* already a port assigned to this call */
        debugprint(" ==> %d\n", callinfo->local_audioport);
        return callinfo->local_audioport;
    }

    callinfo->local_audioport = rtpstream_get_localport(&rtp_socket, &rtcp_socket);

    debugprint(" ==> %d\n", callinfo->local_audioport);

    /* assign rtp and rtcp sockets to callinfo. must assign rtcp socket first */
    callinfo->taskinfo->audio_rtcp_socket = rtcp_socket;
    callinfo->taskinfo->audio_rtp_socket = rtp_socket;

    /* start playback task if not already started */
    if (!callinfo->taskinfo->parent_thread) {
        if (!rtpstream_start_task(callinfo)) {
            /* error starting playback task */
            return 0;
        }
    }

    /* make sure the new socket gets bound to destination address (if any) */
    callinfo->taskinfo->flags |= TI_RECONNECTSOCKET;

    return callinfo->local_audioport;
}

/* code checked */
int rtpstream_get_local_videoport(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_get_local_videoport callinfo=%p", callinfo);

    if (rtp_shared_port) {
        return rtpstream_get_sharedport(callinfo, true);
    }

    int   rtp_socket;
    int   rtcp_socket;

    rtpstream_task(callinfo);

    if (callinfo->local_videoport) {
        /* already a port assigned to this call */
        debugprint(" ==> %d\n", callinfo->local_videoport);
        return callinfo->local_videoport;
    }

    callinfo->local_videoport = rtpstream_get_localport(&rtp_socket, &rtcp_socket);

    debugprint(" ==> %d\n", callinfo->local_videoport);

    /* assign rtp and rtcp sockets to callinfo. must assign rtcp socket first */
    callinfo->taskinfo->video_rtcp_socket = rtcp_socket;
    callinfo->taskinfo->video_rtp_socket = rtp_socket;

    /* start playback task if not already started */
    if (!callinfo->taskinfo->parent_thread) {
        if (!rtpstream_start_task(callinfo)) {
            /* error starting playback task */
            return 0;
        }
    }

    /* make sure the new socket gets bound to destination address (if any) */
    callinfo->taskinfo->flags |= TI_RECONNECTSOCKET;

    return callinfo->local_videoport;
}

/* The address of ip_addr in the media IP version, false if it is not one
 * or it is all zeros */
static bool rtpstream_remote_ip(const char* ip_addr, struct sockaddr_storage* address)
{
    unsigned char *ip;
    unsigned size;

    memset(address, 0, sizeof(*address));
    if (media_ip_is_ipv6) {
        address->ss_family = AF_INET6;
        ip = (unsigned char*) &((_RCAST(struct sockaddr_in6 *, address))->sin6_addr);
        size = sizeof(struct in6_addr);
    } else {
        address->ss_family = AF_INET;
        ip = (unsigned char*) &((_RCAST(struct sockaddr_in *, address))->sin_addr);
        size = sizeof(struct in_addr);
    }
    if (inet_pton(address->ss_family, ip_addr, ip) != 1) {
        return false;
    }
    for (unsigned count = 0; count < size; count++) {
        if (ip[count]) {
            return true;
        }
    }
    return false;
}

/* code checked */
void rtpstream_set_remote(rtpstream_callinfo_t* callinfo, const char* audio_ip, int audio_port,
                          const char* video_ip, int video_port)
{
    struct sockaddr_storage   audio_address;
    struct sockaddr_storage   video_address;
    taskentry_t               *taskinfo;

    debugprint("rtpstream_set_remote callinfo=%p, audio %s %d video %s %d\n",
               callinfo, audio_ip, audio_port, video_ip, video_port);

    taskinfo = callinfo->taskinfo;

    if (taskinfo) {
        taskinfo->flags |= TI_NULLIP;  /// TODO: this (may) cause a gap in playback, if playback thread gets to exec while this is set and before new IP is checked.
    } else {
        callinfo->pending_null_ip = true;
    }

    /* a stream without an IP is not sent */
    if (!rtpstream_remote_ip(audio_ip, &audio_address)) {
        audio_port = 0;
    }
    if (!rtpstream_remote_ip(video_ip, &video_address)) {
        video_port = 0;
    }
    if (!audio_port && !video_port) {
        return;
    }

    if (!taskinfo) {
        /* for the task, when there is one */
        callinfo->pending_remote = true;
        callinfo->pending_null_ip = false;
        callinfo->pending_audio_address = audio_address;
        callinfo->pending_audio_port = audio_port;
        callinfo->pending_video_address = video_address;
        callinfo->pending_video_port = video_port;
        return;
    }

    rtpstream_set_remote_address(callinfo, taskinfo, audio_address, audio_port,
                                 video_address, video_port);
}

/* Set the remote media of a call's task, of the IPs of the addresses */
static void rtpstream_set_remote_address(rtpstream_callinfo_t* callinfo, taskentry_t* taskinfo,
                                         struct sockaddr_storage audio_address, int audio_port,
                                         struct sockaddr_storage video_address, int video_port)
{
    /* enter critical section to lock address updates */
    /* may want to leave this out -- low chance of race condition */
    std::lock_guard lock(taskinfo->mutex);

    /* clear out existing addresses  */
    memset(&(taskinfo->remote_audio_rtp_addr), 0, sizeof(taskinfo->remote_audio_rtp_addr));
    memset(&(taskinfo->remote_audio_rtcp_addr), 0, sizeof(taskinfo->remote_audio_rtcp_addr));
    memset(&(taskinfo->remote_video_rtp_addr), 0, sizeof(taskinfo->remote_video_rtp_addr));
    memset(&(taskinfo->remote_video_rtcp_addr), 0, sizeof(taskinfo->remote_video_rtcp_addr));

    /* Audio */
    if (audio_port) {
        // store remote audio port for later reference
        callinfo->remote_audioport = audio_port;
        sockaddr_update_port(&audio_address, audio_port);
        memcpy(&(taskinfo->remote_audio_rtp_addr), &audio_address, sizeof(audio_address));

        sockaddr_update_port(&audio_address, audio_port + 1);
        memcpy(&(taskinfo->remote_audio_rtcp_addr), &audio_address, sizeof(audio_address));

        taskinfo->flags &= ~TI_NULL_AUDIOIP;
    }

    /* Video */
    if (video_port) {
        // store remote video port for later reference
        callinfo->remote_videoport = video_port;
        sockaddr_update_port(&video_address, video_port);
        memcpy(&(taskinfo->remote_video_rtp_addr), &video_address, sizeof(video_address));

        sockaddr_update_port(&video_address, video_port + 1);
        memcpy(&(taskinfo->remote_video_rtcp_addr), &video_address, sizeof(video_address));

        taskinfo->flags &= ~TI_NULL_VIDEOIP;
    }

    rtpstream_shared_remote(taskinfo, false);
    rtpstream_shared_remote(taskinfo, true);
    taskinfo->flags |= TI_RECONNECTSOCKET;

    /* may want to start a playback (listen) task here if no task running? */
    /* only makes sense if we decide to send 0-filled packets on idle */
}

int rtpstream_set_srtp_audio_local(rtpstream_callinfo_t* callinfo, SrtpInfoParams &p)
{
    if (srtpcheck_debug) {
        debuglsrtpafile.open();
    }

    debuglsrtpafile.printCrypto(p);

    return 0;
}

int rtpstream_set_srtp_audio_remote(rtpstream_callinfo_t* callinfo, SrtpInfoParams &p)
{
    if (srtpcheck_debug) {
        debugrsrtpafile.open();
    }

    debugrsrtpafile.printCrypto(p);

    return 0;
}

int rtpstream_set_srtp_video_local(rtpstream_callinfo_t* callinfo, SrtpInfoParams &p)
{
    if (srtpcheck_debug) {
        debuglsrtpvfile.open();
    }

    debuglsrtpvfile.printCrypto(p);

    return 0;
}

int rtpstream_set_srtp_video_remote(rtpstream_callinfo_t* callinfo, SrtpInfoParams &p)
{
    if (srtpcheck_debug) {
        debugrsrtpvfile.open();
    }

    debugrsrtpvfile.printCrypto(p);

    return 0;
}

/* Hand the call's UAC SRTP contexts to its playback thread together
 * with the play flag, under the task's mutex that the caller holds and
 * has set the new play under, so that the thread cannot play with the
 * old contexts or take half a play. */
static void rtpstream_play_srtp(taskentry_t* taskinfo, bool video, int flag,
                                const JLSRTP& txUAC, const JLSRTP& rxUAC)
{
    rtpsrtp_t*& srtp = video ? taskinfo->video_srtp : taskinfo->audio_srtp;
    if (srtp || txUAC.getCryptoTag() != 0 || rxUAC.getCryptoTag() != 0) {
        if (!srtp) {
            srtp = new rtpsrtp_t;
        }
        srtp->tx = txUAC;
        srtp->rx = rxUAC;
    }
    taskinfo->flags |= flag;
}

/* code checked */
void rtpstream_play(rtpstream_callinfo_t* callinfo, rtpstream_actinfo_t* actioninfo, const JLSRTP& txUACAudio, const JLSRTP& rxUACAudio)
{
    debugprint("rtpstream_play callinfo=%p filename %s pattern_id %d loop %d bytes %d payload %d ptime %d tick %d\n",
        callinfo,
        actioninfo->filename,
        actioninfo->pattern_id,
        actioninfo->loop_count,
        actioninfo->bytes_per_packet,
        actioninfo->payload_type,
        actioninfo->ms_per_packet,
        actioninfo->ticks_per_packet);

    int           file_index = rtpstream_cache_file(actioninfo->filename,
                                                    0 /* FILE MODE */,
                                                    actioninfo->pattern_id,
                                                    actioninfo->bytes_per_packet,
                                                    0 /* AUDIO */);
    taskentry_t   *taskinfo = rtpstream_task(callinfo);

    if (file_index < 0) {
        return; /* cannot find file to play */
    }


    /* make sure we have an open socket from which to play the audio file */
    rtpstream_get_local_audioport(callinfo);

    char *file_bytes = cached_files[file_index].bytes;
    int64_t file_size = cached_files[file_index].filesize;
    if (!file_size) {
        /* a WAV file of no audio: nothing to play, which looped forever */
        return;
    }

    /* save file parameter in taskinfo structure */
    {
        std::lock_guard lock(taskinfo->mutex);
        taskinfo->new_audio_pattern_id = actioninfo->pattern_id;
        taskinfo->new_audio_loop_count = actioninfo->loop_count;
        taskinfo->new_audio_bytes_per_packet = actioninfo->bytes_per_packet;
        taskinfo->new_audio_file_size = file_size;
        taskinfo->new_audio_file_bytes = file_bytes;
        taskinfo->new_audio_ms_per_packet = actioninfo->ms_per_packet;
        taskinfo->new_audio_timeticks_per_packet = actioninfo->ticks_per_packet;
        taskinfo->new_audio_payload_type = actioninfo->payload_type;

        /* set flag that we have a new file to play */
        rtpstream_play_srtp(taskinfo, false, TI_PLAYFILE, txUACAudio, rxUACAudio);
    }
    rtpstream_wake(taskinfo->parent_thread);
}

/* code checked */
void rtpstream_pause(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_pause callinfo=%p\n", callinfo);

    rtpstream_task(callinfo)->flags |= TI_PAUSERTP;
}

/* code checked */
void rtpstream_resume(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_resume callinfo=%p\n", callinfo);

    taskentry_t *taskinfo = rtpstream_task(callinfo);
    taskinfo->flags &= ~TI_PAUSERTP;
    /* at once, not after the thread's sleep */
    rtpstream_wake(taskinfo->parent_thread);
}

/* The millisecond that a play of a stream ends in, from the packets it
 * has left: 0 when it has none, ULONG_MAX when the end is not known. The
 * next packet is due in the millisecond next_ms, and the last one goes by
 * the millisecond after its own. */
static unsigned long rtpstream_stream_end(bool paused, int loop_count, int64_t bytes_left,
                                          int64_t num_bytes, int bytes_per_packet,
                                          unsigned long next_ms, int ms_per_packet)
{
    if (!loop_count) {
        return 0;
    }
    if (paused || loop_count < 0 || bytes_per_packet <= 0) {
        return ULONG_MAX;
    }
    unsigned long long bytes = bytes_left + (unsigned long long)(loop_count - 1) * num_bytes;
    unsigned long long packets = (bytes + bytes_per_packet - 1) / bytes_per_packet;
    return next_ms + (packets ? packets - 1 : 0) * ms_per_packet + 1;
}

unsigned long rtpstream_play_end(rtpstream_callinfo_t* callinfo)
{
    taskentry_t *taskinfo = callinfo->taskinfo;
    unsigned long audio_end, video_end;

    if (!taskinfo) {
        return 0;
    }

    /* A play the playback thread has not taken yet is in the flags, and
     * starts now, stamped from the last multiple of its packet time; one it
     * plays has loops left (-1: endless). */
    {
        std::lock_guard lock(taskinfo->mutex);
        int flags = taskinfo->flags;
        if (flags & (TI_PLAYAPATTERN | TI_PLAYVPATTERN)) {
            audio_end = ULONG_MAX;
        } else if (flags & TI_PLAYFILE) {
            audio_end = rtpstream_stream_end(
                flags & (TI_NULL_AUDIOIP | TI_PAUSERTP), taskinfo->new_audio_loop_count, taskinfo->new_audio_file_size,
                taskinfo->new_audio_file_size, taskinfo->new_audio_bytes_per_packet,
                rtpstream_grid_ms(rtpstream_thread_ms(taskinfo->parent_thread), taskinfo->new_audio_ms_per_packet),
                taskinfo->new_audio_ms_per_packet);
        } else {
            audio_end = rtpstream_stream_end(
                flags & (TI_NULL_AUDIOIP | TI_PAUSERTP | TI_PAUSERTPAPATTERN), taskinfo->audio_loop_count,
                taskinfo->audio_file_bytes_left, taskinfo->audio_file_num_bytes, taskinfo->audio_bytes_per_packet,
                taskinfo->audio_timeticks_per_ms ? taskinfo->last_audio_timestamp / taskinfo->audio_timeticks_per_ms
                                                 : 0,
                taskinfo->audio_ms_per_packet);
        }
        video_end = rtpstream_stream_end(
            flags & (TI_NULL_VIDEOIP | TI_PAUSERTP | TI_PAUSERTPVPATTERN), taskinfo->video_loop_count,
            taskinfo->video_file_bytes_left, taskinfo->video_file_num_bytes, taskinfo->video_bytes_per_packet,
            taskinfo->video_timeticks_per_ms ? taskinfo->last_video_timestamp / taskinfo->video_timeticks_per_ms : 0,
            taskinfo->video_ms_per_packet);
    }
    /* in the thread's time, as the run's */
    unsigned long end = std::max(audio_end, video_end);
    unsigned long shift_ms = taskinfo->parent_thread ? taskinfo->parent_thread->shift_ms : 0;
    return end && end != ULONG_MAX ? std::max(end - shift_ms, 1UL) : end;
}

void rtpstream_playapattern(rtpstream_callinfo_t* callinfo, rtpstream_actinfo_t* actioninfo, const JLSRTP& txUACAudio, const JLSRTP& rxUACAudio)
{
    debugprint("rtpstream_playapattern callinfo=%p filename %s pattern_id %d loop %d bytes %d payload %d ptime %d tick %d\n",
            callinfo,
            actioninfo->filename,
            actioninfo->pattern_id,
            actioninfo->loop_count,
            actioninfo->bytes_per_packet,
            actioninfo->payload_type,
            actioninfo->ms_per_packet,
            actioninfo->ticks_per_packet);

    int           file_index = rtpstream_cache_file(actioninfo->filename,
                                                    1 /* PATTERN MODE */,
                                                    actioninfo->pattern_id,
                                                    actioninfo->bytes_per_packet,
                                                    0 /* AUDIO */);
    taskentry_t   *taskinfo = rtpstream_task(callinfo);

    if (file_index < 0)
    {
        return; /* ERROR encountered */
    }


    /* make sure we have an open socket from which to play the audio file */
    rtpstream_get_local_audioport(callinfo);

    /* save file parameter in taskinfo structure */
    {
        std::lock_guard lock(taskinfo->mutex);
        taskinfo->new_audio_pattern_id = actioninfo->pattern_id;
        taskinfo->new_audio_payload_type = actioninfo->payload_type;
        taskinfo->new_audio_loop_count = actioninfo->loop_count;

        taskinfo->new_audio_file_size = cached_patterns[file_index].filesize;
        taskinfo->new_audio_file_bytes = cached_patterns[file_index].bytes;

        taskinfo->new_audio_ms_per_packet = actioninfo->ms_per_packet;
        taskinfo->new_audio_bytes_per_packet = actioninfo->bytes_per_packet;
        taskinfo->new_audio_timeticks_per_packet = actioninfo->ticks_per_packet;
        taskinfo->audio_comparison_errors = 0;

        /* set flag that we have a new file to play */
        rtpstream_play_srtp(taskinfo, false, TI_PLAYAPATTERN, txUACAudio, rxUACAudio);
    }
    rtpstream_wake(taskinfo->parent_thread);
}

void rtpstream_pauseapattern(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_pauseapattern callinfo=%p\n", callinfo);

    rtpstream_task(callinfo)->flags |= TI_PAUSERTPAPATTERN;
}

void rtpstream_resumeapattern(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_resumeapattern callinfo=%p\n", callinfo);

    taskentry_t *taskinfo = rtpstream_task(callinfo);
    taskinfo->flags &= ~TI_PAUSERTPAPATTERN;
    /* at once, not after the thread's sleep */
    rtpstream_wake(taskinfo->parent_thread);
}

void rtpstream_playvpattern(rtpstream_callinfo_t* callinfo, rtpstream_actinfo_t* actioninfo, const JLSRTP& txUACVideo, const JLSRTP& rxUACVideo)
{
    debugprint("rtpstream_playvpattern callinfo=%p filename %s pattern_id %d loop %d bytes %d payload %d ptime %d tick %d\n",
            callinfo,
            actioninfo->filename,
            actioninfo->pattern_id,
            actioninfo->loop_count,
            actioninfo->bytes_per_packet,
            actioninfo->payload_type,
            actioninfo->ms_per_packet,
            actioninfo->ticks_per_packet);

    int           file_index = rtpstream_cache_file(actioninfo->filename,
                                                    1 /* PATTERN MODE */,
                                                    actioninfo->pattern_id,
                                                    actioninfo->bytes_per_packet,
                                                    1 /* VIDEO */);
    taskentry_t   *taskinfo = rtpstream_task(callinfo);

    if (file_index < 0)
    {
        return; /* ERROR encountered */
    }


    /* make sure we have an open socket from which to play the video file */
    rtpstream_get_local_videoport(callinfo);

    /* save file parameter in taskinfo structure */
    {
        std::lock_guard lock(taskinfo->mutex);
        taskinfo->new_video_pattern_id = actioninfo->pattern_id;
        taskinfo->new_video_payload_type = actioninfo->payload_type;
        taskinfo->new_video_loop_count = actioninfo->loop_count;

        taskinfo->new_video_file_size = cached_patterns[file_index].filesize;
        taskinfo->new_video_file_bytes = cached_patterns[file_index].bytes;

        taskinfo->new_video_ms_per_packet = actioninfo->ms_per_packet;
        taskinfo->new_video_bytes_per_packet = actioninfo->bytes_per_packet;
        taskinfo->new_video_timeticks_per_packet = actioninfo->ticks_per_packet;
        taskinfo->video_comparison_errors = 0;

        /* set flag that we have a new file to play */
        rtpstream_play_srtp(taskinfo, true, TI_PLAYVPATTERN, txUACVideo, rxUACVideo);
    }
    rtpstream_wake(taskinfo->parent_thread);
}

void rtpstream_pausevpattern(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_pausevpattern callinfo=%p\n", callinfo);

    rtpstream_task(callinfo)->flags |= TI_PAUSERTPVPATTERN;
}

void rtpstream_resumevpattern(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_resumevpattern callinfo=%p\n", callinfo);

    taskentry_t *taskinfo = rtpstream_task(callinfo);
    taskinfo->flags &= ~TI_PAUSERTPVPATTERN;
    /* at once, not after the thread's sleep */
    rtpstream_wake(taskinfo->parent_thread);
}

#ifdef PCAPPLAY
int rtpstream_play_pcap(rtpstream_callinfo_t* callinfo, rtpstream_pcap_t stream, const play_args_t* play)
{
    debugprint("rtpstream_play_pcap callinfo=%p stream=%d\n", callinfo, stream);

    taskentry_t *taskinfo = rtpstream_task(callinfo);

    if (!taskinfo->parent_thread && !rtpstream_start_task(callinfo))
    {
        return 0;
    }

    /* The plays of a thread are all from the media IP: one raw socket
     * for all. The main thread opens it, to exit if it cannot: the
     * playback thread would stop with the call's mutex locked. */
    threaddata_t *threaddata = taskinfo->parent_thread;
    if (threaddata->pcap_socket == -1)
    {
        threaddata->pcap_socket = send_packets_socket(&play->from);
    }

    {
        std::lock_guard lock(taskinfo->mutex);
        if (!taskinfo->pcap_plays) {
            taskinfo->pcap_plays = new play_args_t[RTPSTREAM_PCAP_STREAMS]();
        }
        play_args_t &current = taskinfo->pcap_plays[stream];
        send_packets_end(&current);
        /* a switch to T.38 often keeps the remote port: an image play ends
         * the audio one, and the other way round, not to mix RTP and UDPTL */
        if (stream == RTPSTREAM_PCAP_AUDIO || stream == RTPSTREAM_PCAP_IMAGE) {
            send_packets_end(
                &taskinfo->pcap_plays[stream == RTPSTREAM_PCAP_AUDIO ? RTPSTREAM_PCAP_IMAGE : RTPSTREAM_PCAP_AUDIO]);
        }
        current = *play;
        current.next = nullptr;
    }

    rtpstream_wake(threaddata);

    return 1;
}

void rtpstream_update_pcap(rtpstream_callinfo_t* callinfo, rtpstream_pcap_t stream, const play_args_t* play)
{
    taskentry_t *taskinfo = callinfo->taskinfo;

    if (!taskinfo)
    {
        return;
    }

    std::lock_guard lock(taskinfo->mutex);
    if (taskinfo->pcap_plays && taskinfo->pcap_plays[stream].pcap)
    {
        play_args_t& current = taskinfo->pcap_plays[stream];
        current.to = play->to;
        current.from = play->from;
    }
}
#endif

/* The copy of a call's SRTP context that its echo uses: none for plain
 * RTP, which the echo only passes on */
static void rtpecho_context(std::unique_ptr<SrtpStream> &context, const JLSRTP &from)
{
    if (from.getCryptoTag() == 0) {
        context.reset();
        return;
    }
    if (!context) {
        context.reset(new SrtpStream());
    }
    *context = from;
}

/* Start or update the echo of a call's audio or video, which the call's
 * playback thread does, with the call's UAS SRTP contexts. */
static void rtpstream_rtpecho_set(taskentry_t *taskinfo, bool video, bool start, const JLSRTP &rxUAS,
                                  const JLSRTP &txUAS, const char *call_id)
{
    {
        std::lock_guard lock(taskinfo->mutex);
        /* -trace_probe_tags: the call it echoes, for its row; an update
         * keeps the counts of the running echo */
        rtpprobe_echo_t *&record = taskinfo->echo_probe[video];
        if (dumpProbeTags && call_id && (!record || record->call_id != call_id)) {
            delete record;
            record = new rtpprobe_echo_t(taskinfo->call_number, call_id);
        }
        rtpecho_t *&echo = video ? taskinfo->video_echo : taskinfo->audio_echo;
        if (!echo) {
            echo = new rtpecho_t;
        }
        rtpecho_context(echo->rx, rxUAS);
        rtpecho_context(echo->tx, txUAS);
        if (start) {
            echo->error = false;
            (video ? taskinfo->video_srtp_echo_active : taskinfo->audio_srtp_echo_active) = 1;
        }
    }

    /* to watch the socket from the first packet */
    if (start) {
        rtpstream_wake(taskinfo->parent_thread);
    }
}

/* Stop the echo of a call's audio or video: -1 if it failed to receive. */
static int rtpstream_rtpecho_stop(taskentry_t* taskinfo, bool video)
{
    int rc = 0;

    std::lock_guard lock(taskinfo->mutex);
    rtpecho_t* echo = video ? taskinfo->video_echo : taskinfo->audio_echo;
    (video ? taskinfo->video_srtp_echo_active : taskinfo->audio_srtp_echo_active) = 0;
    if (echo && echo->error) {
        rc = -1;
    }

    return rc;
}

int rtpstream_rtpecho_startaudio(rtpstream_callinfo_t* callinfo, const JLSRTP& rxUASAudio, const JLSRTP& txUASAudio)
{
    debugprint("rtpstream_rtpecho_startaudio callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    if (srtpcheck_debug) {
        debugrefileaudio.open();
    }

    debugrefileaudio.printf("rtpstream_rtpecho_startaudio reached...\n");

    rtpstream_rtpecho_set(taskinfo, false, true, rxUASAudio, txUASAudio, callinfo->call_id);

    return 0;
}

int rtpstream_rtpecho_updateaudio(rtpstream_callinfo_t* callinfo, const JLSRTP& rxUASAudio, const JLSRTP& txUASAudio)
{
    debugprint("rtpstream_rtpecho_updateaudio callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    debugrefileaudio.printf("rtpstream_rtpecho_updateaudio reached...\n");

    rtpstream_rtpecho_set(taskinfo, false, false, rxUASAudio, txUASAudio, callinfo->call_id);

    return 0;
}

int rtpstream_rtpecho_stopaudio(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_rtpecho_stopaudio callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    debugrefileaudio.printf("rtpstream_rtpecho_stopaudio reached...\n");

    return rtpstream_rtpecho_stop(taskinfo, false);
}

int rtpstream_rtpecho_startvideo(rtpstream_callinfo_t* callinfo, const JLSRTP& rxUASVideo, const JLSRTP& txUASVideo)
{
    debugprint("rtpstream_rtpecho_startvideo callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    if (srtpcheck_debug) {
        debugrefilevideo.open();
    }

    debugrefilevideo.printf("rtpstream_rtpecho_startvideo reached...\n");

    rtpstream_rtpecho_set(taskinfo, true, true, rxUASVideo, txUASVideo, callinfo->call_id);

    return 0;
}

int rtpstream_rtpecho_updatevideo(rtpstream_callinfo_t* callinfo, const JLSRTP& rxUASVideo, const JLSRTP& txUASVideo)
{
    debugprint("rtpstream_rtpecho_updatevideo callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    debugrefilevideo.printf("rtpstream_rtpecho_updatevideo reached...\n");

    rtpstream_rtpecho_set(taskinfo, true, false, rxUASVideo, txUASVideo, callinfo->call_id);

    return 0;
}

int rtpstream_rtpecho_stopvideo(rtpstream_callinfo_t* callinfo)
{
    debugprint("rtpstream_rtpecho_stopvideo callinfo=%p\n", callinfo);

    taskentry_t   *taskinfo = rtpstream_task(callinfo);


    debugrefilevideo.printf("rtpstream_rtpecho_stopvideo reached...\n");

    return rtpstream_rtpecho_stop(taskinfo, true);
}

rtpstream_received_t rtpstream_received(rtpstream_callinfo_t* callinfo, bool video)
{
    if (!callinfo->taskinfo) {
        return {};
    }
    std::lock_guard lock(callinfo->taskinfo->mutex);
    return callinfo->taskinfo->received[video];
}

/* code checked */
int rtpstream_shutdown()
{
    /* before the threads it tells of what came */
    rtpshared_shutdown();

    int            count = 0;
    void*          rtpresult;
    int            total_rtpresults;

    rtpresult = nullptr;
    total_rtpresults = 0;

    debugprint("rtpstream_shutdown\n");

    /* every playback thread is in one of the lists */
    std::vector<threaddata_t*> threads(ready_threads, ready_threads + num_ready_threads);
    threads.insert(threads.end(), busy_threads, busy_threads + num_busy_threads);
    free(ready_threads);
    ready_threads = nullptr;
    num_ready_threads = ready_threads_max = 0;
    free(busy_threads);
    busy_threads = nullptr;
    num_busy_threads = busy_threads_max = 0;

    /* signal all playback threads that they should exit, now */
    for (threaddata_t* threaddata : threads) {
        threaddata->exit_flag.store(true, std::memory_order_release);
        rtpstream_wake(threaddata);
    }

    /* wait for them all: none may access the file buffers after they are
     * freed, or be left to exit without being joined */
    for (threaddata_t* threaddata : threads)
    {
        debugafile.printHex("EXISTING THREADID: ", "", 0, getThreadId(threaddata->id), 0);
        debugvfile.printHex("EXISTING THREADID: ", "", 0, getThreadId(threaddata->id), 0);
        if (pthread_join(threaddata->id, &rtpresult))
        {
            // error joining thread
            debugafile.printHex("ERROR RETURNED BY PTHREAD_JOIN!", "", 0, 0, 0);
            debugvfile.printHex("ERROR RETURNED BY PTHREAD_JOIN!", "", 0, 0, 0);
            return -2;
        }
        delete threaddata;

        total_rtpresults |= (int)(long long)rtpresult;
        debugafile.printHex("JOINED THREAD: ", "", 0, (long long)rtpresult, total_rtpresults);
        debugvfile.printHex("JOINED THREAD: ", "", 0, (long long)rtpresult, total_rtpresults);
    }

    /* now free cached file bytes and structure */
    if (cached_files)
    {
        for (count = 0; count < num_cached_files; count++) {
            free(cached_files[count].bytes);
        }
        free(cached_files);
        cached_files = nullptr;
    }

    /* now free cached patterns bytes and structure */
    if (cached_patterns)
    {
        for (count = 0; count < num_cached_patterns; count++) {
            free(cached_patterns[count].bytes);
        }
        free(cached_patterns);
        cached_patterns = nullptr;
    }

    debugvfile.close();
    debugafile.close();
    debuglsrtpafile.close();
    debugrsrtpafile.close();
    debuglsrtpvfile.close();
    debugrsrtpvfile.close();
    debugrefileaudio.close();
    debugrefilevideo.close();

    return total_rtpresults;
}

#ifdef GTEST
#include "gtest/gtest.h"

TEST(RtpstreamCacheFile, PatternOncePerParameters) {
    char name[] = "apattern";
    int index = rtpstream_cache_file(name, 1, 1, 160, 0);
    ASSERT_GE(index, 0);
    int patterns = num_cached_patterns;
    for (int i = 0; i < 100; i++) {
        EXPECT_EQ(index, rtpstream_cache_file(name, 1, 1, 160, 0));
    }
    EXPECT_EQ(patterns, num_cached_patterns);
    EXPECT_NE(index, rtpstream_cache_file(name, 1, 2, 160, 0));
    EXPECT_NE(index, rtpstream_cache_file(name, 1, 1, 20, 0));
    EXPECT_EQ(patterns + 2, num_cached_patterns);
}

TEST(RtpstreamCacheFile, FileAndPattern) {
    char name[] = "/tmp/sipp_rtpstream_XXXXXX";
    int fd = mkstemp(name);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(3, write(fd, "abc", 3));
    close(fd);
    char pattern[] = "apattern";
    int file = rtpstream_cache_file(name, 0, 0, 160, 0);
    int apattern = rtpstream_cache_file(pattern, 1, 3, 160, 0);
    int vpattern = rtpstream_cache_file(pattern, 1, 4, 1280, 1);
    unlink(name);
    ASSERT_GE(file, 0);
    ASSERT_GE(apattern, 0);
    ASSERT_GE(vpattern, 0);
    EXPECT_EQ(file, rtpstream_cache_file(name, 0, 0, 160, 0));
    EXPECT_EQ(3, cached_files[file].filesize);
    EXPECT_EQ(0, memcmp(cached_files[file].bytes, "abc", 3));
    EXPECT_EQ(160, cached_patterns[apattern].filesize);
    EXPECT_EQ((char)PATTERN3, cached_patterns[apattern].bytes[159]);
    EXPECT_EQ(1280, cached_patterns[vpattern].filesize);
    EXPECT_EQ((char)PATTERN4, cached_patterns[vpattern].bytes[1279]);
}

static std::string wav_le16(unsigned v)
{
    return std::string{(char)v, (char)(v >> 8)};
}

static std::string wav_le32(uint32_t v)
{
    return wav_le16(v & 0xFFFF) + wav_le16(v >> 16);
}

/* A RIFF chunk: its id, its size, its body and a pad byte to even size */
static std::string wav_chunk(const char* id, const std::string& body, uint32_t size)
{
    return id + wav_le32(size) + body + (body.size() & 1 ? std::string(1, '\0') : "");
}

static std::string wav_chunk(const char* id, const std::string& body)
{
    return wav_chunk(id, body, body.size());
}

static std::string wav_fmt(unsigned format, unsigned channels, unsigned bits, uint32_t rate = 8000)
{
    unsigned block_align = channels * bits / 8;
    return wav_chunk("fmt ", wav_le16(format) + wav_le16(channels) + wav_le32(rate) +
                     wav_le32(rate * block_align) + wav_le16(block_align) + wav_le16(bits));
}

static std::string wav_file(const std::string& chunks)
{
    return "RIFF" + wav_le32(4 + chunks.size()) + "WAVE" + chunks;
}

static std::string wav_audio_of(const std::string& file)
{
    wav_audio_t audio = rtpstream_wav_audio(file.data(), file.size());
    return file.substr(audio.offset, audio.size);
}

/* The bytes that rtp_stream caches of a file of the given bytes */
static std::string wav_cached(const std::string& file)
{
    char name[] = "/tmp/sipp_rtpstream_XXXXXX";
    int fd = mkstemp(name);
    EXPECT_GE(fd, 0);
    EXPECT_EQ((ssize_t)file.size(), write(fd, file.data(), file.size()));
    close(fd);
    int index = rtpstream_cache_file(name, 0, 0, 160, 0);
    unlink(name);
    if (index < 0) {
        ADD_FAILURE() << "not cached";
        return "";
    }
    return std::string(cached_files[index].bytes, cached_files[index].filesize);
}

TEST(RtpstreamWav, MonoPcm) {
    std::string audio(100, 'a');
    std::string file = wav_file(wav_fmt(1, 1, 8) + wav_chunk("data", audio));
    wav_audio_t wav = rtpstream_wav_audio(file.data(), file.size());
    EXPECT_EQ(44, wav.offset);
    EXPECT_EQ(100, wav.size);
    EXPECT_EQ(1u, wav.format);
    EXPECT_EQ(1u, wav.channels);
    EXPECT_EQ(8000u, wav.rate);
    EXPECT_EQ(8u, wav.bits);
    EXPECT_EQ(audio, wav_cached(file));
}

TEST(RtpstreamWav, DataSize) {
    std::string audio(100, 'a');
    /* the declared size plays, not a chunk after it */
    EXPECT_EQ(audio, wav_audio_of(wav_file(wav_fmt(7, 1, 8) + wav_chunk("data", audio) +
                                           wav_chunk("LIST", "INFOjunk"))));
    /* of a data chunk past the end of the file, what there is */
    EXPECT_EQ(audio, wav_audio_of(wav_file(wav_fmt(7, 1, 8) + wav_chunk("data", audio, 1000))));
    EXPECT_EQ(audio, wav_audio_of(wav_file(wav_fmt(7, 1, 8) + wav_chunk("data", audio, 0xFFFFFFFF))));
    EXPECT_EQ("", wav_audio_of(wav_file(wav_fmt(7, 1, 8) + wav_chunk("data", ""))));
}

TEST(RtpstreamWav, OddChunkPadding) {
    std::string audio(100, 'a');
    std::string file = wav_file(wav_chunk("LIST", "odd") + wav_fmt(6, 1, 8) + wav_chunk("data", audio));
    wav_audio_t wav = rtpstream_wav_audio(file.data(), file.size());
    EXPECT_EQ(56, wav.offset);
    EXPECT_EQ(6u, wav.format);
    EXPECT_EQ(audio, wav_audio_of(file));
}

TEST(RtpstreamWav, ChunkPastTheEnd) {
    /* 8 + 0xFFFFFFF8 wraps to 0 in 32 bits: this looped forever */
    std::string file = wav_file(wav_fmt(1, 2, 16) + "JUNK" + wav_le32(0xFFFFFFF8) +
                                wav_chunk("data", std::string(100, 'a')));
    wav_audio_t wav = rtpstream_wav_audio(file.data(), file.size());
    EXPECT_EQ(0, wav.offset);
    EXPECT_EQ((int64_t)file.size(), wav.size);
    EXPECT_EQ(1u, wav.channels);
    EXPECT_EQ(file, wav_cached(file));
}

TEST(RtpstreamWav, NoFmt) {
    std::string audio(100, 'a');
    /* of no fmt chunk, or one too short, the data plays as it is */
    EXPECT_EQ(audio, wav_audio_of(wav_file(wav_chunk("data", audio))));
    EXPECT_EQ(audio, wav_cached(wav_file(wav_chunk("data", audio))));
    std::string file = wav_file(wav_chunk("fmt ", wav_le16(1) + wav_le16(2)) + wav_chunk("data", audio));
    wav_audio_t wav = rtpstream_wav_audio(file.data(), file.size());
    EXPECT_EQ(1u, wav.channels);
    EXPECT_EQ(0u, wav.rate);
    EXPECT_EQ(audio, wav_cached(file));
}

TEST(RtpstreamWav, NotWav) {
    std::string raw(100, 'a');
    EXPECT_EQ(raw, wav_audio_of(raw));
    EXPECT_EQ(raw, wav_cached(raw));
    /* a RIFF header too short to be of a WAV file */
    std::string riff = wav_file(wav_chunk("data", "abc"));
    EXPECT_EQ(riff, wav_audio_of(riff));
    /* a WAV file of no data chunk: past its last chunk */
    EXPECT_EQ("", wav_audio_of(wav_file(wav_fmt(1, 1, 16) + wav_chunk("LIST", "INFOjunk"))));
}

TEST(RtpstreamWav, MixDown16) {
    std::string audio = wav_le16(1000) + wav_le16(3000) +
                        wav_le16(-1000) + wav_le16(-3001) +
                        wav_le16(32767) + wav_le16(32767) +
                        wav_le16(-32768) + wav_le16(-32768) + "x";
    std::string mix = wav_le16(2000) + wav_le16(-2000) + wav_le16(32767) + wav_le16(-32768);
    EXPECT_EQ(mix, wav_cached(wav_file(wav_chunk("LIST", "odd") + wav_fmt(1, 2, 16) +
                                       wav_chunk("data", audio))));
}

TEST(RtpstreamWav, MixDown8) {
    /* unsigned, of silence at 128 */
    std::string audio("\xC8\x64\x00\xFF\x80\x81\x10\x20\x30", 9);
    EXPECT_EQ("\x96\x80\x80\x18", wav_cached(wav_file(wav_fmt(1, 2, 8) + wav_chunk("data", audio))));
}

TEST(RtpstreamWav, G711FirstChannel) {
    std::string audio = "\x11\x22\x33\x44\x55\x66";
    EXPECT_EQ("\x11\x33\x55", wav_cached(wav_file(wav_fmt(6, 2, 8) + wav_chunk("data", audio))));
    EXPECT_EQ("\x11\x33\x55", wav_cached(wav_file(wav_fmt(7, 2, 8) + wav_chunk("data", audio))));
    /* 24-bit PCM, which does not mix either */
    EXPECT_EQ("\x11\x22\x33", wav_cached(wav_file(wav_fmt(1, 2, 24) + wav_chunk("data", audio))));
}

TEST(RtpstreamWav, Extensible) {
    std::string audio = wav_le16(1000) + wav_le16(3000);
    /* WAVE_FORMAT_EXTENSIBLE of 2 16-bit channels of a SubFormat */
    std::string fmt = wav_le16(0xFFFE) + wav_le16(2) + wav_le32(8000) + wav_le32(32000) +
                      wav_le16(4) + wav_le16(16) + wav_le16(22) + wav_le16(16) + wav_le32(3);
    std::string guid("\x00\x00\x00\x00\x10\x00\x80\x00\x00\xAA\x00\x38\x9B\x71", 14);
    std::string pcm = wav_file(wav_chunk("fmt ", fmt + wav_le16(1) + guid) + wav_chunk("data", audio));
    wav_audio_t wav = rtpstream_wav_audio(pcm.data(), pcm.size());
    EXPECT_EQ(1u, wav.format);
    EXPECT_EQ(wav_le16(2000), wav_cached(pcm));
    std::string ulaw = wav_file(wav_chunk("fmt ", fmt + wav_le16(7) + guid) + wav_chunk("data", audio));
    wav = rtpstream_wav_audio(ulaw.data(), ulaw.size());
    EXPECT_EQ(7u, wav.format);
    EXPECT_EQ(wav_le16(1000), wav_cached(ulaw));
    /* of no SubFormat, it does not mix */
    std::string none = wav_file(wav_chunk("fmt ", fmt.substr(0, 18)) + wav_chunk("data", audio));
    wav = rtpstream_wav_audio(none.data(), none.size());
    EXPECT_EQ(0xFFFEu, wav.format);
    EXPECT_EQ(wav_le16(1000), wav_cached(none));
}

TEST(RtpstreamWav, Unmixable) {
    /* 4-bit IMA ADPCM plays as it is */
    std::string audio(100, 'a');
    EXPECT_EQ(audio, wav_cached(wav_file(wav_fmt(0x11, 2, 4) + wav_chunk("data", audio))));
}

#endif //GTEST
