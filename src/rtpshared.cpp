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

#include "config.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <shared_mutex>
#include <unordered_map>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include "sipp.hpp"
#include "rtpshared.hpp"

/* What the kernel is asked to hold for a shared port, whose packets are
 * those of all calls; it gives up to net.core.rmem_max without privileges */
#define RTPSHARED_BUFFSIZE (8 * 1024 * 1024)
#define RTPSHARED_BATCH 32
#define RTPSHARED_MAX_PACKET 65536

RtpSharedStream::RtpSharedStream(void *owner, bool video, uint32_t local_ssrc)
    : owner(owner), video(video), local_ssrc(local_ssrc), limit(rtp_buffsize)
{
}

ssize_t RtpSharedStream::recv(void *buf, size_t size, struct sockaddr_storage *from, socklen_t *from_len)
{
    std::lock_guard lock(mutex);
    if (packets.empty()) {
        errno = EAGAIN;
        return -1;
    }
    const packet_t &packet = packets.front();
    const size_t len = std::min(size, packet.data.size());
    memcpy(buf, packet.data.data(), len);
    if (from) {
        *from = packet.from;
        *from_len = socklen_from_addr(from);
    }
    bytes -= packet.data.size();
    packets.pop_front();
    return len;
}

size_t RtpSharedStream::waiting_count()
{
    std::lock_guard lock(mutex);
    return packets.size();
}

bool RtpSharedStream::push(const unsigned char *data, size_t len, const struct sockaddr_storage &from)
{
    {
        std::lock_guard lock(mutex);
        if (bytes + len > limit.load(std::memory_order_relaxed)) {
            return false; /* as a socket whose buffer is full */
        }
        packets.push_back({from, {data, data + len}});
        bytes += len;
    }
    /* after the packet is in: watch(true) comes before a look at what waits */
    return watched.load() && !told.exchange(true);
}

/* An address and port as a key, "" for none */
static std::string rtpshared_key(const struct sockaddr_storage &address)
{
    std::string key;
    if (address.ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)&address;
        key.assign((const char *)&in->sin_addr, sizeof(in->sin_addr));
        key.append((const char *)&in->sin_port, sizeof(in->sin_port));
    } else if (address.ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&address;
        key.assign((const char *)&in6->sin6_addr, sizeof(in6->sin6_addr));
        key.append((const char *)&in6->sin6_port, sizeof(in6->sin6_port));
    }
    return key;
}

/* The streams on a shared port, by what tells their packets apart */
class RtpSharedIndex
{
public:
    void set(RtpSharedStream *stream, const struct sockaddr_storage &remote, const std::vector<uint32_t> &ssrcs)
    {
        remove(stream);
        stream->remote = rtpshared_key(remote);
        stream->ssrcs = ssrcs;
        std::sort(stream->ssrcs.begin(), stream->ssrcs.end());
        stream->ssrcs.erase(std::unique(stream->ssrcs.begin(), stream->ssrcs.end()), stream->ssrcs.end());
        if (!stream->remote.empty()) {
            by_remote[stream->remote].push_back(stream);
        }
        for (uint32_t ssrc : stream->ssrcs) {
            by_ssrc[ssrc].push_back(stream);
        }
        by_local_ssrc[stream->local_ssrc].push_back(stream);
    }

    void remove(RtpSharedStream *stream)
    {
        drop(by_remote, stream->remote, stream);
        for (uint32_t ssrc : stream->ssrcs) {
            drop(by_ssrc, ssrc, stream);
        }
        drop(by_local_ssrc, stream->local_ssrc, stream);
    }

    /* The stream of a packet, or nullptr: none, or *ambiguous, more than
     * one. The address it comes from tells (RFC 8872 4.2.2). Of streams
     * with the same one, the SSRC does: one the peer signalled, or ours,
     * which an echo comes back with. From an address not signalled, as a
     * NAT's, a packet needs an SSRC that is. */
    RtpSharedStream *find(const struct sockaddr_storage &from, const unsigned char *packet, size_t len,
                          bool *ambiguous) const
    {
        *ambiguous = false;
        const std::string remote = rtpshared_key(from);
        auto there = by_remote.find(remote);
        if (there != by_remote.end() && there->second.size() == 1) {
            return there->second.front();
        }
        const bool known = there != by_remote.end();
        RtpSharedStream *stream = nullptr;
        /* RTP version 2, with its SSRC */
        if (len >= 12 && packet[0] >> 6 == 2) {
            uint32_t ssrc;
            memcpy(&ssrc, packet + 8, sizeof(ssrc));
            ssrc = ntohl(ssrc);
            stream = only(by_ssrc, ssrc, known ? &remote : nullptr);
            if (!stream && known) {
                stream = only(by_local_ssrc, ssrc, &remote);
            }
        }
        *ambiguous = known && !stream;
        return stream;
    }

private:
    typedef std::vector<RtpSharedStream *> streams_t;

    template <class Map, class Key> static void drop(Map &map, const Key &key, RtpSharedStream *stream)
    {
        auto it = map.find(key);
        if (it == map.end()) {
            return;
        }
        streams_t &streams = it->second;
        auto at = std::find(streams.begin(), streams.end(), stream);
        if (at != streams.end()) {
            *at = streams.back();
            streams.pop_back();
        }
        if (streams.empty()) {
            map.erase(it);
        }
    }

    /* The one stream with an SSRC, of those with the remote address if given */
    static RtpSharedStream *only(const std::unordered_map<uint32_t, streams_t> &map, uint32_t ssrc,
                                 const std::string *remote)
    {
        auto it = map.find(ssrc);
        if (it == map.end()) {
            return nullptr;
        }
        RtpSharedStream *found = nullptr;
        for (RtpSharedStream *stream : it->second) {
            if (remote && stream->remote != *remote) {
                continue;
            }
            if (found) {
                return nullptr;
            }
            found = stream;
        }
        return found;
    }

    std::unordered_map<std::string, streams_t> by_remote;
    std::unordered_map<uint32_t, streams_t> by_ssrc;
    std::unordered_map<uint32_t, streams_t> by_local_ssrc;
};

struct rtpshared_port_t {
    int port = 0;
    int rtp = -1;
    int rtcp = -1;
    std::shared_mutex mutex; /* held while a packet is given to a stream */
    RtpSharedIndex index;
    pthread_t reader;
    bool reading = false;
};

/* audio and video, never freed: an exit on an error leaves the threads running */
static rtpshared_port_t *shared_ports = nullptr;
static int stop_fds[2] = {-1, -1};

static int rtpshared_bind(int port)
{
    struct sockaddr_storage address = media_sockaddr;
    sockaddr_update_port(&address, port);
    int sock = socket(address.ss_family, SOCK_DGRAM, 0);
    if (sock != -1 &&
        (::bind(sock, (struct sockaddr *)&address, socklen_from_addr(&address)) || fcntl(sock, F_SETFL, O_NONBLOCK))) {
        ::close(sock);
        sock = -1;
    }
    return sock;
}

static void rtpshared_set_buffers(int sock)
{
    const int size = std::max<int>(rtp_buffsize, RTPSHARED_BUFFSIZE);
#ifdef SO_RCVBUFFORCE
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)))
#endif
    {
        setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    }
#ifdef SO_SNDBUFFORCE
    if (setsockopt(sock, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)))
#endif
    {
        setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    }
}

/* Give a packet to its stream; false if more than one may be its */
static bool rtpshared_deliver(rtpshared_port_t &shared, const unsigned char *data, size_t len,
                              const struct sockaddr_storage &from)
{
    bool ambiguous;
    std::shared_lock lock(shared.mutex);
    RtpSharedStream *stream = shared.index.find(from, data, len, &ambiguous);
    if (stream && stream->push(data, len, from)) {
        rtpstream_shared_arrived(stream);
    }
    return !ambiguous;
}

static void *rtpshared_reader(void *param)
{
    rtpshared_port_t *shared = (rtpshared_port_t *)param;
    sigset_t mask;
    sigfillset(&mask); /* signals are the main thread's */
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);

    /* not cleared, so that only the pages packets come into are in memory */
#ifdef HAVE_RECVMMSG
    std::unique_ptr<unsigned char[]> buffer(new unsigned char[RTPSHARED_BATCH * RTPSHARED_MAX_PACKET]);
    struct sockaddr_storage from[RTPSHARED_BATCH];
    struct iovec iovs[RTPSHARED_BATCH];
    struct mmsghdr msgs[RTPSHARED_BATCH] = {};
    for (int i = 0; i < RTPSHARED_BATCH; i++) {
        iovs[i].iov_base = buffer.get() + i * RTPSHARED_MAX_PACKET;
        iovs[i].iov_len = RTPSHARED_MAX_PACKET;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &from[i];
    }
#else
    std::unique_ptr<unsigned char[]> buffer(new unsigned char[RTPSHARED_MAX_PACKET]);
#endif

    /* poll() passes over an RTCP port that could not be bound, -1 */
    struct pollfd fds[3] = {{shared->rtp, POLLIN, 0}, {shared->rtcp, POLLIN, 0}, {stop_fds[0], POLLIN, 0}};
    /* once, for the audio and the video */
    static std::atomic<bool> warned{false};
    for (;;) {
        if (poll(fds, 3, -1) < 0 && errno != EINTR) {
            WARNING_NO("Error on the shared RTP port: no more RTP is received");
            return nullptr;
        }
        if (fds[2].revents) {
            return nullptr;
        }
        if (fds[1].revents) {
            /* RTCP is only read for its port to answer no ICMP */
            char discard;
            while (recv(shared->rtcp, &discard, 0, 0) >= 0) {}
        }
        if (!fds[0].revents) {
            continue;
        }
        bool clear = true;
#ifdef HAVE_RECVMMSG
        for (struct mmsghdr &msg : msgs) {
            msg.msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
        }
        const int count = recvmmsg(shared->rtp, msgs, RTPSHARED_BATCH, MSG_DONTWAIT, nullptr);
        for (int i = 0; i < count; i++) {
            clear &= rtpshared_deliver(*shared, buffer.get() + i * RTPSHARED_MAX_PACKET, msgs[i].msg_len, from[i]);
        }
#else
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        const ssize_t len =
            recvfrom(shared->rtp, buffer.get(), RTPSHARED_MAX_PACKET, 0, (struct sockaddr *)&from, &from_len);
        if (len >= 0) {
            clear = rtpshared_deliver(*shared, buffer.get(), len, from);
        }
#endif
        if (!clear && !warned.exchange(true)) {
            WARNING("Dropping RTP that may be of more than one call: their peers have the same address and "
                    "port, and no a=ssrc line in their SDP tells them apart");
        }
    }
}

int rtpshared_port(bool video)
{
    if (!shared_ports) {
        shared_ports = new rtpshared_port_t[2];
    }
    rtpshared_port_t &shared = shared_ports[video];
    if (shared.port) {
        return shared.port;
    }
    if (stop_fds[0] == -1 && pipe(stop_fds)) {
        WARNING_NO("Could not open a pipe for the shared RTP port");
        return 0;
    }

    /* audio on the first port and video two above it, or further up when
     * they are taken */
    for (int port = min_rtp_port + 2 * video; port < max_rtp_port; port += 2) {
        shared.rtp = rtpshared_bind(port);
        if (shared.rtp != -1) {
            shared.port = port;
            break;
        }
    }
    if (!shared.port) {
        WARNING("Could not bind a shared port for %s RTP from %d to %d", video ? "video" : "audio",
                min_rtp_port + 2 * video, max_rtp_port);
        return 0;
    }
    rtpshared_set_buffers(shared.rtp);
    shared.rtcp = rtpshared_bind(shared.port + 1);
    errno = pthread_create(&shared.reader, nullptr, rtpshared_reader, &shared);
    if (errno) {
        WARNING_NO("Could not start the thread of the shared RTP port");
        ::close(shared.rtp);
        ::close(shared.rtcp);
        shared.rtp = shared.rtcp = -1;
        return shared.port = 0;
    }
    shared.reading = true;
    return shared.port;
}

int rtpshared_socket(bool video)
{
    return shared_ports[video].rtp;
}

void rtpshared_set_remote(RtpSharedStream *stream, const struct sockaddr_storage &remote,
                          const std::vector<uint32_t> &ssrcs)
{
    rtpshared_port_t &shared = shared_ports[stream->video];
    std::unique_lock lock(shared.mutex);
    shared.index.set(stream, remote, ssrcs);
}

void rtpshared_remove(RtpSharedStream *stream)
{
    rtpshared_port_t &shared = shared_ports[stream->video];
    std::unique_lock lock(shared.mutex);
    shared.index.remove(stream);
}

void rtpshared_shutdown()
{
    if (stop_fds[1] != -1) {
        ::close(stop_fds[1]); /* which the threads see as an end of file */
        stop_fds[1] = -1;
    }
    for (int video = 0; shared_ports && video < 2; video++) {
        if (shared_ports[video].reading) {
            pthread_join(shared_ports[video].reader, nullptr);
            shared_ports[video].reading = false;
        }
    }
}

#ifdef GTEST
#include "gtest/gtest.h"

static struct sockaddr_storage shared_address(const char *ip, int port)
{
    struct sockaddr_storage address = {};
    struct sockaddr_in *in = (struct sockaddr_in *)&address;
    in->sin_family = AF_INET;
    in->sin_port = htons(port);
    inet_pton(AF_INET, ip, &in->sin_addr);
    return address;
}

static RtpSharedStream *shared_find(const RtpSharedIndex &index, const char *ip, int port, uint32_t ssrc,
                                    bool ambiguous = false)
{
    unsigned char packet[12] = {0x80};
    ssrc = htonl(ssrc);
    memcpy(packet + 8, &ssrc, sizeof(ssrc));
    bool was_ambiguous;
    RtpSharedStream *stream = index.find(shared_address(ip, port), packet, sizeof(packet), &was_ambiguous);
    EXPECT_EQ(ambiguous, was_ambiguous);
    return stream;
}

TEST(RtpShared, ByAddress)
{
    RtpSharedIndex index;
    RtpSharedStream a(nullptr, false, 1), b(nullptr, false, 3);
    index.set(&a, shared_address("192.0.2.1", 4000), {});
    index.set(&b, shared_address("192.0.2.1", 4002), {});
    EXPECT_EQ(&a, shared_find(index, "192.0.2.1", 4000, 99));
    EXPECT_EQ(&b, shared_find(index, "192.0.2.1", 4002, 99));
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.2", 4000, 99));
    /* ours from elsewhere is not an echo of the peer's */
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.2", 4000, 1));
    /* a re-INVITE moves it */
    index.set(&a, shared_address("192.0.2.1", 5000), {});
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.1", 4000, 99));
    EXPECT_EQ(&a, shared_find(index, "192.0.2.1", 5000, 99));
    index.remove(&a);
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.1", 5000, 99));
}

TEST(RtpShared, SameAddressBySsrc)
{
    RtpSharedIndex index;
    RtpSharedStream a(nullptr, false, 1), b(nullptr, false, 3), c(nullptr, false, 5);
    const struct sockaddr_storage peer = shared_address("192.0.2.1", 4000);
    index.set(&a, peer, {70, 71});
    index.set(&b, peer, {80});
    index.set(&c, peer, {});
    EXPECT_EQ(&a, shared_find(index, "192.0.2.1", 4000, 70));
    EXPECT_EQ(&a, shared_find(index, "192.0.2.1", 4000, 71));
    EXPECT_EQ(&b, shared_find(index, "192.0.2.1", 4000, 80));
    EXPECT_EQ(&c, shared_find(index, "192.0.2.1", 4000, 5)); /* an echo */
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.1", 4000, 99, true));
    index.remove(&b);
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.1", 4000, 80, true));
}

TEST(RtpShared, UnknownAddressBySignalledSsrc)
{
    RtpSharedIndex index;
    RtpSharedStream a(nullptr, false, 1), b(nullptr, false, 3);
    index.set(&a, shared_address("10.0.0.1", 4000), {70, 90});
    index.set(&b, shared_address("10.0.0.2", 4000), {80, 90});
    EXPECT_EQ(&a, shared_find(index, "192.0.2.1", 1234, 70));
    EXPECT_EQ(&b, shared_find(index, "192.0.2.1", 1234, 80));
    EXPECT_EQ(nullptr, shared_find(index, "192.0.2.1", 1234, 90)); /* both have it */
}

TEST(RtpShared, Queue)
{
    RtpSharedStream stream(nullptr, false, 1);
    const struct sockaddr_storage peer = shared_address("192.0.2.1", 4000);
    const unsigned char data[4] = {1, 2, 3, 4};
    stream.set_limit(8);
    EXPECT_FALSE(stream.push(data, 4, peer)); /* nobody to tell */
    stream.watch(true);
    EXPECT_TRUE(stream.push(data, 4, peer));
    EXPECT_FALSE(stream.push(data, 4, peer)); /* full */
    unsigned char buf[3];
    struct sockaddr_storage from;
    socklen_t from_len;
    EXPECT_EQ(3, stream.recv(buf, sizeof(buf), &from, &from_len));
    EXPECT_EQ(3, buf[2]);
    EXPECT_EQ(sizeof(struct sockaddr_in), from_len);
    EXPECT_EQ(rtpshared_key(peer), rtpshared_key(from));
    EXPECT_FALSE(stream.push(data, 4, peer)); /* told already */
    stream.taken();
    EXPECT_EQ(3, stream.recv(buf, sizeof(buf)));
    EXPECT_TRUE(stream.push(data, 4, peer));
    EXPECT_TRUE(stream.waiting());
}
#endif
