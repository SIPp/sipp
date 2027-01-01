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

#ifndef __RTPSHARED__
#define __RTPSHARED__

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>
#include <sys/socket.h>

/* -rtp_shared_port: the RTP of all calls on one local port for audio and
 * one for video, each with the port after it for RTCP. A thread reads
 * them, and gives each packet to the stream it is of. */

/* The audio or video of a call on its shared port */
class RtpSharedStream
{
public:
    RtpSharedStream(void *owner, bool video, uint32_t local_ssrc);

    /* As recvfrom(MSG_DONTWAIT) on a socket of the call's own; from and
     * from_len may be null */
    ssize_t recv(void *buf, size_t size, struct sockaddr_storage *from = nullptr, socklen_t *from_len = nullptr);
    size_t waiting_count();
    bool waiting()
    {
        return waiting_count() > 0;
    }

    /* The most bytes that wait to be read */
    void set_limit(size_t bytes)
    {
        limit.store(bytes, std::memory_order_relaxed);
    }

    /* Whether the owner is to be told when a packet comes */
    void watch(bool on)
    {
        watched.store(on);
    }

    /* The owner is about to read what it was told of */
    void taken()
    {
        told.store(false);
    }

    /* A packet of the stream came: the owner is to be told if true */
    bool push(const unsigned char *data, size_t len, const struct sockaddr_storage &from);

    void *const owner;
    const bool video;
    const uint32_t local_ssrc;

private:
    friend class RtpSharedIndex;

    struct packet_t {
        struct sockaddr_storage from;
        std::vector<unsigned char> data;
    };

    std::mutex mutex;
    std::deque<packet_t> packets;
    size_t bytes = 0;
    std::atomic<size_t> limit;
    std::atomic<bool> watched{false};
    std::atomic<bool> told{false};

    /* what the index has it under */
    std::string remote;
    std::vector<uint32_t> ssrcs;
};

/* The port all calls' audio or video is on, 0 if none could be bound,
 * and its socket. The first call binds it, and starts the thread. */
int rtpshared_port(bool video);
int rtpshared_socket(bool video);

/* Where the stream's packets come from, by the peer's SDP: its address,
 * with no family if it has none, and the SSRCs of its a=ssrc lines. The
 * first one adds the stream. */
void rtpshared_set_remote(RtpSharedStream *stream, const struct sockaddr_storage &remote,
                          const std::vector<uint32_t> &ssrcs);

/* No packet goes to the stream, and its owner is told of none, from then on */
void rtpshared_remove(RtpSharedStream *stream);

/* Called by the thread for a watched stream that packets came for */
void rtpstream_shared_arrived(RtpSharedStream *stream);

void rtpshared_shutdown();

#endif
