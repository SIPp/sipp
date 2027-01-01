//! -rtp_shared_port (SIPp's rtpshared.cpp): the RTP of all calls on one
//! local port for audio and one for video, each with the port after it
//! for RTCP. A thread reads each, and gives every packet to the call it
//! is of: the one whose peer signalled its source address, and of those
//! with the same one, or for an address none signalled, its SSRC.

use crate::mediapool::{recv_all, RECV_BATCH};
use crate::sys::{self, AsRawFd};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed, Ordering::SeqCst};
use std::sync::{Arc, Mutex, RwLock};

/// What the kernel is asked to hold for a shared port, whose packets are
/// those of all calls; it gives up to net.core.rmem_max.
const BUFFER: usize = 8 * 1024 * 1024;
const MAX_PACKET: usize = 65536;
/// What waits for a call that reads its packets, as SIPp's -rtp_buffsize
/// default, and for one that does not.
const QUEUE_BYTES: usize = 65535;
const UNREAD_BYTES: usize = 4096;

/// A playback thread's watched queues that packets came for: the task and
/// whether its video.
pub struct Arrived {
    queues: Mutex<Vec<(u64, bool)>>,
    wake: Arc<sys::Wake>,
}

impl Arrived {
    pub fn new(wake: Arc<sys::Wake>) -> Arrived {
        Arrived { queues: Mutex::default(), wake }
    }

    pub fn take(&self) -> Vec<(u64, bool)> {
        std::mem::take(&mut self.queues.lock().unwrap())
    }

    fn tell(&self, task: u64, video: bool) {
        let mut queues = self.queues.lock().unwrap();
        queues.push((task, video));
        if queues.len() == 1 {
            self.wake.wake();
        }
    }
}

/// The packets that came for a call's audio or video, which its playback
/// thread reads as from a socket of the call's own.
pub struct Queue {
    /// And how many bytes they have.
    packets: Mutex<(VecDeque<(Vec<u8>, SocketAddr)>, usize)>,
    limit: AtomicUsize,
    watched: AtomicBool,
    told: AtomicBool,
    arrived: Arc<Arrived>,
    task: u64,
    video: bool,
}

impl Queue {
    fn new(arrived: Arc<Arrived>, task: u64, video: bool) -> Queue {
        Queue {
            packets: Mutex::default(),
            limit: AtomicUsize::new(QUEUE_BYTES),
            watched: AtomicBool::new(false),
            told: AtomicBool::new(false),
            arrived,
            task,
            video,
        }
    }

    fn push(&self, pkt: &[u8], from: SocketAddr) {
        {
            let mut packets = self.packets.lock().unwrap();
            if packets.1 + pkt.len() > self.limit.load(Relaxed) {
                return; // as a socket whose buffer is full
            }
            packets.0.push_back((pkt.to_vec(), from));
            packets.1 += pkt.len();
        }
        // After the packet is in: watch() looks at what waits after it says
        // that it watches.
        if self.watched.load(SeqCst) {
            self.tell();
        }
    }

    fn tell(&self) {
        if !self.told.swap(true, SeqCst) {
            self.arrived.tell(self.task, self.video);
        }
    }

    /// Whether the thread is to be woken up for what comes, and now for
    /// what came before.
    pub fn watch(&self, on: bool) {
        self.watched.store(on, SeqCst);
        if on && !self.packets.lock().unwrap().0.is_empty() {
            self.tell();
        }
    }

    /// Holds little for a stream that nothing reads.
    pub fn unread(&self, unread: bool) {
        self.limit.store(if unread { UNREAD_BYTES } else { QUEUE_BYTES }, Relaxed);
    }

    /// What waits, each of up to `max` bytes as in a read from a socket.
    pub fn read(&self, max: usize, mut each: impl FnMut(&[u8], SocketAddr)) {
        self.told.store(false, SeqCst);
        let packets = std::mem::take(&mut *self.packets.lock().unwrap()).0;
        for (pkt, from) in packets {
            each(&pkt[..pkt.len().min(max)], from);
        }
    }
}

/// A call's audio or video on the shared port.
struct Entry {
    queue: Arc<Queue>,
    remote: Option<SocketAddr>,
    /// Those of the a=ssrc lines of the peer's SDP.
    ssrcs: Vec<u32>,
    local_ssrc: u32,
}

/// The calls on a shared port, by what tells their packets apart.
#[derive(Default)]
struct Index {
    entries: HashMap<u64, Entry>,
    by_remote: HashMap<SocketAddr, Vec<u64>>,
    by_ssrc: HashMap<u32, Vec<u64>>,
    by_local_ssrc: HashMap<u32, Vec<u64>>,
}

fn drop_from<K: Hash + Eq>(map: &mut HashMap<K, Vec<u64>>, key: &K, id: u64) {
    if let Some(ids) = map.get_mut(key) {
        ids.retain(|&i| i != id);
        if ids.is_empty() {
            map.remove(key);
        }
    }
}

/// An address as the index has it: without an IPv6 one's scope and flow.
fn key(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip(), addr.port())
}

impl Index {
    fn remove(&mut self, id: u64) -> Option<Entry> {
        let e = self.entries.remove(&id)?;
        if let Some(remote) = &e.remote {
            drop_from(&mut self.by_remote, remote, id);
        }
        for ssrc in &e.ssrcs {
            drop_from(&mut self.by_ssrc, ssrc, id);
        }
        drop_from(&mut self.by_local_ssrc, &e.local_ssrc, id);
        Some(e)
    }

    fn insert(&mut self, id: u64, mut e: Entry) {
        self.remove(id);
        e.remote = e.remote.map(key);
        e.ssrcs.sort_unstable();
        e.ssrcs.dedup();
        if let Some(remote) = e.remote {
            self.by_remote.entry(remote).or_default().push(id);
        }
        for &ssrc in &e.ssrcs {
            self.by_ssrc.entry(ssrc).or_default().push(id);
        }
        self.by_local_ssrc.entry(e.local_ssrc).or_default().push(id);
        self.entries.insert(id, e);
    }

    /// The one call with an SSRC, of those with the remote address if given.
    fn only(&self, map: &HashMap<u32, Vec<u64>>, ssrc: u32, remote: Option<SocketAddr>) -> Option<u64> {
        let mut ids = map.get(&ssrc)?.iter().filter(|id| remote.is_none() || self.entries[id].remote == remote);
        ids.next().filter(|_| ids.next().is_none()).copied()
    }

    /// The call of a packet, if one is its; an error if more than one may
    /// be. The address it comes from tells (RFC 8872 4.2.2). Of calls with
    /// the same one, the SSRC does: one the peer signalled, or ours, which
    /// an echo comes back with. From an address not signalled, as a NAT's,
    /// a packet needs an SSRC that is.
    fn find(&self, from: SocketAddr, pkt: &[u8]) -> Result<Option<u64>, ()> {
        let from = key(from);
        let there = self.by_remote.get(&from);
        if let Some([id]) = there.map(Vec::as_slice) {
            return Ok(Some(*id));
        }
        let remote = there.map(|_| from);
        // RTP version 2, with its SSRC.
        let ssrc = (pkt.len() >= 12 && pkt[0] >> 6 == 2).then(|| u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]));
        let id = ssrc.and_then(|ssrc| {
            self.only(&self.by_ssrc, ssrc, remote).or_else(|| self.only(&self.by_local_ssrc, ssrc, Some(remote?)))
        });
        match (id, remote) {
            (None, Some(_)) => Err(()),
            _ => Ok(id),
        }
    }
}

struct Port {
    port: u16,
    sock: Arc<UdpSocket>,
    index: Arc<RwLock<Index>>,
}

static PORTS: [Mutex<Option<Port>>; 2] = [const { Mutex::new(None) }; 2];
/// RTP was dropped as it may be of more than one call, and whether that
/// was told.
static AMBIGUOUS: AtomicBool = AtomicBool::new(false);
static WARNED: AtomicBool = AtomicBool::new(false);

/// SIPp's warning of the RTP dropped, once.
pub fn take_warning() -> Option<&'static str> {
    (AMBIGUOUS.load(Relaxed) && !WARNED.swap(true, Relaxed)).then_some(
        "Dropping RTP that may be of more than one call: their peers have the same address and port, and no a=ssrc line in their SDP tells them apart",
    )
}

fn reader(rtp: &UdpSocket, rtcp: Option<UdpSocket>, index: &RwLock<Index>) {
    sys::block_signals();
    let mut poll = sys::MediaPoll::new();
    poll.watch(rtp.as_raw_fd(), 0, true);
    if let Some(s) = &rtcp {
        poll.watch(s.as_raw_fd(), 1, true);
    }
    let mut buf = vec![0u8; MAX_PACKET * RECV_BATCH];
    loop {
        let mut ready = [false; 2];
        poll.wait(None, |key| ready[key as usize] = true);
        if let (Some(s), true) = (&rtcp, ready[1]) {
            // Only read for its port to answer no ICMP.
            let _ = recv_all(s, &mut buf, |_, _| {});
        }
        if ready[0] {
            let _ = recv_all(rtp, &mut buf, |pkt, from| {
                let index = index.read().unwrap();
                match index.find(from, pkt) {
                    Ok(Some(id)) => index.entries[&id].queue.push(pkt, from),
                    Ok(None) => {}
                    Err(()) => AMBIGUOUS.store(true, Relaxed),
                }
            });
        }
    }
}

fn bind(ip: IpAddr, port: u16) -> Option<UdpSocket> {
    UdpSocket::bind(SocketAddr::new(ip, port)).ok().filter(|s| s.set_nonblocking(true).is_ok())
}

/// A call's place on the shared port, which it leaves when dropped.
pub struct Place {
    id: u64,
    pub port: u16,
    pub sock: Arc<UdpSocket>,
    pub queue: Arc<Queue>,
    index: Arc<RwLock<Index>>,
}

impl Place {
    /// On the port of all calls' audio or video, which the first binds:
    /// audio on the first port from `min`, video two above it, or further
    /// up when they are taken. `task` is the call's in its playback thread,
    /// which `arrived` is of.
    pub fn new(ip: IpAddr, (min, max): (u16, u16), video: bool, arrived: Arc<Arrived>, task: u64, local_ssrc: u32) -> Result<Place, String> {
        let mut shared = PORTS[video as usize].lock().unwrap();
        if shared.is_none() {
            let first = min.saturating_add(2 * video as u16);
            let Some((port, sock)) = (first..max).step_by(2).find_map(|p| Some((p, bind(ip, p)?))) else {
                let media = if video { "video" } else { "audio" };
                return Err(format!("Could not bind a shared port for {media} RTP from {first} to {max}"));
            };
            let s = socket2::SockRef::from(&sock);
            let _ = (s.set_recv_buffer_size(BUFFER), s.set_send_buffer_size(BUFFER));
            let p = Port { port, sock: Arc::new(sock), index: Arc::default() };
            let (rtp, rtcp, index) = (p.sock.clone(), bind(ip, port + 1), p.index.clone());
            std::thread::Builder::new()
                .name("rtp-shared".into())
                .spawn(move || reader(&rtp, rtcp, &index))
                .map_err(|e| format!("Could not start the thread of the shared RTP port: {e}"))?;
            *shared = Some(p);
        }
        let p = shared.as_ref().unwrap();
        let queue = Arc::new(Queue::new(arrived, task, video));
        p.index.write().unwrap().insert(task, Entry { queue: queue.clone(), remote: None, ssrcs: Vec::new(), local_ssrc });
        Ok(Place { id: task, port: p.port, sock: p.sock.clone(), queue, index: p.index.clone() })
    }

    /// Where its packets come from, by the peer's SDP: an address, or that
    /// of before when it has none, and SSRCs.
    pub fn set_remote(&self, remote: Option<SocketAddr>, ssrcs: Vec<u32>) {
        let mut index = self.index.write().unwrap();
        if let Some(e) = index.remove(self.id) {
            index.insert(self.id, Entry { remote, ssrcs, ..e });
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.index.write().unwrap().remove(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(entries: &[(u64, &str, &[u32], u32)]) -> Index {
        let arrived = Arc::new(Arrived::new(Arc::new(sys::Wake::new())));
        let mut index = Index::default();
        for &(id, remote, ssrcs, local_ssrc) in entries {
            let queue = Arc::new(Queue::new(arrived.clone(), id, false));
            index.insert(id, Entry { queue, remote: Some(remote.parse().unwrap()), ssrcs: ssrcs.to_vec(), local_ssrc });
        }
        index
    }

    fn find(index: &Index, from: &str, ssrc: u32) -> Result<Option<u64>, ()> {
        let mut pkt = [0u8; 12];
        pkt[0] = 0x80;
        pkt[8..].copy_from_slice(&ssrc.to_be_bytes());
        index.find(from.parse().unwrap(), &pkt)
    }

    #[test]
    fn by_address() {
        let mut i = index(&[(1, "192.0.2.1:4000", &[], 1), (2, "192.0.2.1:4002", &[], 3)]);
        assert_eq!(find(&i, "192.0.2.1:4000", 99), Ok(Some(1)));
        assert_eq!(find(&i, "192.0.2.1:4002", 99), Ok(Some(2)));
        assert_eq!(find(&i, "192.0.2.2:4000", 99), Ok(None));
        // Ours from elsewhere is not an echo of the peer's.
        assert_eq!(find(&i, "192.0.2.2:4000", 1), Ok(None));
        i.remove(1);
        assert_eq!(find(&i, "192.0.2.1:4000", 99), Ok(None));
        assert!(i.by_ssrc.is_empty() && i.by_remote.len() == 1 && i.by_local_ssrc.len() == 1);
    }

    #[test]
    fn same_address_by_ssrc() {
        let peer = "192.0.2.1:4000";
        let mut i = index(&[(1, peer, &[70, 71], 1), (2, peer, &[80], 3), (3, peer, &[], 5)]);
        assert_eq!(find(&i, peer, 70), Ok(Some(1)));
        assert_eq!(find(&i, peer, 71), Ok(Some(1)));
        assert_eq!(find(&i, peer, 80), Ok(Some(2)));
        assert_eq!(find(&i, peer, 5), Ok(Some(3))); // an echo
        assert_eq!(find(&i, peer, 99), Err(()));
        i.remove(2);
        assert_eq!(find(&i, peer, 80), Err(()));
    }

    #[test]
    fn unknown_address_by_signalled_ssrc() {
        let i = index(&[(1, "10.0.0.1:4000", &[70, 90], 1), (2, "10.0.0.2:4000", &[80, 90], 3)]);
        assert_eq!(find(&i, "192.0.2.1:1234", 70), Ok(Some(1)));
        assert_eq!(find(&i, "192.0.2.1:1234", 80), Ok(Some(2)));
        assert_eq!(find(&i, "192.0.2.1:1234", 90), Ok(None)); // both have it
    }

    #[test]
    fn a_queue_tells_once_of_what_waits() {
        let arrived = Arc::new(Arrived::new(Arc::new(sys::Wake::new())));
        let (q, from) = (Queue::new(arrived.clone(), 7, true), "192.0.2.1:4000".parse().unwrap());
        q.push(&[1, 2, 3, 4], from);
        assert!(arrived.take().is_empty());
        q.watch(true);
        q.push(&[5], from);
        assert_eq!(arrived.take(), [(7, true)]);
        let mut got = Vec::new();
        q.read(3, |p, _| got.push(p.to_vec()));
        assert_eq!(got, [vec![1, 2, 3], vec![5]]);
        q.unread(true);
        q.push(&[0; UNREAD_BYTES + 1], from);
        assert!(arrived.take().is_empty());
        q.push(&[6], from);
        assert_eq!(arrived.take(), [(7, true)]);
    }
}
