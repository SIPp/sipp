Handling media with SIPp
========================

SIPp is originally a signalling plane traffic generator. There is a
limited support of media plane (RTP).


RTP echo
````````

The "RTP echo" feature allows SIPp to listen to one or two local IP
address and port (specified using -mi and -min_rtp_port command line
parameters) for RTP media. Everything that is received on this
address/port is echoed back to the sender.

RTP/UDP packets coming on this port + 2 are also echoed to their
sender (used for sound and video echo).


RTP streaming
`````````````

SIPp can play a PCMA, PCMU, G722, iLBC or G729-encoded audio file over
RTP.

More details on how to do this can be found in the action reference
section.


One RTP port for all calls
``````````````````````````

By default ``rtp_stream`` and the ``rtp_echo`` action take a pair of ports
per call from the -min_rtp_port/-max_rtp_port range. With
``-rtp_shared_port``, the audio of all calls uses one local UDP port and
the video another, each with the port after it for RTCP: for
``-min_rtp_port 6000``, 6000 for audio and 6002 for video, or the next
free ones. SIPp can then run in a container, or behind a firewall, with
only those ports published, and no longer needs two open files per call
for its media. Scenarios need no change: ``[rtpstream_audio_port]`` and
``[rtpstream_video_port]`` give the same ports in every call.

A received packet goes to a call by these rules:

+ The source address and port tell the call, as the peer signalled them
  in its SDP.
+ When several calls have the same remote address and port, because the
  peer shares a port too, the SSRC does: it must be one of the
  ``a=ssrc`` lines of the peer's SDP, or the SSRC SIPp itself sends with
  in that call, which an echo comes back with.
+ A packet from an address no peer signalled, as behind a NAT, is taken
  if exactly one call was signalled its SSRC.
+ Anything else is dropped, as a guess could give a call the media of
  another. SIPp warns once if that is for want of ``a=ssrc`` lines.

To let a peer that shares a port tell SIPp's calls apart, give it the
SSRCs in the SDP::

      m=audio [rtpstream_audio_port] RTP/AVP 0
      a=rtpmap:0 PCMU/8000
      a=ssrc:[rtpstream_audio_ssrc] cname:sipp

The option implies ``-random_base_ssrc``, so that two SIPps do not use the
same SSRCs. One thread reads each port. The kernel holds what it has not
read yet, up to ``net.core.rmem_max``: raise that for thousands of calls.
The PCAP play actions are not affected: they send from ``[media_port]``,
which is the same for all calls already. They send the captured SSRC, the
same in every call, unless SIPp has ``-pcap_call_ssrc``: see `PCAP Play`_.

:RFC:`8872` (section 4.2.2) discusses RTP sessions that are told apart by
the remote address, or by the SSRCs signalled for them (:RFC:`5576`).


RTP check functionality
```````````````````````

SIPp has support for bidirectional RTP or bidirectional SRTP
checking. This is not detailed in the RST docs, but in a separate PDF,
unfortunately. See:
:download:`rtpcheck_xml_syntax_reference.pdf <rtpcheck_xml_syntax_reference.pdf>`

Pattern 7 is an RTT probe: every 0xAA-filled packet
carries a magic byte, a 64-bit per-call tag and a microsecond send stamp, which
an echoing peer (a UAS ``rtp_echo`` or an SBC media loop) returns
verbatim. The sender times the round trip and reports duplicates,
reordering and loss, even when a B2BUA rewrites the SSRC, sequence number
and timestamp. It needs a payload of at least 13 bytes and an echoing
peer. ``-trace_rtp_rtt`` writes one row per probe stream to ``-rtp_rtt_file``,
and a run summary is printed at exit. ``-rtp_rtt_interval`` (default
250 ms, 0 off) adds a row per probe stream per window, with ``window_ms`` on
every row (0 is the call total). Each row also carries an RFC 3550-style
RTT jitter: the smoothed difference of successive round trips, not
one-way interarrival jitter, and zero until two samples arrive. p95 is
nearest-rank over a histogram of every sample in the window, call or run,
reported as the bucket's upper bound (within 6.25%).
``-trace_probe_tags`` (``-probe_tags_file``) writes, on the echoing
side, one row per call and media with the probe tag it received, the echoed packet
count and the call's Call-ID, so the sender's ``tag -> call`` column
pairs the two legs without a capture.


PCAP Play
`````````

The PCAP play feature makes use of the `PCAP library`_ to replay pre-
recorded RTP streams towards a destination. RTP streams can be
recorded by tools like Wireshark or ``tcpdump``. This allows you to:


+ Play any RTP stream (voice, video, voice+video, out of band
  DTMFs/:RFC:`2833`, T38 fax, ...)
+ Use any codec as the codec is not handled by SIPp
+ Emulate precisely the behavior of any SIP equipment as the pcap play
  will try to replay the RTP stream as it was recorded (limited to the
  performances of the system).
+ Reproduce exactly what has been captured using an IP sniffer like
  Wireshark.


A good example is the UAC with media (uac_pcap) embedded scenario.

SIPp comes with a G711 alaw pre-recorded pcap file and out of band
(:RFC:`2833`) DTMFs in the pcap/ directory. The play_dtmf action
generates such DTMFs for any digits, without a pcap file.

.. warning::
    The PCAP play feature sends the packets from a raw socket, which
    needs root or the CAP_NET_RAW capability, e.g. with
    ``setcap cap_net_raw+ep sipp``.

The packets have the SSRC of the capture, the same in every call, and
play_dtmf makes up one for each play. A peer that tells calls apart by
SSRC needs ``-pcap_call_ssrc``. With it, play_pcap_audio and play_dtmf
send the SSRC that ``[rtpstream_audio_ssrc]`` gives, and play_pcap_video
that of ``[rtpstream_video_ssrc]``, which are the call's own, so that the
SDP can have them::

      m=audio [media_port] RTP/AVP 8
      a=rtpmap:8 PCMA/8000
      a=ssrc:[rtpstream_audio_ssrc] cname:sipp

+ The first RTP packet of the capture has the call's SSRC. Streams with
  other SSRCs in the same capture stay distinct, with SSRCs derived from
  it. The sender's SSRC of captured RTCP changes with them; those in its
  report blocks, and sequence numbers and timestamps, stay as captured.
+ play_pcap_image and play_pcap_text are sent as captured.
+ It is not for captured SRTP: the peer would fail to authenticate it.
+ All SIPps number their SSRCs from the same one: add
  ``-random_base_ssrc`` when a peer has calls of several
  (``-rtp_shared_port`` implies it).


More details on the possible PCAP play actions can be found in the
action reference section.

.. _PCAP library: https://www.tcpdump.org/manpages/pcap.3pcap.html
