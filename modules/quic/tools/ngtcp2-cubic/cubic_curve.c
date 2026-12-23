/* SPDX-License-Identifier: MIT
 *
 * Window curves of ngtcp2's CUBIC with HyStart++ on a scripted bottleneck, for
 * src/cubic_vectors.zig. Needs an ngtcp2 checkout (MIT); see README.md here.
 *
 * The model, which congestion_vectors_test.zig repeats: packets of 1200 octets, a link of `rate`
 * octets per second with an endless queue, an ACK for every second packet that arrives `rtt` ns
 * after the second one has left the link. The sender fills its window at once. Every number is an
 * integer.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ngtcp2_cc.h"
#include "ngtcp2_conn_stat.h"
#include "ngtcp2_log.h"
#include "ngtcp2_rst.h"

#define MSS 1200
#define MS 1000000ull
#define RING (1u << 20)

typedef struct { uint64_t sent, arrives, delivered; } packet;
static packet ring[RING];

/* kind: 1 loss, 2 persistent congestion, 3 nothing to send for `span` */
typedef struct { uint64_t at; int kind; uint64_t span; } event;
typedef struct { const char *name; uint64_t rate, rtt, end, every; event ev[12]; } scenario;

static const scenario scenarios[] = {
  {"hystart", 12500000, 40 * MS, 20000 * MS, 100 * MS, {{0}}},
  {"long", 1250000000, 100 * MS, 60000 * MS, 500 * MS,
   {{600 * MS, 1, 0}, {9000 * MS, 1, 0}, {30000 * MS, 1, 0}}},
  {"friendly", 125000000, 10 * MS, 12000 * MS, 100 * MS,
   {{45 * MS, 1, 0}, {80 * MS, 1, 0}, {2000 * MS, 1, 0}, {4000 * MS, 1, 0}, {8000 * MS, 1, 0}}},
  {"fast_convergence", 125000000, 50 * MS, 30000 * MS, 250 * MS,
   {{400 * MS, 1, 0}, {1000 * MS, 1, 0}, {1600 * MS, 1, 0}, {15000 * MS, 1, 0}}},
  {"idle", 125000000, 50 * MS, 30000 * MS, 250 * MS,
   {{400 * MS, 1, 0}, {5000 * MS, 3, 8000 * MS}}},
  {"persistent", 125000000, 50 * MS, 20000 * MS, 250 * MS,
   {{400 * MS, 1, 0}, {5000 * MS, 2, 0}}},
};

int main(void) {
  for (size_t k = 0; k < sizeof(scenarios) / sizeof(scenarios[0]); ++k) {
    const scenario *sc = &scenarios[k];
    ngtcp2_log log;
    ngtcp2_rst rst;
    ngtcp2_conn_stat st;
    ngtcp2_cc_cubic cc;
    uint64_t now = MS, link_free = 0, next_sample = 0, resume = 0;
    uint32_t head = 0, tail = 0;
    size_t ei = 0;

    memset(&log, 0, sizeof(log));
    memset(&st, 0, sizeof(st));
    ngtcp2_rst_init(&rst);
    st.cwnd = 10 * MSS;
    st.ssthresh = UINT64_MAX;
    st.congestion_recovery_start_ts = UINT64_MAX;
    st.max_tx_udp_payload_size = MSS;
    st.smoothed_rtt = 333 * MS;
    for (int i = 0; i < NGTCP2_PKTNS_ID_MAX; ++i) st.last_tx_pkt_ts[i] = UINT64_MAX;
    ngtcp2_cc_cubic_init(&cc, &log, &st, &rst);

    printf("    .{ .name = \"%s\", .rate = %" PRIu64 ", .rtt = %" PRIu64 ", .end = %" PRIu64
           ", .every = %" PRIu64 ", .events = &.{", sc->name, sc->rate, sc->rtt, sc->end, sc->every);
    for (size_t i = 0; i < 12 && sc->ev[i].kind; ++i)
      printf("%s.{ .at = %" PRIu64 ", .kind = .%s, .span = %" PRIu64 " }", i ? ", " : " ", sc->ev[i].at,
             sc->ev[i].kind == 1 ? "loss" : sc->ev[i].kind == 2 ? "persistent" : "pause", sc->ev[i].span);
    printf("%s}, .windows = &.{", sc->ev[0].kind ? " " : "");

    while (1) {
      /* Send. */
      if (now >= resume) {
        while (st.bytes_in_flight + MSS <= st.cwnd) {
          ngtcp2_cc_pkt pkt;
          packet *p = &ring[tail++ % RING];
          if (tail - head >= RING) abort();
          memset(&pkt, 0, sizeof(pkt));
          pkt.pktlen = MSS;
          pkt.sent_ts = now;
          cc.cc.on_pkt_sent(&cc.cc, &st, &pkt);
          link_free = (link_free > now ? link_free : now) + (uint64_t)MSS * 1000000000ull / sc->rate;
          p->sent = now;
          p->arrives = link_free + sc->rtt;
          p->delivered = rst.delivered;
          st.last_tx_pkt_ts[NGTCP2_PKTNS_ID_APPLICATION] = now;
          st.bytes_in_flight += MSS;
        }
      }
      if (head == tail) { now = resume; continue; }

      /* The next ACK: two packets, or what is left. */
      uint64_t n = tail - head >= 2 ? 2 : 1;
      packet last = ring[(head + n - 1) % RING];
      now = last.arrives > now ? last.arrives : now;
      if (now > sc->end) break;
      head += (uint32_t)n;
      st.bytes_in_flight -= n * MSS;
      rst.delivered += n * MSS;
      rst.delivered_ts = now;
      st.latest_rtt = now - last.sent;
      st.smoothed_rtt = st.smoothed_rtt == 333 * MS ? st.latest_rtt : (7 * st.smoothed_rtt + st.latest_rtt) / 8;

      ngtcp2_cc_ack ack;
      memset(&ack, 0, sizeof(ack));
      ack.bytes_delivered = n * MSS;
      ack.pkt_delivered = last.delivered;
      ack.largest_pkt_sent_ts = ack.latest_acked_pkt_sent_ts = last.sent;
      ack.rtt = ack.latest_rtt = st.latest_rtt;
      /* The rate sample only lowers the threshold of a sender that uses less than half its window. */
      rst.rs.delivered = UINT64_MAX / 4;

      if (ei < 12 && sc->ev[ei].kind && now >= sc->ev[ei].at) {
        if (sc->ev[ei].kind == 3) {
          resume = now + sc->ev[ei].span;
        } else {
          cc.cc.congestion_event(&cc.cc, &st, last.sent, &ack, now);
          if (sc->ev[ei].kind == 2) cc.cc.on_persistent_congestion(&cc.cc, &st, now);
        }
        ++ei;
      }
      cc.cc.on_ack_recv(&cc.cc, &st, &ack, now);

      if (now >= next_sample) {
        printf(" %" PRIu64 ",", st.cwnd);
        next_sample = now - now % sc->every + sc->every;
      }
    }
    printf(" } },\n");
  }
  return 0;
}
