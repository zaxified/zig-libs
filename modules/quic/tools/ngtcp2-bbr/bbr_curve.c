/* SPDX-License-Identifier: MIT
 *
 * ngtcp2's BBR on a scripted bottleneck, for src/bbr_vectors.zig. Needs an ngtcp2 checkout (MIT);
 * see README.md here.
 *
 * The link is the one of src/congestion_bbr_link.zig, statement for statement: packets of 1200
 * octets, a sender paced at the controller's rate and held by its window, a link of `rate` octets
 * per second with a queue of `queue` packets (0: without end) that drops what finds it full, an
 * acknowledgement for every second packet that arrives, `rtt` ns after the second one has left the
 * link. A dropped packet is known lost when a later one is acknowledged, or three round trips after
 * the last packet left when nothing later arrives. Every number is an integer.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ngtcp2_bbr.h"
#include "ngtcp2_cc.h"
#include "ngtcp2_conn_stat.h"
#include "ngtcp2_log.h"
#include "ngtcp2_pcg.h"
#include "ngtcp2_rst.h"
#include "ngtcp2_rtb.h"

#define MSS 1200
#define MS 1000000ull
#define SEC 1000000000ull
#define NEVER UINT64_MAX
#define RING (1u << 12)
#define SEED 0x9e3779b97f4a7c15ull

enum { RATE = 1, PAUSE, DROP, MARK };
static const char *const kinds[] = {"", "rate", "pause", "drop", "mark"};

typedef struct { uint64_t at; int kind; uint64_t value; } event;
typedef struct { const char *name; uint64_t rate, rtt, queue, end, every; event ev[8]; } scenario;

static const scenario scenarios[] = {
  /* Startup, Drain, the cycles of ProbeBW, and ProbeRTT after ten seconds. */
  {"steady", 1250003, 40000007, 0, 30000 * MS, 250 * MS, {{0}}},
  /* A queue of 20 packets: Startup overruns it. */
  {"shallow", 6250007, 20000003, 20, 20000 * MS, 200 * MS, {{0}}},
  /* The link loses more than half its rate, and gets it back. */
  {"rate_down", 2500009, 30000011, 60, 30000 * MS, 250 * MS,
   {{8000 * MS, RATE, 1000003}, {20000 * MS, RATE, 2500009}}},
  /* The link becomes four times as fast. */
  {"rate_up", 1000003, 50000017, 0, 25000 * MS, 250 * MS, {{8000 * MS, RATE, 4000037}}},
  /* The application has nothing to send for three seconds, twice. */
  {"pause", 2500009, 30000011, 0, 25000 * MS, 250 * MS,
   {{6000 * MS, PAUSE, 3000 * MS}, {14000 * MS, PAUSE, 3000 * MS}}},
  /* Packets dropped by something else than the queue: a few, then a burst. */
  {"drops", 2500009, 30000011, 0, 20000 * MS, 200 * MS,
   {{3000 * MS, DROP, 3}, {5000 * MS, DROP, 40}, {5100 * MS, DROP, 40}, {9000 * MS, DROP, 1},
    {12000 * MS, DROP, 200}}},
  /* CE marks. */
  {"marks", 2500009, 30000011, 0, 15000 * MS, 200 * MS,
   {{2000 * MS, MARK, 0}, {2005 * MS, MARK, 0}, {4000 * MS, MARK, 0}, {7000 * MS, MARK, 0},
    {7200 * MS, MARK, 0}}},
};

typedef struct { uint64_t sent, arrives; ngtcp2_rtb_entry ent; } packet;
static packet ring[RING];

typedef struct {
  ngtcp2_cc_bbr bbr;
  ngtcp2_rst rst;
  ngtcp2_conn_stat st;
  ngtcp2_pcg32 pcg;
  ngtcp2_log log;
  uint64_t rate, rtt, queue;
  uint64_t now, link_free, next_send, resumes, drop_next;
  int mark_next;
  uint32_t head, tail;
} lnk;

static uint64_t max64(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t min64(uint64_t a, uint64_t b) { return a < b ? a : b; }

static void send_packets(lnk *l) {
  if (l->now < l->resumes) return;
  while (l->st.bytes_in_flight + MSS <= l->st.cwnd && l->now >= l->next_send) {
    ngtcp2_cc_pkt pkt;
    packet *p;
    uint64_t per, waiting;
    if (l->tail - l->head == RING) abort();
    p = &ring[l->tail++ % RING];
    memset(p, 0, sizeof(*p));
    p->sent = l->now;
    p->ent.ts = l->now;
    p->ent.pktlen = MSS;
    p->ent.flags = NGTCP2_RTB_ENTRY_FLAG_ACK_ELICITING;
    l->bbr.cc.on_pkt_sent(&l->bbr.cc, &l->st,
                          ngtcp2_cc_pkt_init(&pkt, 0, MSS, NGTCP2_PKTNS_ID_APPLICATION, l->now, 0, 0, 0));
    l->st.bytes_in_flight += MSS;
    ngtcp2_rst_on_pkt_sent(&l->rst, &p->ent, &l->st, 0);
    per = (uint64_t)MSS * SEC / l->rate;
    waiting = l->link_free > l->now ? (l->link_free - l->now + per - 1) / per : 0;
    if (l->drop_next != 0 || (l->queue != 0 && waiting >= l->queue)) {
      if (l->drop_next != 0) --l->drop_next;
      p->arrives = NEVER;
    } else {
      l->link_free = max64(l->link_free, l->now) + per;
      p->arrives = l->link_free + l->rtt;
    }
    /* Octets per second, as the other side of the comparison has it. */
    l->next_send = max64(l->next_send, l->now) + (uint64_t)MSS * SEC / ((SEC << 10) / l->st.pacing_interval_m);
  }
  if (l->st.bytes_in_flight + MSS > l->st.cwnd) l->rst.is_cwnd_limited = 1;
}

/* The last of the packets that the next acknowledgement is for; -1: none will arrive. */
static int64_t last_acked(const lnk *l) {
  int64_t found = -1;
  for (uint32_t i = l->head; i != l->tail; ++i) {
    if (ring[i % RING].arrives == NEVER) continue;
    if (found >= 0) return i;
    found = i;
  }
  return found;
}

static uint64_t ack_time(const lnk *l) {
  int64_t i;
  if (l->head == l->tail) return NEVER;
  i = last_acked(l);
  if (i >= 0) return ring[(uint32_t)i % RING].arrives;
  return ring[(l->tail - 1) % RING].sent + 3 * l->rtt;
}

static void acknowledge(lnk *l) {
  ngtcp2_cc *cc = &l->bbr.cc;
  int64_t last = last_acked(l);
  uint32_t end = last >= 0 ? (uint32_t)last + 1 : l->tail;
  uint64_t newest_lost = NEVER, lost = 0, delivered = 0;
  ngtcp2_cc_ack ack;

  memset(&ack, 0, sizeof(ack));
  ack.largest_pkt_sent_ts = ack.latest_acked_pkt_sent_ts = UINT64_MAX;
  ack.rtt = ack.latest_rtt = UINT64_MAX;
  ngtcp2_rst_reset_rate_sample(&l->rst, &l->st);

  for (uint32_t i = end; i != l->head;) {
    ngtcp2_cc_pkt pkt;
    packet *p = &ring[--i % RING];
    if (p->arrives != NEVER) continue;
    if (newest_lost == NEVER) {
      newest_lost = p->sent;
      cc->on_loss_recovery_start(cc, &l->st, p->sent);
    }
    l->st.bytes_in_flight -= MSS;
    lost += MSS;
    l->rst.lost += MSS;
    cc->on_pkt_lost(cc, &l->st,
                    ngtcp2_cc_pkt_init(&pkt, 0, MSS, NGTCP2_PKTNS_ID_APPLICATION, p->sent, p->ent.rst.lost,
                                       p->ent.rst.tx_in_flight, p->ent.rst.is_app_limited),
                    l->now);
  }

  for (uint32_t i = l->head; i != end; ++i) {
    packet *p = &ring[i % RING];
    if (p->arrives == NEVER) continue;
    delivered += MSS;
    ngtcp2_rst_update_rate_sample(&l->rst, &p->ent, l->now);
  }
  l->st.bytes_in_flight -= delivered;
  l->head = end;

  if (lost) {
    ack.bytes_lost = lost;
    ack.latest_lost_cc_pkt_sent_ts = newest_lost;
    cc->congestion_event(cc, &l->st, newest_lost, &ack, l->now);
  }
  if (last >= 0) {
    const packet *p = &ring[(uint32_t)last % RING];
    l->st.latest_rtt = l->now - p->sent;
    l->st.min_rtt = min64(l->st.min_rtt, l->st.latest_rtt);
    ngtcp2_rst_on_ack_recv(&l->rst, &l->st);
    ack.bytes_delivered = delivered;
    ack.pkt_delivered = p->ent.rst.delivered;
    ack.largest_pkt_sent_ts = ack.latest_acked_pkt_sent_ts = p->sent;
    ack.rtt = ack.latest_rtt = l->st.latest_rtt;
    ack.ecn_ce = l->mark_next;
    l->mark_next = 0;
    cc->on_ack_recv(cc, &l->st, &ack, l->now);
  }
  /* A sender without data says so every time it looks. */
  if (l->now < l->resumes) l->rst.app_limited = max64(l->rst.delivered + l->st.bytes_in_flight, 1);
}

static char state_of(const ngtcp2_cc_bbr *bbr) {
  switch (bbr->state) {
  case NGTCP2_BBR_STATE_STARTUP: return 'S';
  case NGTCP2_BBR_STATE_DRAIN: return 'D';
  case NGTCP2_BBR_STATE_PROBE_BW_DOWN: return 'd';
  case NGTCP2_BBR_STATE_PROBE_BW_CRUISE: return 'c';
  case NGTCP2_BBR_STATE_PROBE_BW_REFILL: return 'r';
  case NGTCP2_BBR_STATE_PROBE_BW_UP: return 'u';
  case NGTCP2_BBR_STATE_PROBE_RTT: return 'p';
  default: return '?';
  }
}

static const char head[] =
  "// SPDX-License-Identifier: MIT\n"
  "\n"
  "//! ngtcp2's BBR on the scripted link of `congestion_bbr_link.zig`: the output of `tools/ngtcp2-bbr`\n"
  "//! with ngtcp2 %s (MIT). `congestion_bbr_vectors_test.zig` runs the same link with our controller.\n"
  "//! Do not edit.\n"
  "\n"
  "const link = @import(\"congestion_bbr_link.zig\");\n"
  "\n"
  "/// `rate` in octets per second, times in nanoseconds. One sample after the first acknowledgement at\n"
  "/// or after each multiple of `every`: the state (S Startup, D Drain, d c r u the four of ProbeBW:\n"
  "/// down, cruise, refill, up, p ProbeRTT), the window, and the rate the controller takes the path to\n"
  "/// have.\n"
  "pub const Curve = struct {\n"
  "    name: []const u8,\n"
  "    rate: u64,\n"
  "    rtt: u64,\n"
  "    queue: u64,\n"
  "    end: u64,\n"
  "    every: u64,\n"
  "    events: []const link.Event,\n"
  "    states: []const u8,\n"
  "    windows: []const u64,\n"
  "    rates: []const u64,\n"
  "};\n"
  "\n"
  "pub const curves = [_]Curve{\n";

int main(int argc, char **argv) {
  static uint64_t windows[1024], rates[1024];
  static char states[1025];

  printf(head, argc > 1 ? argv[1] : "of an unnamed version");

  for (size_t k = 0; k < sizeof(scenarios) / sizeof(scenarios[0]); ++k) {
    const scenario *sc = &scenarios[k];
    lnk l;
    size_t ei = 0, samples = 0;
    uint64_t next_sample = 0;

    memset(&l, 0, sizeof(l));
    l.rate = sc->rate;
    l.rtt = sc->rtt;
    l.queue = sc->queue;
    l.now = MS;
    ngtcp2_rst_init(&l.rst);
    ngtcp2_pcg32_init(&l.pcg, SEED);
    l.st.cwnd = 10 * MSS;
    l.st.ssthresh = UINT64_MAX;
    l.st.congestion_recovery_start_ts = UINT64_MAX;
    l.st.max_tx_udp_payload_size = MSS;
    /* The round trip is known from the handshake, as it is when data begins to flow. */
    l.st.first_rtt_sample_ts = 0;
    l.st.smoothed_rtt = sc->rtt;
    l.st.min_rtt = UINT64_MAX;
    for (int i = 0; i < NGTCP2_PKTNS_ID_MAX; ++i) l.st.last_tx_pkt_ts[i] = UINT64_MAX;
    ngtcp2_cc_bbr_init(&l.bbr, &l.log, &l.st, &l.rst, l.now, &l.pcg);

    while (1) {
      uint64_t t_ack, t_send, t;
      while (ei < 8 && sc->ev[ei].kind && l.now >= sc->ev[ei].at) {
        const event *e = &sc->ev[ei++];
        switch (e->kind) {
        case RATE: l.rate = e->value; break;
        case PAUSE:
          l.resumes = l.now + e->value;
          l.rst.app_limited = max64(l.rst.delivered + l.st.bytes_in_flight, 1);
          break;
        case DROP: l.drop_next += e->value; break;
        case MARK: l.mark_next = 1; break;
        }
      }
      send_packets(&l);
      t_ack = ack_time(&l);
      t_send = l.now < l.resumes ? l.resumes : l.st.bytes_in_flight + MSS <= l.st.cwnd ? l.next_send : NEVER;
      t = max64(l.now, min64(t_ack, t_send));
      if (t > sc->end) break;
      l.now = t;
      if (t_ack > t_send) continue;
      acknowledge(&l);
      if (l.now >= next_sample) {
        if (samples == 1024) abort();
        windows[samples] = l.st.cwnd;
        rates[samples] = l.bbr.bw;
        states[samples++] = state_of(&l.bbr);
        next_sample = l.now - l.now % sc->every + sc->every;
      }
    }
    states[samples] = 0;

    printf("    .{ .name = \"%s\", .rate = %" PRIu64 ", .rtt = %" PRIu64 ", .queue = %" PRIu64 ", .end = %" PRIu64
           ", .every = %" PRIu64 ", .events = &.{",
           sc->name, sc->rate, sc->rtt, sc->queue, sc->end, sc->every);
    for (size_t i = 0; i < 8 && sc->ev[i].kind; ++i)
      printf("%s.{ .at = %" PRIu64 ", .kind = .%s, .value = %" PRIu64 " }", i ? ", " : " ", sc->ev[i].at,
             kinds[sc->ev[i].kind], sc->ev[i].value);
    printf("%s}, .states = \"%s\", .windows = &.{", sc->ev[0].kind ? " " : "", states);
    for (size_t i = 0; i < samples; ++i) printf(" %" PRIu64 ",", windows[i]);
    printf(" }, .rates = &.{");
    for (size_t i = 0; i < samples; ++i) printf(" %" PRIu64 ",", rates[i]);
    printf(" } },\n");
  }
  printf("};\n");
  return 0;
}
