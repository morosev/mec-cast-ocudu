// SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "ocudu/mec_cast_trace/mec_cast_trace.h"
#include "ocudu/adt/mpmc_queue.h"
#include "ocudu/ran/slot_point.h"
#include "ocudu/ran/slot_point_extended.h"
#include "ocudu/scheduler/result/sched_result.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <pthread.h>
#include <random>
#include <sys/socket.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <vector>

using namespace ocudu;
using namespace mec_cast_trace;

std::atomic<uint8_t> mec_cast_trace::detail::active_layers{0};

// --- the record layouts of format.md, v1 ------------------------------------------------------------------------
// Little-endian by the host's byte order: odu and ocu run on x86_64 and arm64 only.
static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the trace records are little-endian");

namespace {

enum rec_type : uint16_t {
  T_STREAM      = 1,
  T_SLOT_CLOCK  = 2,
  T_DL_GRANT    = 3,
  T_UL_GRANT    = 4,
  T_DL_GRANT_LC = 5,
  T_CRC         = 6,
  T_HARQ_ACK    = 7,
  T_SR          = 8,
  T_BSR         = 9,
  T_PHR         = 10,
  T_MAC_SDU     = 11,
  T_DU_BEARER   = 12,
  T_PDCP_UL     = 13,
  T_PDCP_DL     = 14,
  T_CU_BEARER   = 15,
  T_DROPS       = 16,
  T_PUSCH_PHY   = 17,
};

constexpr uint8_t F_RBG  = 0x01;
constexpr uint8_t F_OLLA = 0x02;
constexpr uint8_t F_SINR = 0x04;
constexpr uint8_t F_FP   = 0x08;
constexpr uint8_t F_EVM  = 0x10;
constexpr uint8_t F_TA   = 0x20;

#pragma pack(push, 4)
struct hdr_t {
  uint16_t type;
  uint16_t len;
  uint16_t ue;
  uint8_t  cell;
  uint8_t  flags;
  int64_t  t_ns;
};
struct slot_t {
  uint16_t sfn;
  uint8_t  slot;
  uint8_t  mu;
};
struct stream_rec {
  hdr_t    h;
  uint8_t  source, version, nof_cells, pad;
  uint32_t pid;
  char     build[32];
};
struct slot_clock_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t hfn, pad;
};
struct grant_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, new_data, rv, nof_retx, k, order;
  uint16_t prb_start, prb_len;
  uint8_t  sym_start, sym_len, mcs, mcs_table, layers, pad;
  int16_t  olla_cdb;
  uint32_t tbs, pending;
};
struct grant_lc_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, lcid;
  uint32_t bytes;
};
struct crc_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, ok;
  int16_t  sinr_cdb;
  uint16_t pad;
};
struct harq_ack_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, ack;
};
struct sr_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti, pad;
};
struct bsr_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  kind, lcg;
  uint32_t bytes;
};
struct phr_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  int8_t   ph_db, pcmax_dbm;
};
struct mac_sdu_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, dir, lcid, snap_len;
  uint16_t len;
  uint8_t  snap[16];
};
struct du_bearer_rec {
  hdr_t    h;
  uint16_t rnti;
  uint8_t  drb, lcid, rlc_mode, rlc_sn_bits;
  uint16_t pad;
  uint32_t f1u_ul_teid, f1u_dl_teid;
};
struct pdcp_rec {
  hdr_t    h;
  uint8_t  drb, sn_bits, discarded, pad;
  uint32_t count, sdu_len, pad2;
  int64_t  t_rx_ns;
  uint64_t fp;
};
struct cu_bearer_rec {
  hdr_t    h;
  uint8_t  pdu_session, drb;
  uint16_t pad;
  uint32_t n3_local_teid, n3_peer_teid, f1u_ul_teid, f1u_dl_teid;
};
struct drops_rec {
  hdr_t    h;
  uint16_t ring, pad;
  uint32_t dropped, pushed;
};
struct pusch_phy_rec {
  hdr_t    h;
  slot_t   s;
  uint16_t rnti;
  uint8_t  harq_id, crc_ok;
  uint16_t nof_cb, nof_cb_decoded, ldpc_iters_x100;
  uint8_t  ldpc_iters_max, pad;
  int16_t  sinr_cdb;
  uint16_t evm_x1000;
  int32_t  ta_ns;
  int64_t  t_start_ns;
};
struct datagram_hdr {
  char     magic[4];
  uint8_t  version, source;
  uint16_t nof_records;
  uint32_t stream_id, seq;
  int64_t  t_ns;
};
#pragma pack(pop)

// The sizes of records.py; record_vectors.json's "sizes".
static_assert(sizeof(hdr_t) == 16);
static_assert(sizeof(stream_rec) == 56);
static_assert(sizeof(slot_clock_rec) == 24);
static_assert(sizeof(grant_rec) == 48);
static_assert(sizeof(grant_lc_rec) == 28);
static_assert(sizeof(crc_rec) == 28);
static_assert(sizeof(harq_ack_rec) == 24);
static_assert(sizeof(sr_rec) == 24);
static_assert(sizeof(bsr_rec) == 28);
static_assert(sizeof(phr_rec) == 24);
static_assert(sizeof(mac_sdu_rec) == 44);
static_assert(sizeof(du_bearer_rec) == 32);
static_assert(sizeof(pdcp_rec) == 48);
static_assert(sizeof(cu_bearer_rec) == 36);
static_assert(sizeof(drops_rec) == 28);
static_assert(sizeof(pusch_phy_rec) == 48);
static_assert(offsetof(pusch_phy_rec, t_start_ns) == 40);
static_assert(sizeof(datagram_hdr) == 24);
static_assert(offsetof(pdcp_rec, t_rx_ns) == 32 and offsetof(pdcp_rec, fp) == 40);

/// One queue element: any record, its length in its header.
struct slot64 {
  alignas(8) uint8_t b[64];
};

enum channel : unsigned { CH_SCHED = 0, CH_MAC = 1, CH_PDCP = 2, CH_BEARER = 3, CH_PHY = 4, NOF_CHANNELS = 5 };

using queue_t = concurrent_queue<slot64, concurrent_queue_policy::lockfree_mpmc>;

struct counters {
  std::atomic<uint32_t> pushed{0};
  std::atomic<uint32_t> dropped{0};
};

// Never freed: a hook racing close() may still push.
std::array<queue_t*, NOF_CHANNELS> queues{};
std::array<counters, NOF_CHANNELS> stats;

template <typename R>
void push(channel ch, R& r, uint16_t type)
{
  static_assert(sizeof(R) <= sizeof(slot64) and sizeof(R) % 4 == 0);
  r.h.type = type;
  r.h.len  = sizeof(R);
  slot64 s;
  std::memcpy(s.b, &r, sizeof(R));
  if (queues[ch]->try_push(s)) {
    stats[ch].pushed.fetch_add(1, std::memory_order_relaxed);
  } else {
    stats[ch].dropped.fetch_add(1, std::memory_order_relaxed);
  }
}

// The latest bearer records, repeated every second with their original t_ns, so that a collector started after
// the bearers were set up still learns them. Bearer setup is rare and runs on control paths, so a mutex is fine.
struct bearer_entry {
  bool     used = false;
  uint16_t type = 0;
  uint16_t ue   = 0;
  uint8_t  drb  = 0;
  slot64   rec{};
};
std::mutex                   bearer_mutex;
std::array<bearer_entry, 64> bearer_table;
unsigned                     bearer_next = 0;

void remember_bearer(uint16_t type, uint16_t ue, uint8_t drb, const void* rec, size_t len)
{
  std::lock_guard<std::mutex> lock(bearer_mutex);
  bearer_entry*               e = nullptr;
  for (auto& b : bearer_table) {
    if (b.used and b.type == type and b.ue == ue and b.drb == drb) {
      e = &b;
      break;
    }
  }
  if (e == nullptr) {
    // A free entry, or else the oldest one.
    e           = &bearer_table[bearer_next];
    bearer_next = (bearer_next + 1) % bearer_table.size();
  }
  e->used = true;
  e->type = type;
  e->ue   = ue;
  e->drb  = drb;
  std::memcpy(e->rec.b, rec, len);
}

template <typename R>
R make(uint16_t ue, uint8_t cell, uint8_t flags = 0)
{
  R r{};
  r.h.ue    = ue;
  r.h.cell  = cell;
  r.h.flags = flags;
  r.h.t_ns  = now_ns();
  return r;
}

slot_t slot_of(const slot_point& sl)
{
  if (not sl.valid()) {
    return {0xffff, 0, 0};
  }
  return {
      static_cast<uint16_t>(sl.sfn()), static_cast<uint8_t>(sl.slot_index()), static_cast<uint8_t>(sl.numerology())};
}

int16_t cdb(float db)
{
  float v = std::round(db * 100.0F);
  return static_cast<int16_t>(std::max(-32768.0F, std::min(32767.0F, v)));
}

// --- the sender -------------------------------------------------------------------------------------------------

class sender
{
public:
  sender(source src_, const config& cfg_, const std::string& build_) : src(src_), cfg(cfg_)
  {
    std::strncpy(build, build_.c_str(), sizeof(build));
    std::random_device rd;
    stream_id = (static_cast<uint32_t>(rd()) << 1U) ^ static_cast<uint32_t>(rd());
    buf.resize(std::max(256U, std::min(cfg.max_datagram, 65000U)));

    fd              = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    dest.sin_family = AF_INET;
    dest.sin_port   = htons(cfg.port);
    if (fd < 0 or ::inet_pton(AF_INET, cfg.addr.c_str(), &dest.sin_addr) != 1) {
      ::fprintf(stderr, "mec_cast_trace: cannot send to %s:%u; the exporter stays off\n", cfg.addr.c_str(), cfg.port);
      ok = false;
      return;
    }
    ok     = true;
    thread = std::thread([this]() { run(); });
  }

  ~sender() { stop(); }

  bool ok = false;

  void stop()
  {
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (stopping) {
        return;
      }
      stopping = true;
    }
    cvar.notify_one();
    if (thread.joinable()) {
      thread.join();
    }
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }

private:
  void run()
  {
    ::pthread_setname_np(::pthread_self(), "mec_cast_trace");
    auto period  = std::chrono::milliseconds(std::max(1U, cfg.flush_period_ms));
    auto next_1s = std::chrono::steady_clock::now();
    for (;;) {
      bool last;
      {
        std::unique_lock<std::mutex> lock(mutex);
        cvar.wait_for(lock, period, [this]() { return stopping; });
        last = stopping;
      }
      if (std::chrono::steady_clock::now() >= next_1s) {
        next_1s += std::chrono::seconds(1);
        add_stream_and_drops();
      }
      drain();
      flush();
      if (last) {
        return;
      }
    }
  }

  void add_stream_and_drops()
  {
    auto st      = make<stream_rec>(no_ue, no_cell);
    st.h.type    = T_STREAM;
    st.h.len     = sizeof(st);
    st.source    = static_cast<uint8_t>(src);
    st.version   = 1;
    st.nof_cells = 0;
    st.pid       = static_cast<uint32_t>(::getpid());
    std::memcpy(st.build, build, sizeof(st.build));
    add(&st, sizeof(st));
    for (unsigned ch = 0; ch != NOF_CHANNELS; ++ch) {
      auto d    = make<drops_rec>(no_ue, no_cell);
      d.h.type  = T_DROPS;
      d.h.len   = sizeof(d);
      d.ring    = static_cast<uint16_t>(ch);
      d.dropped = stats[ch].dropped.load(std::memory_order_relaxed);
      d.pushed  = stats[ch].pushed.load(std::memory_order_relaxed);
      add(&d, sizeof(d));
    }
    std::array<slot64, std::tuple_size<decltype(bearer_table)>::value> again;
    size_t                                                             n = 0;
    {
      std::lock_guard<std::mutex> lock(bearer_mutex);
      for (const auto& b : bearer_table) {
        if (b.used) {
          again[n++] = b.rec;
        }
      }
    }
    for (size_t i = 0; i != n; ++i) {
      uint16_t len;
      std::memcpy(&len, again[i].b + 2, sizeof(len));
      add(again[i].b, len);
    }
  }

  void drain()
  {
    slot64 s;
    for (unsigned ch = 0; ch != NOF_CHANNELS; ++ch) {
      // Bounded, so a producer faster than the sender cannot keep it here.
      for (unsigned n = 0; n != cfg.queue_size and queues[ch]->try_pop(s); ++n) {
        uint16_t len;
        std::memcpy(&len, s.b + 2, sizeof(len));
        add(s.b, len);
      }
    }
  }

  void add(const void* rec, size_t len)
  {
    if (used + len > buf.size()) {
      flush();
    }
    std::memcpy(buf.data() + used, rec, len);
    used += len;
    ++nof_records;
  }

  void flush()
  {
    if (nof_records == 0) {
      return;
    }
    datagram_hdr h{};
    std::memcpy(h.magic, "MCTR", 4);
    h.version     = 1;
    h.source      = static_cast<uint8_t>(src);
    h.nof_records = nof_records;
    h.stream_id   = stream_id;
    h.seq         = seq++;
    h.t_ns        = now_ns();
    std::memcpy(buf.data(), &h, sizeof(h));
    // Best effort: a failed send is a lost datagram, which the collector sees as a gap in seq.
    (void)::sendto(fd, buf.data(), used, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    used        = sizeof(datagram_hdr);
    nof_records = 0;
  }

  const source            src;
  const config            cfg;
  char                    build[32] = {};
  uint32_t                stream_id = 0;
  uint32_t                seq       = 0;
  int                     fd        = -1;
  sockaddr_in             dest{};
  std::vector<uint8_t>    buf;
  size_t                  used        = sizeof(datagram_hdr);
  uint16_t                nof_records = 0;
  std::thread             thread;
  std::mutex              mutex;
  std::condition_variable cvar;
  bool                    stopping = false;
};

std::unique_ptr<sender> the_sender;

// The DL TB of mac_sdu_dl, set by dl_tb_scope on the cell strand's thread for one synchronous call.
struct dl_tb_ctx {
  bool     set = false;
  uint8_t  cell;
  uint16_t ue, rnti;
  slot_t   s;
  uint8_t  harq_id;
};
thread_local dl_tb_ctx dl_tb;

void mac_sdu(channel        ch,
             uint8_t        cell,
             uint16_t       ue,
             uint16_t       rnti,
             slot_t         s,
             uint8_t        harq_id,
             uint8_t        dir,
             uint8_t        lcid,
             uint32_t       len,
             const uint8_t* snap,
             size_t         snap_len)
{
  auto r     = make<mac_sdu_rec>(ue, cell);
  r.s        = s;
  r.rnti     = rnti;
  r.harq_id  = harq_id;
  r.dir      = dir;
  r.lcid     = lcid;
  r.snap_len = static_cast<uint8_t>(std::min<size_t>({snap_len, len, sizeof(r.snap)}));
  r.len      = static_cast<uint16_t>(std::min<uint32_t>(len, 0xffff));
  std::memcpy(r.snap, snap, r.snap_len);
  push(ch, r, T_MAC_SDU);
}

} // namespace

// --- the API ----------------------------------------------------------------------------------------------------

int64_t mec_cast_trace::now_ns()
{
  timespec ts;
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

int64_t mec_cast_trace::steady_to_realtime_ns(int64_t steady_ns)
{
  int64_t steady_now =
      std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
  return now_ns() - (steady_now - steady_ns);
}

void mec_cast_trace::init(source src, const config& cfg, const std::string& build)
{
  if (not cfg.enabled or the_sender != nullptr) {
    return;
  }
  for (auto& q : queues) {
    if (q == nullptr) {
      q = new queue_t(std::max(64U, cfg.queue_size));
    }
  }
  the_sender = std::make_unique<sender>(src, cfg, build);
  if (not the_sender->ok) {
    the_sender.reset();
    return;
  }
  uint8_t l = 0;
  l |= cfg.sched ? static_cast<uint8_t>(layer::sched) : 0;
  l |= cfg.mac ? static_cast<uint8_t>(layer::mac) : 0;
  l |= cfg.pdcp ? static_cast<uint8_t>(layer::pdcp) : 0;
  l |= cfg.bearer ? static_cast<uint8_t>(layer::bearer) : 0;
  l |= cfg.phy ? static_cast<uint8_t>(layer::phy) : 0;
  detail::active_layers.store(l, std::memory_order_release);
  ::fprintf(
      stdout, "mec_cast_trace: sending trace records to %s:%u (stream layers 0x%x)\n", cfg.addr.c_str(), cfg.port, l);
}

void mec_cast_trace::close()
{
  detail::active_layers.store(0, std::memory_order_release);
  if (the_sender != nullptr) {
    the_sender->stop();
    the_sender.reset();
  }
}

void mec_cast_trace::slot_clock(uint8_t cell, const slot_point_extended& sl, int64_t slot_t_ns)
{
  // One per frame: 100 a second per cell.
  if (sl.slot_index() != 0) {
    return;
  }
  auto r   = make<slot_clock_rec>(no_ue, cell);
  r.h.t_ns = slot_t_ns;
  r.s      = slot_of(sl.without_hyper_sfn());
  r.hfn    = static_cast<uint16_t>(sl.hyper_sfn());
  push(CH_SCHED, r, T_SLOT_CLOCK);
}

void mec_cast_trace::sched_result_grants(uint8_t cell, const slot_point& sl_tx, const sched_result& res)
{
  const slot_t  s     = slot_of(sl_tx);
  const int64_t t_ns  = now_ns();
  uint8_t       order = 0;
  for (const dl_msg_alloc& g : res.dl.ue_grants) {
    const pdsch_information& p = g.pdsch_cfg;
    if (p.codewords.empty()) {
      continue;
    }
    const pdsch_codeword& cw = p.codewords[0];
    grant_rec             r{};
    r.h.ue     = static_cast<uint16_t>(g.context.ue_index);
    r.h.cell   = cell;
    r.h.t_ns   = t_ns;
    r.s        = s;
    r.rnti     = static_cast<uint16_t>(p.rnti);
    r.harq_id  = static_cast<uint8_t>(p.harq_id);
    r.new_data = cw.new_data ? 1 : 0;
    r.rv       = cw.rv_index;
    r.nof_retx = g.context.nof_retxs;
    r.k        = g.context.k1;
    r.order    = order++;
    if (p.rbs.is_type1()) {
      r.prb_start = p.rbs.type1().start();
      r.prb_len   = p.rbs.type1().length();
    } else if (p.rbs.type0().any()) {
      r.h.flags |= F_RBG;
      int lo      = p.rbs.type0().find_lowest(true);
      int hi      = p.rbs.type0().find_highest(true);
      r.prb_start = static_cast<uint16_t>(lo);
      r.prb_len   = static_cast<uint16_t>(hi - lo + 1);
    }
    r.sym_start = p.symbols.start();
    r.sym_len   = p.symbols.length();
    r.mcs       = static_cast<uint8_t>(cw.mcs_index);
    r.mcs_table = static_cast<uint8_t>(p.mcs_table);
    r.layers    = static_cast<uint8_t>(p.nof_layers);
    if (g.context.olla_offset.has_value()) {
      r.h.flags |= F_OLLA;
      r.olla_cdb = cdb(*g.context.olla_offset);
    }
    r.tbs     = static_cast<uint32_t>(cw.tb_size_bytes.value());
    r.pending = g.context.buffer_occupancy;
    push(CH_SCHED, r, T_DL_GRANT);

    if (not g.tb_list.empty()) {
      for (const dl_msg_lc_info& lc : g.tb_list[0].lc_chs_to_sched) {
        if (not lc.lcid.is_sdu()) {
          continue;
        }
        grant_lc_rec l{};
        l.h       = r.h;
        l.h.flags = 0;
        l.s       = s;
        l.rnti    = r.rnti;
        l.harq_id = r.harq_id;
        l.lcid    = static_cast<uint8_t>(lc.lcid.value());
        l.bytes   = lc.sched_bytes;
        push(CH_SCHED, l, T_DL_GRANT_LC);
      }
    }
  }

  order = 0;
  for (const ul_sched_info& g : res.ul.puschs) {
    const pusch_information& p = g.pusch_cfg;
    grant_rec                r{};
    r.h.ue     = static_cast<uint16_t>(g.context.ue_index);
    r.h.cell   = cell;
    r.h.t_ns   = t_ns;
    r.s        = s;
    r.rnti     = static_cast<uint16_t>(p.rnti);
    r.harq_id  = static_cast<uint8_t>(p.harq_id);
    r.new_data = p.new_data ? 1 : 0;
    r.rv       = p.rv_index;
    r.nof_retx = g.context.nof_retxs;
    r.k        = g.context.k2;
    r.order    = order++;
    if (p.rbs.is_type1()) {
      r.prb_start = p.rbs.type1().start();
      r.prb_len   = p.rbs.type1().length();
    } else if (p.rbs.type0().any()) {
      r.h.flags |= F_RBG;
      int lo      = p.rbs.type0().find_lowest(true);
      int hi      = p.rbs.type0().find_highest(true);
      r.prb_start = static_cast<uint16_t>(lo);
      r.prb_len   = static_cast<uint16_t>(hi - lo + 1);
    }
    r.sym_start = p.symbols.start();
    r.sym_len   = p.symbols.length();
    r.mcs       = static_cast<uint8_t>(p.mcs_index);
    r.mcs_table = static_cast<uint8_t>(p.mcs_table);
    r.layers    = p.nof_layers;
    if (g.context.olla_offset.has_value()) {
      r.h.flags |= F_OLLA;
      r.olla_cdb = cdb(*g.context.olla_offset);
    }
    r.tbs     = static_cast<uint32_t>(p.tb_size_bytes.value());
    r.pending = 0;
    push(CH_SCHED, r, T_UL_GRANT);
  }
}

void mec_cast_trace::crc(uint8_t           cell,
                         uint16_t          ue,
                         uint16_t          rnti,
                         const slot_point& sl_rx,
                         uint8_t           harq_id,
                         crc_outcome       outcome,
                         bool              has_sinr,
                         float             sinr_db)
{
  auto r     = make<crc_rec>(ue, cell, has_sinr ? F_SINR : 0);
  r.s        = slot_of(sl_rx);
  r.rnti     = rnti;
  r.harq_id  = harq_id;
  r.ok       = static_cast<uint8_t>(outcome);
  r.sinr_cdb = has_sinr ? cdb(sinr_db) : 0;
  push(CH_SCHED, r, T_CRC);
}

void mec_cast_trace::harq_ack(uint8_t           cell,
                              uint16_t          ue,
                              uint16_t          rnti,
                              const slot_point& sl,
                              uint8_t           harq_id,
                              uint8_t           ack)
{
  auto r    = make<harq_ack_rec>(ue, cell);
  r.s       = slot_of(sl);
  r.rnti    = rnti;
  r.harq_id = harq_id;
  r.ack     = ack;
  push(CH_SCHED, r, T_HARQ_ACK);
}

void mec_cast_trace::sr(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl)
{
  auto r = make<sr_rec>(ue, cell);
  r.s    = slot_of(sl);
  r.rnti = rnti;
  push(CH_SCHED, r, T_SR);
}

void mec_cast_trace::bsr(uint8_t cell, uint16_t ue, uint16_t rnti, uint8_t kind, uint8_t lcg, uint32_t bytes)
{
  auto r  = make<bsr_rec>(ue, cell);
  r.s     = {0xffff, 0, 0};
  r.rnti  = rnti;
  r.kind  = kind;
  r.lcg   = lcg;
  r.bytes = bytes;
  push(CH_SCHED, r, T_BSR);
}

void mec_cast_trace::phr(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl, int8_t ph_db, int8_t pcmax_dbm)
{
  auto r      = make<phr_rec>(ue, cell);
  r.s         = slot_of(sl);
  r.rnti      = rnti;
  r.ph_db     = ph_db;
  r.pcmax_dbm = pcmax_dbm;
  push(CH_SCHED, r, T_PHR);
}

void mec_cast_trace::mac_sdu_ul(uint8_t           cell,
                                uint16_t          ue,
                                uint16_t          rnti,
                                const slot_point& sl,
                                uint8_t           harq_id,
                                uint8_t           lcid,
                                uint32_t          len,
                                const uint8_t*    snap,
                                size_t            snap_len)
{
  mac_sdu(CH_MAC, cell, ue, rnti, slot_of(sl), harq_id, 0, lcid, len, snap, snap_len);
}

mec_cast_trace::dl_tb_scope::dl_tb_scope(uint8_t           cell,
                                         uint16_t          ue,
                                         uint16_t          rnti,
                                         const slot_point& sl,
                                         uint8_t           harq_id)
{
  dl_tb = {true, cell, ue, rnti, slot_of(sl), harq_id};
}

mec_cast_trace::dl_tb_scope::~dl_tb_scope()
{
  dl_tb.set = false;
}

void mec_cast_trace::mac_sdu_dl(uint8_t lcid, uint32_t len, const uint8_t* snap, size_t snap_len)
{
  if (not dl_tb.set) {
    return;
  }
  mac_sdu(CH_MAC, dl_tb.cell, dl_tb.ue, dl_tb.rnti, dl_tb.s, dl_tb.harq_id, 1, lcid, len, snap, snap_len);
}

void mec_cast_trace::du_bearer(uint16_t ue,
                               uint8_t  drb,
                               uint8_t  lcid,
                               uint8_t  rlc_mode,
                               uint8_t  rlc_sn_bits,
                               uint32_t f1u_ul_teid,
                               uint32_t f1u_dl_teid)
{
  auto r        = make<du_bearer_rec>(ue, no_cell);
  r.rnti        = 0;
  r.drb         = drb;
  r.lcid        = lcid;
  r.rlc_mode    = rlc_mode;
  r.rlc_sn_bits = rlc_sn_bits;
  r.f1u_ul_teid = f1u_ul_teid;
  r.f1u_dl_teid = f1u_dl_teid;
  push(CH_BEARER, r, T_DU_BEARER);
  remember_bearer(T_DU_BEARER, ue, drb, &r, sizeof(r));
}

void mec_cast_trace::pdcp_ul(uint16_t ue,
                             uint8_t  drb,
                             uint8_t  sn_bits,
                             uint32_t count,
                             uint32_t sdu_len,
                             int64_t  t_rx_ns,
                             bool     has_fp,
                             uint64_t fp)
{
  auto r    = make<pdcp_rec>(ue, no_cell, has_fp ? F_FP : 0);
  r.drb     = drb;
  r.sn_bits = sn_bits;
  r.count   = count;
  r.sdu_len = sdu_len;
  r.t_rx_ns = t_rx_ns;
  r.fp      = has_fp ? fp : 0;
  push(CH_PDCP, r, T_PDCP_UL);
}

void mec_cast_trace::pdcp_dl(uint16_t ue,
                             uint8_t  drb,
                             uint8_t  sn_bits,
                             bool     discarded,
                             uint32_t count,
                             uint32_t sdu_len,
                             int64_t  t_rx_ns,
                             bool     has_fp,
                             uint64_t fp)
{
  auto r      = make<pdcp_rec>(ue, no_cell, has_fp ? F_FP : 0);
  r.drb       = drb;
  r.sn_bits   = sn_bits;
  r.discarded = discarded ? 1 : 0;
  r.count     = count;
  r.sdu_len   = sdu_len;
  r.t_rx_ns   = t_rx_ns;
  r.fp        = has_fp ? fp : 0;
  push(CH_PDCP, r, T_PDCP_DL);
}

void mec_cast_trace::cu_bearer(uint16_t ue,
                               uint8_t  pdu_session,
                               uint8_t  drb,
                               uint32_t n3_local_teid,
                               uint32_t n3_peer_teid,
                               uint32_t f1u_ul_teid,
                               uint32_t f1u_dl_teid)
{
  auto r          = make<cu_bearer_rec>(ue, no_cell);
  r.pdu_session   = pdu_session;
  r.drb           = drb;
  r.n3_local_teid = n3_local_teid;
  r.n3_peer_teid  = n3_peer_teid;
  r.f1u_ul_teid   = f1u_ul_teid;
  r.f1u_dl_teid   = f1u_dl_teid;
  push(CH_BEARER, r, T_CU_BEARER);
  remember_bearer(T_CU_BEARER, ue, drb, &r, sizeof(r));
}

// --- the fingerprint: mec-cast's ran/trace/fingerprint.md, v1 ---------------------------------------------------

bool mec_cast_trace::fingerprint(const uint8_t* ip, size_t len, uint64_t& fp)
{
  constexpr uint8_t udp = 17;
  uint8_t           in[56];
  size_t            n   = 0;
  auto              put = [&](const uint8_t* p, size_t k) {
    std::memcpy(in + n, p, k);
    n += k;
  };
  auto be16 = [](const uint8_t* p) { return static_cast<unsigned>(p[0] << 8U | p[1]); };
  auto head = [&](const uint8_t* payload, size_t p, bool udp_first) {
    size_t at = n;
    put(payload, p);
    if (udp_first and p >= 8) {
      in[at + 6] = 0;
      in[at + 7] = 0;
    }
  };

  if (len == 0) {
    return false;
  }
  const unsigned version = ip[0] >> 4U;
  if (version == 4) {
    if (len < 20) {
      return false;
    }
    const size_t ihl   = (ip[0] & 0x0fU) * 4U;
    const size_t total = be16(ip + 2);
    if (ihl < 20 or total < ihl or len < ihl) {
      return false;
    }
    const size_t p = std::min<size_t>(16, total - ihl);
    if (len < ihl + p) {
      return false;
    }
    const unsigned offset = be16(ip + 6) & 0x1fffU;
    const uint8_t  v4     = 0x04;
    put(&v4, 1);
    put(ip + 12, 4);
    put(ip + 16, 4);
    put(ip + 9, 1);
    put(ip + 4, 2);
    put(ip + 6, 2);
    put(ip + 2, 2);
    head(ip + ihl, p, ip[9] == udp and offset == 0);
  } else if (version == 6) {
    if (len < 40) {
      return false;
    }
    const size_t p = std::min<size_t>(16, be16(ip + 4));
    if (len < 40 + p) {
      return false;
    }
    const uint8_t v6      = 0x06;
    const uint8_t flow[4] = {0, static_cast<uint8_t>(ip[1] & 0x0fU), ip[2], ip[3]};
    put(&v6, 1);
    put(ip + 8, 16);
    put(ip + 24, 16);
    put(ip + 6, 1);
    put(ip + 4, 2);
    put(flow, 4);
    head(ip + 40, p, ip[6] == udp);
  } else {
    return false;
  }

  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i != n; ++i) {
    h ^= in[i];
    h *= 0x100000001b3ULL;
  }
  fp = h;
  return true;
}

void mec_cast_trace::pusch_phy(const slot_point& sl,
                               uint16_t          rnti,
                               uint8_t           harq_id,
                               bool              crc_ok,
                               unsigned          nof_cb,
                               unsigned          nof_cb_decoded,
                               float             ldpc_iters_mean,
                               unsigned          ldpc_iters_max,
                               bool              has_sinr,
                               float             sinr_db,
                               bool              has_evm,
                               float             evm,
                               bool              has_ta,
                               int64_t           ta_ns,
                               int64_t           t_start_ns)
{
  const uint8_t flags = (has_sinr ? F_SINR : 0) | (has_evm ? F_EVM : 0) | (has_ta ? F_TA : 0);
  auto          r     = make<pusch_phy_rec>(no_ue, no_cell, flags);
  r.s                 = slot_of(sl);
  r.rnti              = rnti;
  r.harq_id           = harq_id;
  r.crc_ok            = crc_ok ? 1 : 0;
  r.nof_cb            = static_cast<uint16_t>(std::min(nof_cb, 0xffffU));
  r.nof_cb_decoded    = static_cast<uint16_t>(std::min(nof_cb_decoded, 0xffffU));
  r.ldpc_iters_x100   = static_cast<uint16_t>(std::max(0.0F, std::min(65535.0F, std::round(ldpc_iters_mean * 100.0F))));
  r.ldpc_iters_max    = static_cast<uint8_t>(std::min(ldpc_iters_max, 0xffU));
  r.sinr_cdb          = has_sinr ? cdb(sinr_db) : 0;
  r.evm_x1000  = has_evm ? static_cast<uint16_t>(std::max(0.0F, std::min(65535.0F, std::round(evm * 1000.0F)))) : 0;
  r.ta_ns      = has_ta ? static_cast<int32_t>(std::max<int64_t>(INT32_MIN, std::min<int64_t>(INT32_MAX, ta_ns))) : 0;
  r.t_start_ns = t_start_ns;
  push(CH_PHY, r, T_PUSCH_PHY);
}
