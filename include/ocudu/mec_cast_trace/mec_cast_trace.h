// SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

/// \file
/// \brief mec-cast trace exporter: per-packet scheduler, MAC and PDCP records, sent as UDP datagrams.
///
/// The record format is mec-cast's, defined in mec-cast's ran/trace/format.md and checked against its
/// ran/trace/record_vectors.json. The exporter only encodes it.
///
/// Hooks call the emit functions below. Each first checks one relaxed atomic, so a disabled exporter costs a
/// load and a branch. An enabled one encodes the record in place and try-pushes it onto a bounded lock-free
/// queue; a full queue drops the record and counts it. Nothing on the hook path allocates, locks or blocks.
/// A sender thread drains the queues and sends the datagrams.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace ocudu {

struct sched_result;
class slot_point;
class slot_point_extended;

namespace mec_cast_trace {

/// Layers that can be switched on and off. Values are bits of config::layers.
enum class layer : uint8_t { sched = 1U << 0, mac = 1U << 1, pdcp = 1U << 2, bearer = 1U << 3, phy = 1U << 4 };

/// The process that sends: the datagram header's source.
enum class source : uint8_t { du = 1, cu_up = 2 };

/// The mec_cast_trace config section, shared by odu and ocu.
struct config {
  bool        enabled         = false;
  std::string addr            = "127.0.0.1";
  uint16_t    port            = 55610;
  unsigned    flush_period_ms = 5;
  unsigned    queue_size      = 16384;
  /// Largest datagram sent, in bytes.
  unsigned max_datagram = 8192;
  bool     sched        = true;
  bool     mac          = true;
  bool     pdcp         = true;
  bool     bearer       = true;
  bool     phy          = true;
};

namespace detail {
extern std::atomic<uint8_t> active_layers;
} // namespace detail

/// True when the exporter runs and \p l is on. The check every hook makes first.
inline bool on(layer l)
{
#ifdef OCUDU_NO_MEC_CAST_TRACE
  (void)l;
  return false;
#else
  return (detail::active_layers.load(std::memory_order_relaxed) & static_cast<uint8_t>(l)) != 0;
#endif
}

/// Starts the sender thread, when cfg.enabled. \p build is the version string sent in STREAM records.
void init(source src, const config& cfg, const std::string& build);

/// Stops the sender after a last flush. Called at exit; safe to call twice.
void close();

/// CLOCK_REALTIME, in ns.
int64_t now_ns();

/// The record header's "none" values.
constexpr uint16_t no_ue   = 0xffff;
constexpr uint8_t  no_cell = 0xff;

// --- DU, layer sched ------------------------------------------------------------------------------------------

/// SLOT_CLOCK: the slot's start on the host clock, as the MAC's slot indication gives it.
void slot_clock(uint8_t cell, const slot_point_extended& sl, int64_t slot_t_ns);

/// DL_GRANT, DL_GRANT_LC and UL_GRANT for every UE grant in a slot's scheduler result.
void sched_result_grants(uint8_t cell, const slot_point& sl_tx, const sched_result& res);

enum class crc_outcome : uint8_t { ko = 0, ok = 1, dtx = 2 };
void crc(uint8_t           cell,
         uint16_t          ue,
         uint16_t          rnti,
         const slot_point& sl_rx,
         uint8_t           harq_id,
         crc_outcome       outcome,
         bool              has_sinr,
         float             sinr_db);

/// \p ack is 0 NACK, 1 ACK, 2 DTX (mac_harq_ack_report_status).
void harq_ack(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl, uint8_t harq_id, uint8_t ack);
void sr(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl);
/// A BSR carries no slot: its record has SFN 0xffff.
void bsr(uint8_t cell, uint16_t ue, uint16_t rnti, uint8_t kind, uint8_t lcg, uint32_t bytes);
void phr(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl, int8_t ph_db, int8_t pcmax_dbm);

// --- DU, layer mac --------------------------------------------------------------------------------------------

/// MAC_SDU for one RLC PDU of a UL TB. \p snap holds the SDU's first bytes; at most 16 are kept.
void mac_sdu_ul(uint8_t           cell,
                uint16_t          ue,
                uint16_t          rnti,
                const slot_point& sl,
                uint8_t           harq_id,
                uint8_t           lcid,
                uint32_t          len,
                const uint8_t*    snap,
                size_t            snap_len);

/// The DL TB being assembled on this thread: set around assemble_newtx_pdu, read by mac_sdu_dl.
struct dl_tb_scope {
  dl_tb_scope(uint8_t cell, uint16_t ue, uint16_t rnti, const slot_point& sl, uint8_t harq_id);
  ~dl_tb_scope();
};
void mac_sdu_dl(uint8_t lcid, uint32_t len, const uint8_t* snap, size_t snap_len);

// --- DU, layer phy --------------------------------------------------------------------------------------------
/// PUSCH_PHY: the upper PHY's data result for one PUSCH. \p ldpc_iters_mean is the mean LDPC iterations per decoded
/// codeblock; \p t_start_ns when the PUSCH's processing was set up. A \p has_ argument that is false leaves its
/// value's flag off. The PHY knows no UE index or DU cell index: the record has neither.
void pusch_phy(const slot_point& sl,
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
               int64_t           t_start_ns);

// --- DU, layer bearer -----------------------------------------------------------------------------------------

void du_bearer(uint16_t ue,
               uint8_t  drb,
               uint8_t  lcid,
               uint8_t  rlc_mode,
               uint8_t  rlc_sn_bits,
               uint32_t f1u_ul_teid,
               uint32_t f1u_dl_teid);

// --- CU-UP, layer pdcp ----------------------------------------------------------------------------------------

/// The packet fingerprint of mec-cast's ran/trace/fingerprint.md, over the first \p len bytes of an IP packet.
/// Returns false when it cannot be computed. \p len may be shorter than the packet.
bool fingerprint(const uint8_t* ip, size_t len, uint64_t& fp);

/// The first bytes of an SDU, enough for its fingerprint (56).
constexpr size_t fingerprint_snap = 56;

void pdcp_ul(uint16_t ue,
             uint8_t  drb,
             uint8_t  sn_bits,
             uint32_t count,
             uint32_t sdu_len,
             int64_t  t_rx_ns,
             bool     has_fp,
             uint64_t fp);

void pdcp_dl(uint16_t ue,
             uint8_t  drb,
             uint8_t  sn_bits,
             bool     discarded,
             uint32_t count,
             uint32_t sdu_len,
             int64_t  t_rx_ns,
             bool     has_fp,
             uint64_t fp);

// --- CU-UP, layer bearer --------------------------------------------------------------------------------------

void cu_bearer(uint16_t ue,
               uint8_t  pdu_session,
               uint8_t  drb,
               uint32_t n3_local_teid,
               uint32_t n3_peer_teid,
               uint32_t f1u_ul_teid,
               uint32_t f1u_dl_teid);

/// A steady_clock time point as CLOCK_REALTIME ns, through the clocks' current offset.
int64_t steady_to_realtime_ns(int64_t steady_ns);

} // namespace mec_cast_trace
} // namespace ocudu
