// SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "apps/services/mec_cast_trace/mec_cast_trace_cli11_schema.h"
#include "ocudu/support/cli11_utils.h"

using namespace ocudu;

void ocudu::configure_cli11_with_mec_cast_trace_schema(CLI::App& app, mec_cast_trace::config& config)
{
  CLI::App* sub =
      add_subcommand(app, "mec_cast_trace", "mec-cast trace exporter (records of ran/trace/format.md)")->configurable();
  add_option(*sub, "--enabled", config.enabled, "Send trace records")->capture_default_str();
  add_option(*sub, "--addr", config.addr, "IPv4 address the datagrams are sent to")->capture_default_str();
  add_option(*sub, "--port", config.port, "UDP port the datagrams are sent to")->capture_default_str()->range(1, 65535);
  add_option(*sub, "--flush_period_ms", config.flush_period_ms, "How often the sender drains the queues, in ms")
      ->capture_default_str()
      ->range(1, 1000);
  add_option(*sub, "--queue_size", config.queue_size, "Records each queue holds before it drops")
      ->capture_default_str()
      ->range(64, 1048576);
  add_option(*sub, "--max_datagram", config.max_datagram, "Largest datagram sent, in bytes")
      ->capture_default_str()
      ->range(256, 65000);
  add_option(*sub, "--sched", config.sched, "Slot clock, grants and scheduler events (DU)")->capture_default_str();
  add_option(*sub, "--mac", config.mac, "RLC PDUs in transport blocks (DU)")->capture_default_str();
  add_option(*sub, "--pdcp", config.pdcp, "PDCP SDUs with their fingerprints (CU-UP)")->capture_default_str();
  add_option(*sub, "--bearer", config.bearer, "DRB and tunnel setup (DU and CU-UP)")->capture_default_str();
  add_option(*sub, "--phy", config.phy, "The upper PHY's PUSCH results (DU)")->capture_default_str();
}
