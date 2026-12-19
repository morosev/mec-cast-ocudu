// SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ocudu/mec_cast_trace/mec_cast_trace.h"

namespace CLI {
class App;
} // namespace CLI

namespace ocudu {

/// Registers the mec_cast_trace section, shared by odu and ocu.
void configure_cli11_with_mec_cast_trace_schema(CLI::App& app, mec_cast_trace::config& config);

} // namespace ocudu
