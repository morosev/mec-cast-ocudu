# SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI

# The mec-cast trace exporter: include/ocudu/mec_cast_trace/mec_cast_trace.h.
add_library(mec_cast_trace STATIC mec_cast_trace.cpp)
target_link_libraries(mec_cast_trace ocudu_support pthread)
