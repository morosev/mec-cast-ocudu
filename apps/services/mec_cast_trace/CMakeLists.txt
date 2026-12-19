# SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI

add_library(ocudu_mec_cast_trace_app_service STATIC mec_cast_trace_cli11_schema.cpp)
target_include_directories(ocudu_mec_cast_trace_app_service PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(ocudu_mec_cast_trace_app_service PUBLIC mec_cast_trace)
