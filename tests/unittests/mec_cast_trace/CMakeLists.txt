# SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI

add_executable(mec_cast_trace_test mec_cast_trace_test.cpp)
target_link_libraries(mec_cast_trace_test mec_cast_trace ocudu_support ocudulog GTest::gtest GTest::gtest_main)
gtest_discover_tests(mec_cast_trace_test)
