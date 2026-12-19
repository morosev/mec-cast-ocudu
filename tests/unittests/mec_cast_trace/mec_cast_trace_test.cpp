// SPDX-FileCopyrightText: Copyright (C) 2026 mec-cast contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "ocudu/mec_cast_trace/mec_cast_trace.h"
#include "ocudu/ran/slot_point.h"
#include <arpa/inet.h>
#include <cstring>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

using namespace ocudu;

namespace {

std::vector<uint8_t> from_hex(const std::string& hex)
{
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

struct fp_vector {
  const char* name;
  const char* ip_hex;
  const char* fingerprint; // nullptr: not computable
};

// The "packets" of mec-cast's ran/trace/fingerprint_vectors.json (v1). Regenerate when that file changes.
const fp_vector fp_vectors[] = {
    {"ipv4_udp_rtp",
     "450000581c464000401107eb0a2d01020a350101c350c35200444e2d90e012345e3c7a101a2b3c4dbede000531002acf18f1e1709df1e1001"
     "8f1e1709e368b20808182838485868788898a8b8c8d8e8f9091929394959697",
     "b915ecd5972e3f53"},
    {"ipv4_udp_rtp_rewritten",
     "45bb00581c4640003d110a300a2d01020a350101c350c35200445b2f90e012345e3c7a101a2b3c4dbede000531002acf18f1e1709df1e1001"
     "8f1e1709e368b20808182838485868788898a8b8c8d8e8f9091929394959697",
     "b915ecd5972e3f53"},
    {"ipv4_frag_first",
     "450005dc8f2120004011af8b0a2d01020a3501011cf31cf50bc0c649525450530203010f010f3c5a1122334455667788090108000026236b9"
     "a9999191601940b00001c0000000000000012030000000039000000010000000100740b102700000001000080f0f69a70e1f1184023019e70"
     "e1f11800000000000000000000000000000000d2040000000000000001a121304ca3700093362633eada131d00070e151c232a31383f464d5"
     "45b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"
     "e3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646"
     "b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3"
     "fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b8"
     "28990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a"
     "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b929"
     "9a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21"
     "282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b"
     "0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a3138"
     "3f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c"
     "7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f"
     "565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7d"
     "ee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f66"
     "6d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef"
     "5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d"
     "848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050"
     "c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d94"
     "9ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c2"
     "32a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4ab"
     "b2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333"
     "a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2"
     "c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a5"
     "1585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9"
     "e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2",
     "7e5764f03f5adc65"},
    {"ipv4_frag_middle",
     "450005dc8f2120b94011aed20a2d01020a350101b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb"
     "5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d"
     "444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5c"
     "cd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d54"
     "5b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce"
     "3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b"
     "727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3f"
     "a01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b82"
     "8990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a1"
     "1181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299"
     "a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a212"
     "82f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0"
     "b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383"
     "f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7"
     "ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f5"
     "65d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de"
     "e5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666"
     "d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5"
     "fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d8"
     "48b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c"
     "131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949"
     "ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c23"
     "2a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb"
     "2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a"
     "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c"
     "9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51"
     "585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a",
     "08da93a2d258c3ef"},
    {"ipv4_frag_last",
     "450000448f2101724011d3b10a2d01020a35010131383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262"
     "d343b424950575e656c737a",
     "ee81ae16117aab6a"},
    {"ipv4_options",
     "4600002c00424000401191780a0000010a0000029404000013881389001416636f7074696f6e732d74657374",
     "83e651c1cb63cc41"},
    {"ipv4_icmp_short", "4500001c0bad4000400118d00a2d01020a3501010800f7f700070001", "21d92458a117144d"},
    {"ipv4_udp_tiny", "4500001a0c0c4000401118630a2d01020a350101c350c3520006", "075e211115daeb67"},
    {"ipv4_tcp",
     "45000048334440004006f1070a2d01020a3501019cb01d17010203040a0b0c0d501801f5d26c0000000102030405060708090a0b0c0d0e0f1"
     "01112131415161718191a1b1c1d1e1f",
     "9b86f61e1b461031"},
    {"ipv6_udp",
     "60012345001c1140fd000045000000000000000000000002fd000053000000000000000000000001c350c352001ca18f40414243444546474"
     "8494a4b4c4d4e4f50515253",
     "b33d49d8d8724c68"},
    {"ipv6_udp_rewritten",
     "6b812345001c113cfd000045000000000000000000000002fd000053000000000000000000000001c350c352001c000140414243444546474"
     "8494a4b4c4d4e4f50515253",
     "b33d49d8d8724c68"},
    {"ipv6_frag_first",
     "6000abcd04d82c40fd000045000000000000000000000002fd00005300000000000000000000000111000001deadbeef1cf31cf507d84e890"
     "00d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8"
     "e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0b"
     "dcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895"
     "a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7"
     "a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b384552"
     "5f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3"
     "744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f"
     "1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f"
     "4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfcc"
     "d9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b"
     "1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c89"
     "96a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616"
     "e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c3946"
     "53606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2"
     "b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603"
     "101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe"
     "8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0"
     "cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a"
     "5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d"
     "8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b48556"
     "26f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a"
     "4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b",
     "470b72aa232b9742"},
    {"ipv4_eth_padding", "4500001c0d0d4000401117600a2d01020a350101c350c352000862d6000000000000", "7874237bafd4bc4d"},
    {"ipv4_header_truncated", "450000581c46", nullptr},
    {"ipv4_payload_truncated", "450000580e0e4000401116230a2d01020a350101c350c35200444e2d90e0", nullptr},
    {"ipv6_header_truncated",
     "60012345001c1140fd000045000000000000000000000002fd0000530000000000000000000000",
     nullptr},
    {"not_ip", "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", nullptr},
};

} // namespace

TEST(mec_cast_trace, fingerprint_matches_the_mec_cast_vectors)
{
  for (const fp_vector& v : fp_vectors) {
    std::vector<uint8_t> ip = from_hex(v.ip_hex);
    uint64_t             fp = 0;
    bool                 ok = mec_cast_trace::fingerprint(ip.data(), ip.size(), fp);
    if (v.fingerprint == nullptr) {
      EXPECT_FALSE(ok) << v.name;
      continue;
    }
    ASSERT_TRUE(ok) << v.name;
    char text[17];
    std::snprintf(text, sizeof(text), "%016llx", static_cast<unsigned long long>(fp));
    EXPECT_EQ(std::string(text), v.fingerprint) << v.name;
  }
}

TEST(mec_cast_trace, records_reach_the_socket_in_the_v1_layout)
{
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  ASSERT_GE(fd, 0);
  sockaddr_in addr{};
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port        = 0;
  ASSERT_EQ(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
  socklen_t len = sizeof(addr);
  ASSERT_EQ(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len), 0);
  timeval tv{2, 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  mec_cast_trace::config cfg;
  cfg.enabled = true;
  cfg.port    = ntohs(addr.sin_port);
  mec_cast_trace::init(mec_cast_trace::source::cu_up, cfg, "test build");
  ASSERT_TRUE(mec_cast_trace::on(mec_cast_trace::layer::pdcp));

  mec_cast_trace::pdcp_ul(7, 1, 18, 42, 1400, 123, true, 0xb915ecd5972e3f53ULL);
  mec_cast_trace::crc(0, 7, 0x4601, slot_point{0, 517, 7}, 3, mec_cast_trace::crc_outcome::ok, true, -0.37F);
  mec_cast_trace::pusch_phy(
      slot_point{0, 517, 9}, 0x4601, 2, true, 3, 3, 2.33F, 4, true, -0.37F, true, 0.412F, true, -130, 1234);
  mec_cast_trace::close();
  EXPECT_FALSE(mec_cast_trace::on(mec_cast_trace::layer::pdcp));

  // Read every datagram, and find the two records among the STREAM and DROPS ones.
  bool    seen_pdcp = false, seen_crc = false, seen_phy = false;
  uint8_t buf[65536];
  for (;;) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) {
      break;
    }
    ASSERT_GE(n, 24);
    EXPECT_EQ(std::memcmp(buf, "MCTR", 4), 0);
    EXPECT_EQ(buf[4], 1);
    EXPECT_EQ(buf[5], 2);
    uint16_t nof;
    std::memcpy(&nof, buf + 6, 2);
    size_t at = 24;
    for (unsigned i = 0; i != nof; ++i) {
      uint16_t type, rlen;
      std::memcpy(&type, buf + at, 2);
      std::memcpy(&rlen, buf + at + 2, 2);
      ASSERT_EQ(rlen % 4, 0U);
      if (type == 13) {
        seen_pdcp = true;
        EXPECT_EQ(rlen, 48);
        uint64_t fp;
        uint32_t count;
        std::memcpy(&fp, buf + at + 40, 8);
        std::memcpy(&count, buf + at + 20, 4);
        EXPECT_EQ(fp, 0xb915ecd5972e3f53ULL);
        EXPECT_EQ(count, 42U);
        EXPECT_EQ(buf[at + 7], 0x08); // FP flag
      } else if (type == 6) {
        seen_crc = true;
        EXPECT_EQ(rlen, 28);
        uint16_t sfn;
        int16_t  sinr;
        std::memcpy(&sfn, buf + at + 16, 2);
        std::memcpy(&sinr, buf + at + 24, 2);
        EXPECT_EQ(sfn, 517);
        EXPECT_EQ(buf[at + 18], 7);
        EXPECT_EQ(sinr, -37);
      }
      if (type == 17) {
        seen_phy = true;
        EXPECT_EQ(rlen, 48);
        uint16_t iters, evm;
        int16_t  sinr;
        int32_t  ta;
        int64_t  start;
        std::memcpy(&iters, buf + at + 28, 2);
        std::memcpy(&sinr, buf + at + 32, 2);
        std::memcpy(&evm, buf + at + 34, 2);
        std::memcpy(&ta, buf + at + 36, 4);
        std::memcpy(&start, buf + at + 40, 8);
        EXPECT_EQ(buf[at + 7], 0x34); // SINR | EVM | TA
        EXPECT_EQ(buf[at + 23], 1);   // crc_ok
        EXPECT_EQ(iters, 233);
        EXPECT_EQ(buf[at + 30], 4);
        EXPECT_EQ(sinr, -37);
        EXPECT_EQ(evm, 412);
        EXPECT_EQ(ta, -130);
        EXPECT_EQ(start, 1234);
      }
      at += rlen;
    }
    EXPECT_EQ(at, static_cast<size_t>(n));
  }
  ::close(fd);
  EXPECT_TRUE(seen_pdcp);
  EXPECT_TRUE(seen_crc);
  EXPECT_TRUE(seen_phy);
}
