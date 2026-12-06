#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <span>
#include <sys/socket.h>
#include <vector>

class PacketBatch {
public:
  std::vector<std::vector<uint8_t>>
      packets; // vector of packets, each packet is a vector of bytes
  std::vector<iovec>
      iov; // vector of iovec structures for each packet, iov_base points to the
           // packet data, iov_len is the length of the packet
  std::vector<mmsghdr>
      msgs; // this is kinda useless in my case but the stuipd api requires it,
            // so we have to keep it around, each mmsghdr contains a msg_hdr
            // which has a pointer to the iovec and the length of the iovec
  unsigned int batch_size; // number of packets in the batch it will be the size
                           // of the packets vector, iov vector and msgs vector

  int packets_received; // number of packets received in the last batch, this is
                        // set by the recvmmsg call

  // Constructor declaration
  PacketBatch(unsigned int size, size_t max_packet_size = 65536);

  // Method declarations
  void reset_for_recv(size_t max_packet_size = 65536);
  void prepare_for_send(); // New method to handle private iov updates
  void add_packet_head_drop_cpy(
      std::span<const uint8_t> raw_packet); // This method adds a packet
  // to the batch, dropping the first packet if the batch is full. rotating
  // the all packets copying
  // the new packet data into the last position. It also updates the iovec and
  // mmsghdr structures accordingly.
};
