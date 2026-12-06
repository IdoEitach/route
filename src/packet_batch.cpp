#include "../include/packet_batch.h"

PacketBatch::PacketBatch(unsigned int size, size_t max_packet_size)
    : batch_size(size), packets_received(0) {

  packets.resize(batch_size, std::vector<uint8_t>(max_packet_size));
  iov.resize(batch_size);
  msgs.resize(batch_size);
  memset(msgs.data(), 0, sizeof(mmsghdr) * batch_size);
  reset_for_recv(max_packet_size);
}

void PacketBatch::reset_for_recv(size_t max_packet_size) {
  packets_received = 0;
  for (size_t i = 0; i < batch_size; i++) {
    packets[i].resize(max_packet_size);
    iov[i].iov_base = packets[i].data();

    iov[i].iov_len = packets[i].size();
    msgs[i].msg_hdr.msg_iov = &iov[i];
    msgs[i].msg_hdr.msg_iovlen = 1;
  }
}

/// <summary>
/// This function is for adding a packet to the batch.
/// If the batch is full it will drop the firts packet by rotate
/// </summary>
void PacketBatch::add_packet_head_drop_cpy(
    std::span<const uint8_t> raw_packet) {
  if (packets_received == batch_size) {
    // Rotate the packets to drop the first packet recieved
    std::rotate(packets.begin(), packets.begin() + 1, packets.end());
    std::rotate(iov.begin(), iov.begin() + 1, iov.end());
    std::rotate(msgs.begin(), msgs.begin() + 1, msgs.end());
    std::memcpy(packets[batch_size - 1].data(), raw_packet.data(),
                raw_packet.size());
    iov[batch_size - 1].iov_len = raw_packet.size();

    for (size_t i = 0; i < batch_size; i++) {
      msgs[i].msg_hdr.msg_iov = &iov[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }

  } else {
    std::memcpy(packets[packets_received].data(), raw_packet.data(),
                raw_packet.size());
    iov[packets_received].iov_len = raw_packet.size();
    msgs[packets_received].msg_hdr.msg_iov = &iov[packets_received];
    msgs[packets_received].msg_hdr.msg_iovlen = 1;
    packets_received++;
  }
}

void PacketBatch::prepare_for_send() {
  for (size_t i = 0; i < batch_size; i++) {
    iov[i].iov_len =
        msgs[i].msg_len; // Update iov length to the actual message length
  }
}
