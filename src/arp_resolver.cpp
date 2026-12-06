#include "../include/arp_resolver.h"
#include "../include/packet_handler.h"
#include <cstdint>
#include <netinet/ip.h>

///< summary>
/// This function look the ip in the cache.
/// if not found its telilng the caller u have to send arp request with the ip.
bool ArpResolver::lookup(uint32_t ip, MacAddress &mac) {

  if (!is_local_ip(ip)) {
    return false;
  }
  if (this->arp_cache_.contains(ip)) {
    mac = this->arp_cache_[ip].mac;
    return true; // no arp request needed
  }

  // If not found, initiate ARP resolution
  if (this->resolve(ip)) {
    // After resolution, check again
    if (this->arp_cache_.contains(ip)) {
      mac = this->arp_cache_[ip].mac;
      return true; // arp request needed
    }
  }

  return false; // Resolution failed means need to send arp request
}

bool ArpResolver::resolve(uint32_t ip) {
  // Answering if need to Send ARP request for the given IP
  std::cout << "Resolving ARP for IP: " << ip << std::endl;

  if (pending_packets_.contains(ip)) {
    std::cout << "ARP request for IP " << ip << " is already pending."
              << std::endl;
    return false; // Already pending
  }

  if (arp_cache_.contains(ip)) {
    return true; // Already resolved
  }
  // we need to trigger arp request op code 1
  return false;
}

void ArpResolver::handle_arp_reply(std::span<const uint8_t> packet) {

  // Parse the ARP packet and update the ARP cache
  // This is a placeholder; actual implementation would involve parsing the
  // ARP packet and extracting the sender's IP and MAC address
  uint32_t sender_ip = 0; // Extracted from ARP packet
  MacAddress sender_mac;  // Extracted from ARP packet
  MacAddress target_mac;  // Extracted from ARP packet
  uint32_t target_ip = 0; // Extracted from ARP packet
  get_arp_detail(packet, sender_mac, target_mac, sender_ip, target_ip);
  if (packet.size() < 28) { // Minimum ARP packet size
    std::cerr << "Invalid ARP packet size." << std::endl;
    return;
  }
  // against arp spoofing.
  if (pending_packets_.contains(sender_ip) &&
      std::time(nullptr) - pending_packets_[sender_ip].timestamp < 5) {
    // Update the ARP cache
    this->arp_cache_[sender_ip] = {std::time(nullptr), sender_mac};
    // here we have to update the pending their dst mac
  }
}

///< summary>
/// This function is for adding a packet to the pending queue for a specific IP.
/// It is used when an ARP resolution is in progress, and we need to hold
/// contains If a the packet batch for that ip is full we rotate the
void ArpResolver::add_packet_to_pending(uint32_t ip, iovec packet) {
  // creating a copy of the packet data to store in the new_batch-
  auto packet_span = std::span<const uint8_t>(
      static_cast<const uint8_t *>(packet.iov_base), packet.iov_len);

  auto it = pending_packets_.find(ip);
  if (it != pending_packets_.end()) {
    // Batch exists; add packet
    it->second->add_packet_head_drop_cpy(packet_span);
  } else {
    // Create new heap-allocated batch
    auto batch = std::make_unique<PacketBatch>(10, 65536);
    batch->add_packet_head_drop_cpy(packet_span);
    pending_packets_[ip] = std::move(batch);
  }
}
