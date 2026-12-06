#include "../include/packet_handler.h"

bool handle_ipv4(std::span<uint8_t> packet, PacketContext &ctx) {

  // Implement IPv4 packet handling logic here
  // std::cout << "Handling IPv4 packet of size: " << packet.size() <<
  // std::endl;

  std::string src_mac, dst_mac, src_ip, dst_ip;
  std::span<const uint8_t> payload;
  uint32_t dst_ip_send, src_ip_send;
  MacAddress dst_mac_send, src_mac_send;
  uint16_t src_port = 0, dst_port = 0;
  uint8_t protocol = 0;
  get_packet_data(packet, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                  payload, protocol);
  src_ip_send = 0x0A646606;
  dst_ip_send = 0x0A64660D;
  if (ctx.arp_resolver.is_local_ip(dst_ip_send)) {
    if (!ctx.arp_resolver.lookup(dst_ip_send, dst_mac_send)) {
      // we need to add to high priority queue an arp request.
      std::cout << "we need to send arp for ip: " << dst_ip_send << std::endl;
      return false;
    }
  }

  src_mac_send = {0x00, 0x45, 0xe2, 0x0f, 0x67, 0xdd};
  // change to new mac and set the src mac. we might change it later so it will
  // be able to be hidden
  change_mac_addresses(packet, src_mac_send, dst_mac_send);
  std::span<uint8_t> ipv4_pointer = get_ipv4_layer(packet);

  change_ipv4_addresses(ipv4_pointer, src_ip_send, dst_ip_send); // Change to
  // std::cout << "[IPv4] Src IP: " << src_ip << ", Dst IP: " << dst_ip
  //         << std::endl;
  return true; // Indicate successful handling
}

bool handle_arp(std::span<uint8_t> packet, PacketContext &ctx) {
  // Implement ARP packet handling logic here
  std::cout << "Handling ARP packet of size: " << packet.size() << std::endl;
  // For example, you might want to parse the ARP header and respond if
  // necessary.

  uint16_t op_code;

  std::span<const uint8_t> arp_layer;
  arp_layer = get_arp_layer(packet);
  get_arp_type(arp_layer, op_code);

  if (op_code == 2) { // ARP Reply
    std::cout << "Received ARP Reply." << std::endl;
    uint32_t sender_ip;
    MacAddress sender_mac;
    ctx.arp_resolver.handle_arp_reply(arp_layer);
  } else if (op_code == 1) { // ARP Request
    std::cout << "Received ARP Request." << std::endl;
    // You might want to respond to the ARP request here.
  } else {
    std::cout << "Unknown ARP operation code: " << op_code << std::endl;
  }

  std::cout << "[ARP] Operation Code: " << op_code << std::endl;

  return false;
}

void handle_pending_packets(PacketContext &ctx) {}
