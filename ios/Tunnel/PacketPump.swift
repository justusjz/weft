import Foundation
import NetworkExtension

/// Carries packets between the system (`NEPacketTunnelFlow`) and the node.
///
/// `NEPacketTunnelFlow` is the only supported way to them. It copies every
/// packet once more than a descriptor would; to spare the extension, both
/// ways take as many at once as there are.
final class PacketPump {
    /// Packets handed to the system at once.
    private static let batch = 64

    /// Owns `packets`: reads that were waiting when the node changed go to
    /// the new one.
    private let queue = DispatchQueue(label: "weft-packets", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private var packets: Packets?
    private var reading = false

    /// From now on, `packets` are the node's: until it ends.
    func start(_ packets: Packets, _ flow: NEPacketTunnelFlow) {
        queue.async {
            self.packets = packets
            // one read at a time, also over several nodes
            if !self.reading {
                self.reading = true
                self.read(flow)
            }
        }
        let thread = Thread {
            // the largest IP packet
            var buffer = [UInt8](repeating: 0, count: 65535)
            var ended = false
            while !ended {
                autoreleasepool {
                    guard let received = packets.receive(&buffer, most: PacketPump.batch) else {
                        ended = true
                        return
                    }
                    let families = received.map { packet in
                        NSNumber(value: (packet.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET)
                    }
                    flow.writePackets(received, withProtocols: families)
                }
            }
        }
        thread.name = "weft-packets"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    /// The system's next packets, whenever they come: to the node there is
    /// then (one that ended takes none).
    private func read(_ flow: NEPacketTunnelFlow) {
        flow.readPackets { read, _ in
            self.queue.async {
                if let packets = self.packets {
                    for packet in read { packets.send(packet) }
                }
                self.read(flow)
            }
        }
    }
}
