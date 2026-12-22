import Foundation
import dnssd

/// Asks the network's own DNS servers what a zone's servers didn't know
/// (`fallback` in `[[dns.forward]]`), until the node stops.
///
/// Through the system (`DNSServiceQueryRecord`), so that it's asked like
/// any other name, with encrypted DNS if the device uses that. The question
/// is bound to the network's interface: the tunnel's DNS settings, by which
/// the zone's names go to Weft, don't apply there, or it would come back to
/// us.
final class SystemResolver {
    /// Weft gives a query up after 10 s.
    private static let timeout = DispatchTimeInterval.seconds(8)

    private let handle: Int64
    private let queue = DispatchQueue(label: "weft-dns", autoreleaseFrequency: .workItem)
    /// The network's interface; 0 while there is none.
    private var interface: UInt32 = 0

    init(handle: Int64) {
        self.handle = handle
    }

    /// The network's interface is now the one with this index.
    func use(interface: UInt32) {
        queue.async { self.interface = interface }
    }

    func run() {
        let thread = Thread {
            while let query = autoreleasepool(invoking: { Weft.dnsQuery(self.handle) }) {
                self.queue.async { self.ask(query) }
            }
        }
        thread.name = "weft-dns"
        thread.start()
    }

    /// A query the system is working on: kept by the context of its
    /// callback until `finish`.
    fileprivate final class Pending {
        let query: DNSQuery
        let handle: Int64
        var service: DNSServiceRef?
        var records: [DNSRecord] = []
        /// Whether one of them is of the type asked for.
        var answered = false
        var finished = false

        init(query: DNSQuery, handle: Int64) {
            self.query = query
            self.handle = handle
        }

        /// Answers, once, and lets go.
        func finish(_ answer: DNSAnswer?) {
            if finished { return }
            finished = true
            Weft.dnsAnswer(handle, id: query.id, answer: answer)
            if let service {
                // no callbacks after this (we're on their queue)
                DNSServiceRefDeallocate(service)
                self.service = nil
                Unmanaged.passUnretained(self).release()
            }
        }

        /// A callback: a record, or that there is none.
        func take(_ flags: DNSServiceFlags, _ error: DNSServiceErrorType, _ record: DNSRecord?) {
            switch Int(error) {
            case Int(kDNSServiceErr_NoError):
                guard flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let record else { return }
                records.append(record)
                // aliases on the way come first, alone: what they lead to
                // is still to come
                if record.type == query.type || query.type == 255 { answered = true }
                if answered && flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0 {
                    finish(DNSAnswer(rcode: 0, records: records))
                }
            case Int(kDNSServiceErr_NoSuchName):
                finish(DNSAnswer(rcode: 3, records: records))
            case Int(kDNSServiceErr_NoSuchRecord):
                // the system doesn't always say whether the name exists
                finish(DNSAnswer(rcode: 0, records: records))
            default:
                finish(nil)
            }
        }
    }

    private func ask(_ query: DNSQuery) {
        let pending = Pending(query: query, handle: handle)
        guard interface != 0 else {
            pending.finish(nil)
            return
        }
        // released in `finish`, or below
        let context = Unmanaged.passRetained(pending)
        var service: DNSServiceRef?
        let error = DNSServiceQueryRecord(
            &service, DNSServiceFlags(kDNSServiceFlagsReturnIntermediates), interface, query.name, query.type,
            query.class, answered, context.toOpaque())
        guard Int(error) == Int(kDNSServiceErr_NoError), let service else {
            context.release()
            pending.finish(nil)
            return
        }
        pending.service = service
        guard Int(DNSServiceSetDispatchQueue(service, queue)) == Int(kDNSServiceErr_NoError) else {
            pending.finish(nil)
            return
        }
        queue.asyncAfter(deadline: .now() + SystemResolver.timeout) {
            // what there is, if the system announced more that never came
            pending.finish(pending.answered ? DNSAnswer(rcode: 0, records: pending.records) : nil)
        }
    }
}

/// `DNSServiceQueryRecord`'s callback, on the resolver's queue.
private func answered(
    _: DNSServiceRef?, flags: DNSServiceFlags, _: UInt32, error: DNSServiceErrorType,
    name: UnsafePointer<CChar>?, type: UInt16, class: UInt16, length: UInt16, data: UnsafeRawPointer?,
    ttl: UInt32, context: UnsafeMutableRawPointer?
) {
    guard let context else { return }
    let pending = Unmanaged<SystemResolver.Pending>.fromOpaque(context).takeUnretainedValue()
    var record: DNSRecord?
    if let name, let data, Int(error) == Int(kDNSServiceErr_NoError) {
        record = DNSRecord(
            name: String(cString: name), type: type, class: `class`, ttl: ttl,
            data: [UInt8](UnsafeRawBufferPointer(start: data, count: Int(length))))
    }
    pending.take(flags, error, record)
}
