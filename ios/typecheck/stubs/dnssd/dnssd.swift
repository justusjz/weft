import Foundation

public typealias DNSServiceRef = OpaquePointer
public typealias DNSServiceFlags = UInt32
public typealias DNSServiceErrorType = Int32
public typealias DNSServiceQueryRecordReply = @convention(c) (
    DNSServiceRef?, DNSServiceFlags, UInt32, DNSServiceErrorType, UnsafePointer<CChar>?, UInt16, UInt16, UInt16,
    UnsafeRawPointer?, UInt32, UnsafeMutableRawPointer?
) -> Void

// C's anonymous enums are Int in Swift
public let kDNSServiceFlagsMoreComing = 0x1, kDNSServiceFlagsAdd = 0x2, kDNSServiceFlagsReturnIntermediates = 0x1000
public let kDNSServiceErr_NoError = 0, kDNSServiceErr_NoSuchName = -65538, kDNSServiceErr_NoSuchRecord = -65554

public func DNSServiceQueryRecord(
    _ sdRef: UnsafeMutablePointer<DNSServiceRef?>, _ flags: DNSServiceFlags, _ interfaceIndex: UInt32,
    _ fullname: UnsafePointer<CChar>, _ rrtype: UInt16, _ rrclass: UInt16, _ callBack: DNSServiceQueryRecordReply?,
    _ context: UnsafeMutableRawPointer?
) -> DNSServiceErrorType { -65537 }
public func DNSServiceSetDispatchQueue(_ service: DNSServiceRef, _ queue: DispatchQueue?) -> DNSServiceErrorType { -65537 }
public func DNSServiceRefDeallocate(_ sdRef: DNSServiceRef) {}
