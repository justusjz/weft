import Foundation

public struct LogPrivacy { public static let `public` = LogPrivacy() }

public struct LogMessage: ExpressibleByStringInterpolation {
    public struct StringInterpolation: StringInterpolationProtocol {
        var text = ""
        public init(literalCapacity: Int, interpolationCount: Int) {}
        public mutating func appendLiteral(_ literal: String) { text += literal }
        public mutating func appendInterpolation(_ value: String, privacy: LogPrivacy) { text += value }
    }
    let text: String
    public init(stringLiteral value: String) { text = value }
    public init(stringInterpolation: StringInterpolation) { text = stringInterpolation.text }
}

public struct Logger: Sendable {
    public init(subsystem: String, category: String) {}
    private func write(_ level: String, _ message: LogMessage) {
        FileHandle.standardError.write(Data("\(level): \(message.text)\n".utf8))
    }
    public func debug(_ message: LogMessage) {}
    public func notice(_ message: LogMessage) { write("notice", message) }
    public func error(_ message: LogMessage) { write("error", message) }
    public func fault(_ message: LogMessage) { write("fault", message) }
}
