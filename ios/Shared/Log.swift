import Foundation
import os

private let logger = Logger(subsystem: "dev.nefario.weft", category: "weft")

/// The app's and the extension's log, with Weft's own lines: in the
/// device's system log (Console on a Mac shows it). As in Weft's log
/// anywhere else, there are addresses and names in it, but no keys.
enum Log {
    static func info(_ text: String) {
        logger.notice("\(text, privacy: .public)")
    }

    static func error(_ text: String) {
        logger.error("\(text, privacy: .public)")
    }

    /// Weft's (see `weft_init`): from any thread.
    static func weft(level: CInt, text: UnsafePointer<CChar>) {
        let text = String(cString: text)
        switch level {
        case 0: logger.fault("\(text, privacy: .public)")
        case 1: logger.error("\(text, privacy: .public)")
        case 2, 3: logger.notice("\(text, privacy: .public)")
        default: logger.debug("\(text, privacy: .public)")
        }
    }
}
