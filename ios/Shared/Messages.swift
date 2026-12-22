import Foundation

/// What the app asks the running extension (`sendProviderMessage`): the
/// extension owns the node, and the enrollment thread of its profile.
enum Request: Codable {
    /// Start signing in again: `Answer.url`.
    case reauth(profile: String)
    /// Finish it: `Answer.code`.
    case reauthCode(profile: String, code: String)
    /// Ask the enrollment server for a new configuration: `Answer.refreshed`.
    case refresh(profile: String)
    /// The resolver's status: `Answer.dns`, without if there is no resolver.
    case dnsStatus(profile: String)
    /// Start the node anew, with the selected profile as it is now (another
    /// one, or new decisions on what its network offers): an empty answer, right away.
    case reconnect
}

struct Answer: Codable {
    var error: String?
    var url: String?
    var code: CodeResult?
    var refreshed: Refreshed?
    var dns: DNSStatus?
}
