import Certificates
import Foundation

/// Something to tell someone about a certificate.
public enum ExpiryEvent: Sendable, Hashable {
    /// Ends within the next stage of days; below zero it has ended.
    case ending(name: String, days: Int, ends: Date)
    /// Another certificate is served, and it has time left.
    case renewed(name: String, ends: Date)
    /// Couldn't be read for so many checks in a row: nobody knows when it ends.
    case unseen(name: String, checks: Int, reason: String)
    case seenAgain(name: String)

    public var name: String {
        switch self {
        case .ending(let name, _, _), .renewed(let name, _), .unseen(let name, _, _), .seenAgain(let name): name
        }
    }
}

/// Decides when to say something, so each thing is said once: at 30, 14 and 7 days, when it has
/// ended, when it is renewed after a warning, and when it can't be read any more.
///
/// Keep the value between checks and across restarts; it is what was already said.
public struct ExpiryWatch: Codable, Sendable, Hashable {
    public static let stages = [30, 14, 7]
    /// The stage of a certificate that has ended.
    static let ended = -1

    private struct Memory: Codable, Sendable, Hashable {
        var serial: String?
        var stage: Int?
        var misses = 0
        var reportedUnseen = false
    }

    /// Failed checks in a row before saying so: one lost connection is nothing.
    public let patience: Int
    private var memories: [String: Memory] = [:]

    public init(patience: Int) {
        self.patience = max(patience, 1)
    }

    public mutating func observe(
        _ name: String,
        _ sighting: Sighting,
        now: Date
    ) -> [ExpiryEvent] {
        var memory = memories[name] ?? Memory()
        defer { memories[name] = memory }

        let summary: CertificateSummary
        switch sighting {
        case .failed(let reason):
            memory.misses += 1
            guard memory.misses >= patience, !memory.reportedUnseen else { return [] }
            memory.reportedUnseen = true
            return [.unseen(name: name, checks: memory.misses, reason: reason)]
        case .found(let found):
            summary = found
        }

        var events: [ExpiryEvent] = []
        if memory.reportedUnseen { events.append(.seenAgain(name: name)) }
        memory.misses = 0
        memory.reportedUnseen = false

        let days = summary.days(from: now)
        let stage = days < 0 ? Self.ended : Self.stages.filter { days <= $0 }.min()
        let warned = memory.stage
        let replaced = memory.serial != nil && memory.serial != summary.serial
        memory.serial = summary.serial
        memory.stage = stage

        if let stage {
            if replaced || warned.map({ stage < $0 }) ?? true {
                events.append(.ending(name: name, days: days, ends: summary.ends))
            }
        } else if warned != nil {
            events.append(.renewed(name: name, ends: summary.ends))
        }
        return events
    }

    /// Drops what is no longer declared, and returns those names.
    public mutating func keep(
        only names: Set<String>
    ) -> Set<String> {
        let gone = Set(memories.keys).subtracting(names)
        gone.forEach { memories[$0] = nil }
        return gone
    }
}
