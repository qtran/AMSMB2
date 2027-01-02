//
//  SMB2ConnectStatusTests.swift
//  AMSMB2
//
//  Added 2027-01-02. Distributed under MIT license.
//

import SMB2
import XCTest

@testable import AMSMB2

/// The NT status a server refuses a connection with reaches the caller. Two tests need a server
/// (`SMB_SERVER`, `SMB_SHARE`, `SMB_USER`, `SMB_PASSWORD`) and are skipped without one. Messages
/// name neither the server nor the login.
final class SMB2ConnectStatusTests: XCTestCase {
    private static let logonFailure = "0xC000006D"
    private static let badNetworkName = "0xC00000CC"

    /// Listens on a free loopback port and serves one connection: it waits for the first request
    /// and refuses it with `status`, or hangs up without an answer.
    private final class Server: @unchecked Sendable {
        let port: UInt16
        private let listener: Int32

        init(status: UInt32?) throws {
            let listener = socket(AF_INET, SOCK_STREAM, 0)
            self.listener = listener
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let listens = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(listener, $0, length) == 0 && Darwin.listen(listener, 1) == 0
                        && getsockname(listener, $0, &length) == 0
                }
            }
            port = UInt16(bigEndian: address.sin_port)
            guard listens else {
                close(listener)
                throw POSIXError(.EADDRNOTAVAIL)
            }
            Thread.detachNewThread {
                let peer = accept(listener, nil, nil)
                guard peer >= 0 else { return }
                defer { close(peer) }
                var noSignal: Int32 = 1
                setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
                var request = [UInt8](repeating: 0, count: 4096)
                guard read(peer, &request, request.count) > 0, let status else { return }
                let reply = Self.refusal(status)
                _ = write(peer, reply, reply.count)
                _ = read(peer, &request, request.count)  // until the client hangs up
            }
        }

        deinit {
            shutdown(listener, SHUT_RDWR)
            close(listener)
        }

        /// An error reply to the first request (NEGOTIATE, message 0).
        private static func refusal(_ status: UInt32) -> [UInt8] {
            var reply = [UInt8](repeating: 0, count: 4 + 64 + 9)
            reply[3] = 64 + 9
            reply.replaceSubrange(4..<8, with: [0xfe, 0x53, 0x4d, 0x42])
            reply[8] = 64
            for index in 0..<4 { reply[12 + index] = UInt8(truncatingIfNeeded: status >> (8 * index)) }
            reply[18] = 1  // credits
            reply[20] = 1  // a reply
            reply[68] = 9
            return reply
        }
    }

    private static func connect(_ client: SMB2Client, to server: Server) throws {
        try withExtendedLifetime(server) {
            try client.connect(server: "127.0.0.1:\(server.port)", share: "share", user: "nobody")
        }
    }

    private static func connectError(_ server: Server) throws -> POSIXError? {
        let client = try SMB2Client(timeout: 30)
        do {
            try connect(client, to: server)
            return nil
        } catch {
            return error as? POSIXError
        }
    }

    private func assertRefused(
        _ error: (any Error)?, with status: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        let text = (error as? POSIXError)?.localizedDescription ?? ""
        XCTAssertTrue(text.hasPrefix("Error \(status): "), "expected \(status)", file: file, line: line)
    }

    /// libsmb2's -1 without a reason.
    private func assertNoStatus(
        _ error: (any Error)?, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertEqual((error as? POSIXError)?.code, .EPERM, file: file, line: line)
        let text = (error as? POSIXError)?.localizedDescription ?? ""
        XCTAssertFalse(text.contains("0x") || text.contains("STATUS_"), file: file, line: line)
    }

    func testTwoRefusedConnectsAtOnceKeepTheirOwnStatus() throws {
        let refusals: [(status: UInt32, text: String, code: POSIXErrorCode)] = [
            (0xc000_006d, Self.logonFailure, .ECONNREFUSED), (0xc000_0022, "0xC0000022", .EACCES),
        ]
        let servers = try refusals.map { try Server(status: $0.status) }
        let lock = NSLock()
        nonisolated(unsafe) var errors = [POSIXError?](repeating: nil, count: servers.count)
        DispatchQueue.concurrentPerform(iterations: servers.count) { index in
            let error = try? Self.connectError(servers[index])
            lock.lock()
            errors[index] = error
            lock.unlock()
        }
        for (error, refusal) in zip(errors, refusals) {
            assertRefused(error, with: refusal.text)
            XCTAssertEqual(error?.code, refusal.code)
        }
    }

    func testAHangUpWhileConnectingStaysWithoutAStatus() throws {
        assertNoStatus(try Self.connectError(Server(status: nil)))
    }

    /// libsmb2 drops the status of an earlier request when it opens a socket.
    func testAStatusOfAnEarlierRequestIsNotTakenForTheConnect() throws {
        let client = try SMB2Client(timeout: 30)
        try client.withThreadSafeContext { $0.pointee.nterror = Int32(bitPattern: 0xc000_0035) }
        XCTAssertThrowsError(try Self.connect(client, to: Server(status: nil))) { assertNoStatus($0) }
    }

    /// Only a connect takes the status: a connection that is lost later stays one without a reason.
    func testAStatusOfAnEarlierRequestIsNotTakenForALostConnection() throws {
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends), 0)
        defer { close(ends[1]) }
        _ = fcntl(ends[0], F_SETFL, fcntl(ends[0], F_GETFL, 0) | O_NONBLOCK)
        let client = try SMB2Client(timeout: 30)
        try client.withThreadSafeContext { context in
            context.pointee.fd = ends[0]
            context.pointee.nterror = Int32(bitPattern: 0xc000_0035)
        }
        XCTAssertEqual(shutdown(ends[1], SHUT_WR), 0)
        XCTAssertThrowsError(try client.echo()) { assertNoStatus($0) }
    }

    // MARK: With a server

    private func environment(_ name: String) throws -> String {
        guard let value = ProcessInfo.processInfo.environment[name], !value.isEmpty else {
            throw XCTSkip("needs \(name)")
        }
        return value
    }

    private func refusal(share: String, password: String) async throws -> (any Error)? {
        let url = try XCTUnwrap(URL(string: environment("SMB_SERVER")))
        let credential = URLCredential(
            user: try environment("SMB_USER"), password: password, persistence: .none
        )
        let manager = try XCTUnwrap(SMB2Manager(url: url, credential: credential))
        do {
            try await manager.connectShare(name: share)
            return nil
        } catch {
            return error
        }
    }

    func testAWrongPasswordNamesItsStatus() async throws {
        let error = try await refusal(share: environment("SMB_SHARE"), password: UUID().uuidString)
        assertRefused(error, with: Self.logonFailure)
    }

    func testAMissingShareNamesItsStatus() async throws {
        let error = try await refusal(
            share: "missing-\(UUID().uuidString.prefix(8))", password: environment("SMB_PASSWORD")
        )
        assertRefused(error, with: Self.badNetworkName)
    }
}
