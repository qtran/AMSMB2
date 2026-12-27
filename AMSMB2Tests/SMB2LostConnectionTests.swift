//
//  SMB2LostConnectionTests.swift
//  AMSMB2
//
//  Added 2026-12-28. Distributed under MIT license.
//

import SMB2
import XCTest

@testable import AMSMB2

/// Requests that are given up on: a time limit, a failing `poll`, a closed connection. The client's
/// socket is one end of a socket pair, the test answers on the other. No server is needed.
final class SMB2LostConnectionTests: XCTestCase {
    private static let readCommand: UInt16 = 8
    private static let objectNameCollision: UInt32 = 0xc000_0035
    private static let endOfFile: UInt32 = 0xc000_0011

    private var peer: Int32 = -1

    override func tearDown() {
        closePeer()
        super.tearDown()
    }

    private func closePeer() {
        if peer >= 0 { close(peer) }
        peer = -1
    }

    /// A client that takes itself for connected, and an open file on it.
    private func connected(timeout: TimeInterval) throws -> (client: SMB2Client, file: SMB2FileHandle) {
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends), 0)
        for end in ends {
            _ = fcntl(end, F_SETFL, fcntl(end, F_GETFL, 0) | O_NONBLOCK)
        }
        peer = ends[1]
        let client = try SMB2Client(timeout: timeout)
        try client.withThreadSafeContext { context in
            context.pointee.fd = ends[0]
            context.pointee.max_read_size = 65536
        }
        return (client, try SMB2FileHandle(fileDescriptor: compound_file_id, on: client))
    }

    /// The commands of the requests the client has sent so far, and whether it closed its end.
    private func received() -> (commands: [UInt16], closed: Bool) {
        var bytes = [UInt8]()
        var chunk = [UInt8](repeating: 0, count: 4096)
        var count = Darwin.read(peer, &chunk, chunk.count)
        while count > 0 {
            bytes += chunk[..<count]
            count = Darwin.read(peer, &chunk, chunk.count)
        }
        var commands = [UInt16]()
        var start = 0
        while start + 4 + 64 <= bytes.count {
            commands.append(UInt16(bytes[start + 16]) | UInt16(bytes[start + 17]) << 8)
            start += 4 + Int(bytes[start + 2]) << 8 + Int(bytes[start + 3])
        }
        return (commands, count == 0)
    }

    /// Answers the request with this message id with an error.
    private static func answer(on peer: Int32, message: UInt8, command: UInt16, status: UInt32) {
        var reply = [UInt8](repeating: 0, count: 4 + 64 + 9)
        reply[3] = 64 + 9
        reply.replaceSubrange(4..<8, with: [0xfe, 0x53, 0x4d, 0x42])
        reply[8] = 64
        for index in 0..<4 { reply[12 + index] = UInt8(truncatingIfNeeded: status >> (8 * index)) }
        reply[16] = UInt8(truncatingIfNeeded: command)
        reply[18] = 1  // credits
        reply[20] = 1  // a reply
        reply[28] = message
        reply[68] = 9
        XCTAssertEqual(Darwin.write(peer, reply, reply.count), reply.count)
    }

    private func assertNotConnected<T>(_ body: @autoclosure () throws -> T, line: UInt = #line) {
        XCTAssertThrowsError(try body(), line: line) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .ENOTCONN, line: line)
        }
    }

    func testATimedOutReadClosesTheConnectionAndSendsNothingMore() throws {
        var (client, file): (SMB2Client, SMB2FileHandle?) = try connected(timeout: 0.001)
        client.pollSocket = { _, _ in (0, 0) }
        XCTAssertThrowsError(try file?.pread(offset: 0, length: 1000)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .ETIMEDOUT)
        }
        file = nil  // would send a CLOSE
        let sent = received()
        XCTAssertEqual(sent.commands, [Self.readCommand])
        XCTAssertTrue(sent.closed)
        XCTAssertFalse(client.isConnected)
    }

    /// Without a context a size is an error: -1 ended a transfer as if all data was there.
    func testAClientWithoutAContextIsNotConnected() throws {
        let (client, file) = try connected(timeout: 0.001)
        client.pollSocket = { _, _ in (0, 0) }
        XCTAssertThrowsError(try file.fstat())
        assertNotConnected(try file.maxReadSize)
        assertNotConnected(try file.maxWriteSize)
        assertNotConnected(try file.read())
        assertNotConnected(try file.lseek(offset: 0, whence: .current))
        assertNotConnected(try file.fstat())
        assertNotConnected(try SMB2FileHandle(fileDescriptor: compound_file_id, on: client))
        assertNotConnected(try Optional(client).unwrap())
        XCTAssertEqual(client.fileDescriptor, -1)
        XCTAssertEqual(client.error, "")
        XCTAssertEqual(client.maximumTransactionSize, 65535)
        XCTAssertNil(client.share)
    }

    /// An error of the server ends the request, not the connection. A `poll` that fails later says
    /// why itself: with the text of the earlier answer it looked like an answer of the server.
    func testAPollErrorDoesNotRepeatTheLastServerError() throws {
        let (client, file) = try connected(timeout: 10)
        Self.answer(on: peer, message: 0, command: Self.readCommand, status: Self.objectNameCollision)
        XCTAssertThrowsError(try file.pread(offset: 0, length: 1000)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EEXIST)
            XCTAssertTrue($0.localizedDescription.contains("STATUS_OBJECT_NAME_COLLISION"))
        }
        XCTAssertTrue(client.isConnected, "an answer of the server keeps the connection")

        client.pollSocket = { _, _ in (-1, ENOMEM) }
        XCTAssertThrowsError(try file.pread(offset: 0, length: 1000)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .ENOMEM)
            XCTAssertFalse($0.localizedDescription.contains("STATUS_"), $0.localizedDescription)
        }
        XCTAssertFalse(client.isConnected)
    }

    func testAReadAtTheEndOfTheFileIsEmptyAndKeepsTheConnection() throws {
        let (client, file) = try connected(timeout: 10)
        Self.answer(on: peer, message: 0, command: Self.readCommand, status: Self.endOfFile)
        XCTAssertEqual(try file.pread(offset: 0, length: 1000), Data())
        XCTAssertTrue(client.isConnected)
        // Nobody answers the CLOSE of the handle: without this it waits for the time limit.
        XCTAssertEqual(shutdown(peer, SHUT_WR), 0)
    }

    private final class Interruptions: @unchecked Sendable {
        var left: [Int32] = [EINTR, EAGAIN, EINTR]
    }

    func testAnInterruptedPollIsRepeated() throws {
        let (client, file) = try connected(timeout: 10)
        let interruptions = Interruptions()
        client.pollSocket = { [peer] pfd, milliseconds in
            guard interruptions.left.isEmpty else { return (-1, interruptions.left.removeFirst()) }
            Self.answer(on: peer, message: 0, command: Self.readCommand, status: Self.objectNameCollision)
            return (poll(pfd, 1, milliseconds), 0)
        }
        XCTAssertThrowsError(try file.pread(offset: 0, length: 1000)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EEXIST)
        }
        XCTAssertTrue(interruptions.left.isEmpty)
        XCTAssertTrue(client.isConnected)
    }

    func testTheTimeLimitRunsOnWhilePollIsInterrupted() throws {
        let (client, file) = try connected(timeout: 0.001)
        client.pollSocket = { _, _ in (-1, EINTR) }
        XCTAssertThrowsError(try file.pread(offset: 0, length: 1000)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .ETIMEDOUT)
        }
    }

    func testAConnectionClosedDuringFstatIsAnError() throws {
        let (client, file) = try connected(timeout: 10)
        XCTAssertEqual(shutdown(peer, SHUT_WR), 0)
        XCTAssertThrowsError(try file.fstat()) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EPERM)
        }
        XCTAssertFalse(client.isConnected)
    }
}
