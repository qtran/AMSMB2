//
//  SMB2GuestSessionTests.swift
//  AMSMB2
//
//  Added 2026-12-31. Distributed under MIT license.
//

import SMB2
import XCTest

@testable import AMSMB2

/// `isGuestSession` without a server: the client's socket is one end of a socket pair, and the
/// context is put into the state libsmb2 leaves it in.
final class SMB2GuestSessionTests: XCTestCase {
    private var peer: Int32 = -1

    override func tearDown() {
        if peer >= 0 { close(peer) }
        peer = -1
        super.tearDown()
    }

    /// A client with an open socket whose session is set up, but without a share.
    private func client(guest: Bool) throws -> SMB2Client {
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends), 0)
        peer = ends[1]
        let client = try SMB2Client(timeout: 0.001)
        try client.withThreadSafeContext { context in
            context.pointee.fd = ends[0]
            context.pointee.is_guest_session = guest ? 1 : 0
        }
        client.pollSocket = { _, _ in (0, 0) }  // no answer ever comes
        return client
    }

    func testAManagerWithoutAConnectionDoesNotKnow() throws {
        let url = try XCTUnwrap(URL(string: "smb://192.0.2.1"))
        let manager = try XCTUnwrap(SMB2Manager(url: url, credential: nil))
        XCTAssertNil(manager.isGuestSession)
    }

    func testItSaysWhatTheServerFlaggedWhileAShareIsConnected() throws {
        for guest in [true, false] {
            let client = try client(guest: guest)
            XCTAssertNil(client.isGuestSession, "no share yet")
            _ = try client.withThreadSafeContext { smb2_connect_tree_id($0, 1) }
            XCTAssertEqual(client.isGuestSession, guest)
            XCTAssertThrowsError(try client.echo())  // the time limit ends the connection
            XCTAssertNil(client.isGuestSession, "connection lost")
            close(peer)
            peer = -1
        }
    }
}
