//
//  Context.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//
//  Modified 2026-12-16: a process-wide lock around creating and freeing
//  libsmb2 contexts (see `SMB2Client.contextListLock`).
//  Modified 2026-12-22: `setAllowsUnsignedGuest`.
//  Modified 2026-12-28: a request that is given up on takes its context with it
//  (`destroyContext`), and the context is only read under its lock.
//  Modified 2026-12-31: `isGuestSession`.
//  Modified 2027-01-02: a refused connect names the server's status
//  (`connectRefusal`).
//

import Foundation
import SMB2

/// Waits for events on one socket and returns the result of `poll` with the `errno` of that call.
typealias PollFunction = @Sendable (_ pfd: UnsafeMutablePointer<pollfd>, _ milliseconds: Int32) -> (
    result: Int32, errno: Int32
)

/// Outside of `SMB2Client`, whose own `errno` hides the system's.
private let systemPoll: PollFunction = { pfd, milliseconds in
    let result = poll(pfd, 1, milliseconds)
    return (result, errno)
}

/// Provides synchronous operation on SMB2
///
/// libsmb2 keeps pointers into the caller's memory (the callback data, a read buffer) for as long
/// as a request is pending. So a request is either finished when the call that made it returns, or
/// the context is destroyed together with it. A client without a context stays without one: every
/// further operation throws `ENOTCONN`, and nothing is sent.
final class SMB2Client: CustomDebugStringConvertible, CustomReflectable, @unchecked Sendable {
    /// Only to be used while `_context_lock` is held, see `withThreadSafeContext`.
    private(set) var context: UnsafeMutablePointer<smb2_context>?
    private var _context_lock = NSRecursiveLock()
    var timeout: TimeInterval
    /// Whether `connect` is running. Only used while `_context_lock` is held.
    private var isConnecting = false
    /// Replaced by tests.
    var pollSocket: PollFunction = systemPoll

    /// libsmb2 keeps every context in one process-wide list (`active_contexts` in init.c) that
    /// `smb2_init_context()` and `smb2_destroy_context()` change without a lock, and its removal
    /// walks the list through the global head itself. Contexts of different clients are created
    /// and freed on different threads, so a concurrent change broke the list (a crash on a NULL
    /// `next` or an endless loop in `smb2_destroy_context`). Every create and free holds this
    /// lock. It is a leaf: nothing that runs while it is held takes another lock.
    /// When updating AMSMB2: any new caller of the list's readers (`smb2_context_active`,
    /// `smb2_active_contexts`, e.g. `isActive` on master) must hold this lock as well.
    static let contextListLock = NSLock()

    init(timeout: TimeInterval) throws {
        Self.contextListLock.lock()
        defer { Self.contextListLock.unlock() }
        self.context = try smb2_init_context().unwrap()
        self.timeout = timeout
    }

    deinit {
        if isConnected {
            try? self.disconnect()
        }
        destroyContext()
    }

    /// Closes the socket and frees the context with everything that is still pending. libsmb2 ends
    /// those requests with `SMB2_STATUS_SHUTDOWN`; `generic_handler` ignores that, as the socket is
    /// closed by then. Does nothing without a context.
    private func destroyContext() {
        _context_lock.lock()
        defer { _context_lock.unlock() }
        guard let context else { return }
        self.context = nil
        Self.contextListLock.lock()
        defer { Self.contextListLock.unlock() }
        smb2_destroy_context(context)
    }

    func withThreadSafeContext<R>(_ handler: (UnsafeMutablePointer<smb2_context>) throws -> R)
        throws -> R
    {
        _context_lock.lock()
        defer {
            _context_lock.unlock()
        }
        guard let context else {
            throw POSIXError(.ENOTCONN, description: "SMB2 server not connected.")
        }
        return try handler(context)
    }

    /// A value of the context, `nil` without one.
    private func contextValue<R>(_ handler: (UnsafeMutablePointer<smb2_context>) -> R?) -> R? {
        try? withThreadSafeContext(handler)
    }

    /// A text of the context, `nil` without one.
    private func contextString(_ keyPath: KeyPath<smb2_context, UnsafePointer<CChar>?>) -> String? {
        contextValue { $0.pointee[keyPath: keyPath].map(String.init(cString:)) }
    }

    public var debugDescription: String {
        String(reflecting: self)
    }

    public var customMirror: Mirror {
        var c: [(label: String?, value: Any)] = []
        if let server {
            c.append((label: "server", value: server))
            c.append((label: "securityMode", value: securityMode))
            c.append((label: "authentication", value: authentication))
            clientGuid.map { c.append((label: "clientGuid", value: $0)) }
            c.append((label: "user", value: user))
            c.append((label: "version", value: version))
        }
        c.append((label: "isConnected", value: isConnected))
        c.append((label: "timeout", value: timeout))

        let m = Mirror(self, children: c, displayStyle: .class)
        return m
    }
}

// MARK: Setting manipulation

extension SMB2Client {
    var workstation: String {
        get {
            contextString(\.workstation) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_workstation(context, newValue)
            }
        }
    }

    var domain: String {
        get {
            contextString(\.domain) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_domain(context, newValue)
            }
        }
    }

    var user: String {
        get {
            contextString(\.user) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_user(context, newValue)
            }
        }
    }

    var password: String {
        get {
            contextString(\.password) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_password(context, newValue)
            }
        }
    }

    var securityMode: NegotiateSigning {
        get {
            contextValue { NegotiateSigning(rawValue: $0.pointee.security_mode) } ?? []
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_security_mode(context, newValue.rawValue)
            }
        }
    }

    var seal: Bool {
        get {
            contextValue { $0.pointee.seal != 0 } ?? false
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_seal(context, newValue ? 1 : 0)
            }
        }
    }

    func setAllowsUnsignedGuest(_ allowed: Bool) {
        try? withThreadSafeContext { context in
            smb2_set_allow_unsigned_guest(context, allowed ? 1 : 0)
        }
    }

    /// Whether the server flagged the session as guest or anonymous, `nil` while no share is
    /// connected. While a connection is being established the flag has no meaning yet, so an open
    /// socket is not enough.
    var isGuestSession: Bool? {
        contextValue { context in
            guard smb2_get_fd(context) != -1, context.pointee.tree_id_top > 0 else { return nil }
            return context.pointee.is_guest_session != 0
        }
    }

    var authentication: Security {
        get {
            contextValue { $0.pointee.sec } ?? .undefined
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_authentication(context, .init(bitPattern: newValue.rawValue))
            }
        }
    }

    var clientGuid: UUID? {
        contextValue { context in
            smb2_get_client_guid(context).map {
                UUID(uuid: UnsafeRawPointer($0).assumingMemoryBound(to: uuid_t.self).pointee)
            }
        }
    }

    var server: String? {
        contextString(\.server)
    }

    var share: String? {
        contextString(\.share)
    }

    var version: Version {
        contextValue { Version(rawValue: UInt32($0.pointee.dialect)) } ?? .any
    }
    
    var passthrough: Bool {
        get {
            contextValue { context in
                var result: Int32 = 0
                smb2_get_passthrough(context, &result)
                return result != 0
            } ?? false
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_passthrough(context, newValue ? 1 : 0)
            }
        }
    }

    var isConnected: Bool {
        fileDescriptor != -1
    }

    var fileDescriptor: Int32 {
        contextValue { smb2_get_fd($0) } ?? -1
    }

    /// The last error text of libsmb2, empty without a context.
    var error: String? {
        contextValue { smb2_get_error($0).map(String.init(cString:)) } ?? ""
    }
    
    var ntError: NTStatus {
        .init(rawValue: contextValue { smb2_get_nterror($0) } ?? 0)
    }
    
    var errno: Int32 {
        ntError.posixErrorCode.rawValue
    }
    
    var maximumTransactionSize: Int {
        contextValue { Int($0.pointee.max_transact_size) } ?? 65535
    }

    func whichEvents() throws -> Int16 {
        try withThreadSafeContext { Int16(truncatingIfNeeded: smb2_which_events($0)) }
    }

    /// The status the server refused a connect with, `nil` without one. libsmb2 closes the socket
    /// before it reports such a status, so `generic_handler` ignores the callback and the next
    /// read on the closed socket hides the reason. The status stays in the context. Only for a
    /// connect: later it may be one of an earlier request.
    private func connectRefusal(_ context: UnsafeMutablePointer<smb2_context>) -> (any Error)? {
        guard isConnecting else { return nil }
        do {
            try POSIXError.throwIfErrorStatus(NTStatus(rawValue: smb2_get_nterror(context)))
            return nil
        } catch {
            return error
        }
    }

    func service(revents: Int32) throws {
        try withThreadSafeContext { context in
            let result = smb2_service(context, revents)
            if result < 0 {
                let refusal = connectRefusal(context)
                destroyContext()
                if let refusal { throw refusal }
                try POSIXError.throwIfError(result, description: error)
            }
        }
    }
}

// MARK: Connectivity

extension SMB2Client {
    func connect(server: String, share: String, user: String) throws {
        try withThreadSafeContext { _ in
            isConnecting = true
            defer { isConnecting = false }
            _ = try async_await { context, cbPtr -> Int32 in
                smb2_connect_share_async(
                    context, server, share, user, SMB2Client.generic_handler, cbPtr
                )
            }
        }
    }

    func disconnect() throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_free_all_dirs(context)
            smb2_free_all_fhs(context)
            return smb2_disconnect_share_async(context, SMB2Client.generic_handler, cbPtr)
        }
    }

    func echo() throws {
        if !isConnected {
            throw POSIXError(.ENOTCONN)
        }
        try async_await { context, cbPtr -> Int32 in
            smb2_echo_async(context, SMB2Client.generic_handler, cbPtr)
        }
    }
}

// MARK: DCE-RPC

extension SMB2Client {
    func shareEnum() throws -> [SMB2Share] {
        try async_await(dataHandler: [SMB2Share].init) { context, cbPtr -> Int32 in
            smb2_share_enum_async(context, SHARE_INFO_1, SMB2Client.generic_handler, cbPtr)
        }.data
    }

    func shareEnumSwift() throws -> [SMB2Share] {
        // Connection to server service.
        let srvsvc = try SMB2FileHandle(path: "srvsvc", desiredAccess: [.read, .write], createDisposition: .open, on: self)
        // Bind command
        _ = try srvsvc.write(data: MSRPC.SrvsvcBindData())
        let recvBindData = try srvsvc.pread(offset: 0, length: Int(Int16.max))
        try MSRPC.validateBindData(recvBindData)

        guard let server else {
            throw POSIXError(.ENOTCONN, description: "SMB2 server not connected.")
        }
        // NetShareEnum request, Level 1 mean we need share name and remark.
        _ = try srvsvc.pwrite(data: MSRPC.NetShareEnumAllRequest(serverName: server), offset: 0)
        let recvData = try srvsvc.pread(offset: 0)
        return try MSRPC.NetShareEnumAllLevel1(data: recvData).shares
    }
}

// MARK: File information

extension SMB2Client {
    func stat(_ path: String) throws -> smb2_stat_64 {
        var st = smb2_stat_64()
        try withUnsafeMutablePointer(to: &st) { st in
            _ = try async_await { context, cbPtr -> Int32 in
                smb2_stat_async(context, path.canonical, st, SMB2Client.generic_handler, cbPtr)
            }
        }
        return st
    }

    func statvfs(_ path: String) throws -> smb2_statvfs {
        var st = smb2_statvfs()
        try withUnsafeMutablePointer(to: &st) { st in
            _ = try async_await { context, cbPtr -> Int32 in
                smb2_statvfs_async(context, path.canonical, st, SMB2Client.generic_handler, cbPtr)
            }
        }
        return st
    }

    func readlink(_ path: String) throws -> String {
        try async_await(dataHandler: String.init) { context, cbPtr -> Int32 in
            smb2_readlink_async(context, path.canonical, SMB2Client.generic_handler, cbPtr)
        }.data
    }
    
    func symlink(_ path: String, to destination: String) throws {
        let file = try SMB2FileHandle(path: path, flags: O_RDWR | O_CREAT | O_EXCL | O_SYMLINK | O_SYNC, on: self)
        let reparse = IOCtl.SymbolicLinkReparse(path: destination, isRelative: true)
        try file.fcntl(command: .setReparsePoint, args: reparse)
    }
}

// MARK: File operation

extension SMB2Client {
    func mkdir(_ path: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_mkdir_async(context, path.canonical, SMB2Client.generic_handler, cbPtr)
        }
    }

    func rmdir(_ path: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_rmdir_async(context, path.canonical, SMB2Client.generic_handler, cbPtr)
        }
    }
    
    func unlink(_ path: String, type: smb2_stat_64.ResourceType = .file) throws {
        switch type {
        case .directory:
            throw POSIXError(.EINVAL, description: "Use rmdir() to delete a directory.")
        case .file:
            try async_await { context, cbPtr -> Int32 in
                smb2_unlink_async(context, path.canonical, SMB2Client.generic_handler, cbPtr)
            }
        case .link:
            let file = try SMB2FileHandle(path: path, flags: O_RDWR | O_SYMLINK, on: self)
            try file.setInfo(smb2_file_disposition_info(delete_pending: 1), infoClass: .disposition)
        default:
            preconditionFailure("Not supported file type.")
        }
    }

    func rename(_ path: String, to newPath: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_rename_async(
                context, path.canonical, newPath.canonical, SMB2Client.generic_handler, cbPtr
            )
        }
    }

    func truncate(_ path: String, toLength: UInt64) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_truncate_async(
                context, path.canonical, toLength, SMB2Client.generic_handler, cbPtr
            )
        }
    }
}

// MARK: Async operation handler

extension SMB2Client {
    private class CBData {
        var result: Int32 = .init(NTStatus.success.rawValue)
        var isFinished: Bool = false
        var dataHandler: ((UnsafeMutableRawPointer?) -> Void)?
        var status: NTStatus {
            NTStatus(rawValue: result)
        }
    }

    /// Returns once the request is finished. When it throws, the request is gone together with the
    /// context: a late reply must not find pointers into memory the caller has left.
    private func wait_for_reply(_ cb: CBData) throws {
        do {
            let startDate = Date()
            while !cb.isFinished {
                var pfd = pollfd()
                pfd.fd = fileDescriptor
                pfd.events = try whichEvents()

                if pfd.fd < 0 {
                    if let context, let refusal = connectRefusal(context) { throw refusal }
                    throw POSIXError(.init(errno), description: error)
                }

                let polled = pollSocket(&pfd, 1000)
                if polled.result < 0 {
                    // Not libsmb2's error text: that one is of an earlier request.
                    guard polled.errno == EINTR || polled.errno == EAGAIN else {
                        throw POSIXError(.init(polled.errno))
                    }
                    pfd.revents = 0
                }

                if pfd.revents == 0 {
                    if timeout > 0, Date().timeIntervalSince(startDate) > timeout {
                        throw POSIXError(.ETIMEDOUT)
                    }
                    continue
                }

                try service(revents: Int32(pfd.revents))
            }
        } catch {
            destroyContext()
            throw error
        }
    }

    static let generic_handler: smb2_command_cb = { smb2, status, command_data, cbdata in
        do {
            guard try smb2.unwrap().pointee.fd >= 0 else { return }
            let cbdata = try cbdata.unwrap().bindMemory(to: CBData.self, capacity: 1).pointee
            if NTStatus(rawValue: status) != .success {
                cbdata.result = status
            }
            cbdata.dataHandler?(command_data)
            cbdata.isFinished = true
        } catch {}
    }

    typealias ContextHandler<R> = (_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?)
        throws -> R
    typealias UnsafeContextHandler<R> = (
        _ context: UnsafeMutablePointer<smb2_context>, _ dataPtr: UnsafeMutableRawPointer?
    ) throws -> R

    @discardableResult
    func async_await(execute handler: UnsafeContextHandler<Int32>) throws -> Int32 {
        try async_await(dataHandler: { _, _ in }, execute: handler).result
    }

    @discardableResult
    func async_await<DataType>(
        dataHandler: @escaping ContextHandler<DataType>,
        execute handler: UnsafeContextHandler<Int32>
    )
        throws -> (result: Int32, data: DataType)
    {
        try withThreadSafeContext { context -> (Int32, DataType) in
            let cb = CBData()
            var resultData: DataType?
            var dataHandlerError: (any Error)?
            cb.dataHandler = { ptr in
                do {
                    resultData = try dataHandler(self, ptr)
                } catch {
                    dataHandlerError = error
                }
            }
            // libsmb2 holds the pointer until the request is finished or its context destroyed.
            var cbReference = cb
            try withUnsafeMutablePointer(to: &cbReference) { cbPtr in
                let result = try handler(context, cbPtr)
                try POSIXError.throwIfError(result, description: error)
                try wait_for_reply(cb)
            }
            let cbResult = cb.result

            try POSIXError.throwIfError(cbResult, description: error)
            if let error = dataHandlerError { throw error }
            return try (cbResult, resultData.unwrap())
        }
    }

    @discardableResult
    func async_await_pdu(execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>)
        throws -> UInt32
    {
        try async_await_pdu(dataHandler: { _, _ in }, execute: handler).status
    }

    @discardableResult
    func async_await_pdu<DataType>(
        dataHandler: @escaping ContextHandler<DataType>,
        execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>
    )
        throws -> (status: UInt32, data: DataType)
    {
        try withThreadSafeContext { context -> (UInt32, DataType) in
            let cb = CBData()
            var resultData: DataType?
            var dataHandlerError: (any Error)?
            cb.dataHandler = { ptr in
                do {
                    resultData = try dataHandler(self, ptr)
                } catch {
                    dataHandlerError = error
                }
            }
            // libsmb2 holds the pointer until the request is finished or its context destroyed.
            var cbReference = cb
            try withUnsafeMutablePointer(to: &cbReference) { cbPtr in
                let pdu = try handler(context, cbPtr).unwrap()
                smb2_queue_pdu(context, pdu)
                try wait_for_reply(cb)
            }

            try POSIXError.throwIfErrorStatus(cb.status)
            if let error = dataHandlerError { throw error }
            return try (cb.status.rawValue, resultData.unwrap())
        }
    }
}

extension SMB2Client {
    struct NegotiateSigning: OptionSet, Sendable, CustomStringConvertible {
        var rawValue: UInt16
        
        var description: String {
            var result: [String] = []
            if contains(.enabled) { result.append("Enabled") }
            if contains(.required) { result.append("Required") }
            return result.joined(separator: ", ")
        }
        
        static let enabled = NegotiateSigning(rawValue: SMB2_NEGOTIATE_SIGNING_ENABLED)
        static let required = NegotiateSigning(rawValue: SMB2_NEGOTIATE_SIGNING_REQUIRED)
    }

    typealias Version = smb2_negotiate_version
    typealias Security = smb2_sec
}

extension SMB2.smb2_negotiate_version: Swift.Hashable, Swift.CustomStringConvertible {
    static let any = SMB2_VERSION_ANY
    static let v2 = SMB2_VERSION_ANY2
    static let v3 = SMB2_VERSION_ANY3
    static let v2_02 = SMB2_VERSION_0202
    static let v2_10 = SMB2_VERSION_0210
    static let v3_00 = SMB2_VERSION_0300
    static let v3_02 = SMB2_VERSION_0302
    static let v3_11 = SMB2_VERSION_0311
    
    public var description: String {
        switch self {
        case .any: return "Any"
        case .v2: return "2.0"
        case .v3: return "3.0"
        case .v2_02: return "2.02"
        case .v2_10: return "2.10"
        case .v3_00: return "3.00"
        case .v3_02: return "3.02"
        case .v3_11: return "3.11"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_negotiate_version, rhs: smb2_negotiate_version) -> Bool {
        lhs.rawValue == rhs.rawValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawValue)
    }
}

extension SMB2.smb2_sec: Swift.Hashable, Swift.CustomStringConvertible {
    static let undefined = SMB2_SEC_UNDEFINED
    static let ntlmSsp = SMB2_SEC_NTLMSSP
    static let kerberos5 = SMB2_SEC_KRB5
    
    public var description: String {
        switch self {
        case .undefined: return "Undefined"
        case .ntlmSsp: return "NTLM SSP"
        case .kerberos5: return "Kerberos5"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_sec, rhs: smb2_sec) -> Bool {
        lhs.rawValue == rhs.rawValue
    }
}

struct SMB2Share {
    let name: String
    let props: ShareProperties
    let comment: String
}

struct ShareProperties: RawRepresentable {
    enum ShareType: UInt32 {
        case diskTree
        case printQueue
        case device
        case ipc
    }

    let rawValue: UInt32

    var type: ShareType {
        ShareType(rawValue: rawValue & 0x0fff_ffff)!
    }

    var isTemporary: Bool {
        rawValue & UInt32(bitPattern: SHARE_TYPE_TEMPORARY) != 0
    }

    var isHidden: Bool {
        rawValue & SHARE_TYPE_HIDDEN != 0
    }
}

struct NTStatus: LocalizedError, Hashable, Sendable {
    enum Severity: UInt32, Hashable, Sendable, CustomStringConvertible {
        case success
        case info
        case warning
        case error
        
        var description: String {
            switch self {
            case .success: return "Success"
            case .info: return "Info"
            case .warning: return "Warning"
            case .error: return "Error"
            }
        }
        
        init(status: NTStatus) {
            self = switch status.rawValue & SMB2_STATUS_SEVERITY_MASK {
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_SUCCESS):
                .success
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_INFO):
                .info
            case SMB2_STATUS_SEVERITY_WARNING:
                .warning
            case SMB2_STATUS_SEVERITY_ERROR:
                .error
            default:
                .success
            }
        }
    }
    
    let rawValue: UInt32
    
    init(rawValue: UInt32) {
        self.rawValue = rawValue
    }
    
    init(rawValue: Int32) {
        self.rawValue = .init(bitPattern: rawValue)
    }
    
    var errorDescription: String? {
        nterror_to_str(rawValue).map(String.init(cString:))
    }
    
    var posixErrorCode: POSIXErrorCode {
        .init(nterror_to_errno(rawValue))
    }
    
    var severity: Severity {
        .init(status: self)
    }
    
    static let success = Self(rawValue: SMB2_STATUS_SUCCESS)
}
