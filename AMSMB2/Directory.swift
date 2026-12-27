//
//  Directory.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//
//  Modified 2026-12-28: the entries are copied while the listing is received.
//

import Foundation
import SMB2

struct SMB2DirectoryEntry {
    let name: String
    let st: smb2_stat_64
}

extension SMB2Client {
    /// All entries of the folder. They are copied, names included, before the context can be freed:
    /// it owns libsmb2's list of them.
    func directoryEntries(_ path: String) throws -> [SMB2DirectoryEntry] {
        try async_await(dataHandler: [SMB2DirectoryEntry].init) { context, cbPtr -> Int32 in
            smb2_opendir_async(context, path, SMB2Client.generic_handler, cbPtr)
        }.data
    }
}

extension Array where Element == SMB2DirectoryEntry {
    /// The reply of `smb2_opendir_async`; closes the directory.
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        let directory = try OpaquePointer(dataPtr.unwrap())
        self = []
        try client.withThreadSafeContext { context in
            defer { smb2_closedir(context, .init(directory)) }
            while let entry = smb2_readdir(context, .init(directory)) {
                append(.init(name: String(cString: entry.pointee.name), st: entry.pointee.st))
            }
        }
    }
}
