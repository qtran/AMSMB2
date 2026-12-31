# AMSMB2


This is small Swift library for iOS, macOS and tvOS which wraps [libsmb2](https://github.com/sahlberg/libsmb2) and allows to connect a SMB2/3 share and do file operation.

[![Swift Version Compatibility][swift-version-image]][swift-version-url]
[![Platform Compatibility ][platform-image]][platform-url]
[![License][license-image]][license-url]
[![Release version][release-image]][release-url]


## Getting Started

To use AMSMB2, add the following dependency to your Package.swift:

```swift
dependencies: [
    .package(url: "https://github.com/amosavian/AMSMB2", .upToNextMinor(from: "3.0.0"))
]
```

You can then add the specific product dependency to your target:

```swift
dependencies: [
    .product(name: "AMSMB2", package: "AMSMB2"),
]
```

## Usage

Just read inline help to find what each function does. It's straightforward. It's thread safe.

To do listing files in directory and file operations you must use this template:

```swift
import AMSMB2

class SMBClient: @unchecked Sendable {
    /// connect to: `smb://guest@XXX.XXX.XX.XX/share`
    
    let serverURL = URL(string: "smb://XXX.XXX.XX.XX")!
    let credential = URLCredential(user: "guest", password: "", persistence: URLCredential.Persistence.forSession)
    let share = "share"
    
    lazy private var client = SMB2Manager(url: self.serverURL, credential: self.credential)!
    
    private func connect() async throws -> SMB2Manager {
        // AMSMB2 can handle queueing connection requests
        try await client.connectShare(name: self.share)
        return self.client
    }
    
    func listDirectory(path: String) {
        Task {
            do {
                let client = try await connect()
                let files = try await client.contentsOfDirectory(atPath: path)
                for entry in files {
                    print(
                        "name:", entry[.nameKey] as! String,
                        ", path:", entry[.pathKey] as! String,
                        ", type:", entry[.fileResourceTypeKey] as! URLFileResourceType,
                        ", size:", entry[.fileSizeKey] as! Int64,
                        ", modified:", entry[.contentModificationDateKey] as! Date,
                        ", created:", entry[.creationDateKey] as! Date)
                }
            } catch {
                print(error)
            }
        }
    }
    
    func moveItem(path: String, to toPath: String) {
        Task {
            do {
                let client = try await self.connect()
                try await client.moveItem(atPath: path, toPath: toPath)
                print("\(path) moved successfully.")
                
                // Disconnecting is optional, it will be called eventually
                // when `AMSMB2` object is freed.
                // You may call it explicitly to detect errors.
                try await client.disconnectShare()
            } catch {
                print(error)
            }
        }
    }
}

```

## Changes in this fork

This fork is AMSMB2 4.0.3 with these changes:

- 2026-12-16: libsmb2 keeps all contexts in one process-wide list that `smb2_init_context()` and
  `smb2_destroy_context()` change without synchronization. Contexts of different clients created or
  freed at the same time on different threads could corrupt that list (a crash or an endless loop in
  `smb2_destroy_context`). `SMB2Client` now holds one process-wide lock around creating and freeing
  contexts (`AMSMB2/Context.swift`).
- 2026-12-22: `SMB2Manager.allowsGuestSession` (off by default) lets a guest or anonymous session
  connect to a share over SMB 3.1.1. libsmb2 signs that request in every session, but a guest session
  has no signing key both sides share, so Samba rejects it. The submodule points to
  [a fork of libsmb2](https://github.com/qtran/libsmb2) (branch `patched/aff9fa6`), which is the commit
  AMSMB2 4.0.3 uses plus the option `smb2_set_allow_unsigned_guest()`.
  **Important:** a guest session is not protected against tampering. Only set this when a guest login
  is intended, never together with a real password, and set it before connecting.
- 2026-12-28: A request that ends without its reply (time limit, failed `poll`) now takes the libsmb2
  context with it. Before, the request stayed pending with pointers into memory the caller had left,
  and a late reply or the end of the context wrote there. The connection is closed, and every further
  operation on that client throws `ENOTCONN`; `connectShare` connects anew. Along with it:
  - `poll` is repeated after `EINTR` and `EAGAIN`; its other errors keep the system's code and no
    longer carry the text of an earlier server error.
  - The context is only read under its lock, and folder entries are copied while it is held.
  - A lost connection ends a read or write with an error; the unknown block size (-1) could end a
    transfer as if it were complete.
  - The libsmb2 fork checks the status before it reads the reply of an fstat or a change notification
    (a crash when the connection was lost while one was pending).
- 2026-12-31: `SMB2Manager.isGuestSession` tells whether the server took the login as a guest's or an
  anonymous one (`nil` while no share is connected). A server may let a wrong password in as a guest;
  connecting succeeds then, and nothing said so. How connections are made is unchanged.

## License

While source code shipped with project is MIT licensed, but it has static link to `libsmb2` which is `LGPL v2.1`, consequently the whole project becomes `LGPL v2.1`.

You **must** link this library dynamically to your app if you intend to distribute your app on App Store.

[swift-version-image]: https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Famosavian%2FAMSMB2%2Fbadge%3Ftype%3Dswift-versions
[swift-version-url]: https://swiftpackageindex.com/amosavian/AMSMB2
[platform-image]: https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Famosavian%2FAMSMB2%2Fbadge%3Ftype%3Dplatforms
[platform-url]: https://swiftpackageindex.com/amosavian/AMSMB2
[license-image]: https://img.shields.io/github/license/amosavian/AMSMB2.svg
[license-url]: LICENSE
[release-image]: https://img.shields.io/github/release/amosavian/AMSMB2.svg
[release-url]: https://github.com/amosavian/AMSMB2/releases
