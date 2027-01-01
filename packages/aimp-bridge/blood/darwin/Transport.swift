// The OS adapter owns filesystem access, TLS, randomness and CryptoKit. The
// native syntax validator reads local JSON. Only CryptoKit handles signing.
import CryptoKit
import Darwin
import Foundation

typealias Object = [String: Any]
enum Failure: Error { case rejected, network, runtime, permissions }

func require(_ condition: Bool) throws {
    guard condition else { throw Failure.rejected }
}

func checked(_ value: UInt32) throws -> UInt32 {
    guard blood_last_trap_code() == 0 else { throw Failure.runtime }
    return value
}

func encode(_ value: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: value, options: [.withoutEscapingSlashes])
}

func object(_ data: Data) throws -> Object {
    guard let result = try JSONSerialization.jsonObject(with: data) as? Object else { throw Failure.rejected }
    return result
}

func validate(_ data: Data) throws {
    try require(try data.withUnsafeBytes {
        try checked(aimp_valid($0.bindMemory(to: UInt8.self).baseAddress, $0.count)) == 1
    })
}

private enum ProfileFile { case identity, deviceKey }

private func document(_ file: URL, _ kind: ProfileFile) throws -> Data {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { throw Failure.rejected }
    defer { close(fd) }
    var info = stat()
    try require(fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG &&
        info.st_size > 0 && info.st_size <= 65536)
    // Older Bridge installs created config.json with 0644. It contains only
    // enrollment metadata. It must still be owner-controlled. Device keys
    // remain owner-only, and neither file may be executable.
    let forbidden: mode_t = kind == .deviceKey ? 0o7177 : 0o7133
    guard info.st_uid == getuid(), info.st_mode & forbidden == 0 else { throw Failure.permissions }
    var bytes = Data(count: Int(info.st_size))
    let size = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
    try require(size == bytes.count)
    try validate(bytes)
    return bytes
}

func isoNow() -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: Date())
}

private func string(_ obj: Object, _ name: String) throws -> String {
    guard let s = obj[name] as? String, !s.isEmpty else { throw Failure.rejected }
    return s
}

private func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

struct Enrollment {
    let address: String
    let base: String
    let device: String
    let key: Curve25519.Signing.PrivateKey
    let snapshot: Data

    init(_ directory: URL) throws {
        let config = try document(directory.appendingPathComponent("config.json"), .identity)
        let keyData = try document(directory.appendingPathComponent("keys/device.key.json"), .deviceKey)
        let cfg = try object(config)
        let keys = try object(keyData)
        address = try string(cfg, "address")
        device = try string(cfg, "deviceId")
        let handle = try string(cfg, "handle")
        try require(address.split(separator: "@").last?.split(separator: ".").first.map(String.init) == handle)
        try require(address == address.lowercased() && address.trimmingCharacters(in: .whitespacesAndNewlines) == address)
        try require(device.utf8.count <= 256 && device.utf8.allSatisfy { $0 > 32 && $0 < 127 })
        let enrolled = try string(cfg, "relayUrl")
        base = enrolled.hasSuffix("/") ? String(enrolled.dropLast()) : enrolled
        if let override = ProcessInfo.processInfo.environment["AIMP_RELAY_URL"], !override.isEmpty {
            try require(override == base || override == base + "/")
        }
        guard let url = URLComponents(string: base), let host = url.host, !host.isEmpty else { throw Failure.rejected }
        try require(url.user == nil && url.password == nil && url.query == nil && url.fragment == nil && url.path.isEmpty)
        try require(url.scheme == "https" || (url.scheme == "http" && host == "127.0.0.1" && url.port != nil))
        guard let der = Data(base64Encoded: try string(keys, "privateKeyPkcs8B64")) else { throw Failure.rejected }
        // RFC 8410, Ed25519 PrivateKeyInfo emitted by WebCrypto.
        let header: [UInt8] = [0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]
        try require(der.count == 48 && der.starts(with: header))
        key = try Curve25519.Signing.PrivateKey(rawRepresentation: der.suffix(32))
        let pub = key.publicKey.rawRepresentation
        try require(pub.base64EncodedString() == keys["publicKeyB64"] as? String)
        try require("SHA256:" + hash(pub).base64EncodedString() == keys["keyFingerprint"] as? String)
        snapshot = hash(config) + hash(keyData)
    }

    func pair(_ peer: String) throws -> Bool {
        let a = Array(address.utf8), b = Array(peer.utf8)
        return try checked(aimp_pair(a,a.count,b,b.count)) == 1
    }

    func get(_ path: String, directory: URL) throws -> Data {
        guard let url = URL(string: base + path) else { throw Failure.rejected }
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        var rng = SystemRandomNumberGenerator()
        let nonce = (0..<12).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &rng)) }.joined()
        let a = Array(path.utf8), b = Array(nonce.utf8)
        var out = [UInt8](repeating: 0, count: 2048)
        let size = try checked(aimp_get(a,a.count,b,b.count,now,&out,2048))
        try require(size > 0 && size <= out.count)
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 12)
        req.setValue(device, forHTTPHeaderField:"X-AIMP-Device-Id")
        req.setValue(String(now), forHTTPHeaderField:"X-AIMP-Timestamp")
        req.setValue(nonce, forHTTPHeaderField:"X-AIMP-Nonce")
        let sig = try key.signature(for: Data(out.prefix(Int(size))))
        req.setValue(sig.base64EncodedString(), forHTTPHeaderField:"X-AIMP-Signature")
        try require(try Enrollment(directory).snapshot == snapshot)
        let data = try BoundedRequest().fetch(req)
        try require(try Enrollment(directory).snapshot == snapshot)
        try validate(data)
        return data
    }
}

// A serial delegate bounds decoded response bytes before retaining them.
// Never follow redirects with device headers or persist session credentials.
private final class BoundedRequest: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private var bytes = Data()
    private let done = DispatchSemaphore(value: 0)
    private var ok = false

    func fetch(_ request: URLRequest) throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 15
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        session.dataTask(with: request).resume()
        guard done.wait(timeout: .now() + 16) == .success, ok else { throw Failure.network }
        return bytes
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard bytes.count + data.count <= 1_048_576 else { dataTask.cancel(); return }
        bytes.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        ok = error == nil && (task.response as? HTTPURLResponse)?.statusCode == 200
        done.signal()
    }
}
