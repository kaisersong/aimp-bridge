import CryptoKit
import Darwin
import Foundation

// Stateless controls use the same Blood kernel as the npm package. Select the
// full Bridge exactly once, before attempting any mutable operation.
private let args = Array(CommandLine.arguments.dropFirst())
private let directory = Bundle.main.executableURL!.resolvingSymlinksInPath().deletingLastPathComponent()
private let emptyReport: Object = ["outbound":"unknown","next":"check_enrollment","proposal_round_trip":false]
private let unsupported: Object = ["outbound":"unsupported","next":"check_usage","proposal_round_trip":false]

private func emit(_ data: Data) {
    var line = data
    line.append(10)
    FileHandle.standardOutput.write(line)
}

private func verifyFile(_ name: String, _ digest: String) throws -> String {
    let path = directory.appendingPathComponent(name)
    let hash = SHA256.hash(data: try Data(contentsOf: path))
    try require(hash.map { String(format:"%02x",$0) }.joined() == digest)
    return path.path
}

private func host(_ prefix: Data? = nil) throws -> Never {
    let cli = try verifyFile("cli.js", cliHash)
    var argv = ["node", cli] + args
    if let data = prefix {
        let adapter = try verifyFile("blood-host.mjs",hostHash)
        var fds = [Int32](repeating: -1,count: 2)
        try require(data.count > 0 && data.count <= 4096 && pipe(&fds) == 0)
        // A single, private, bounded preface. Never put request bytes in argv,
        // environment variables, or a temporary file. No child or second reader.
        try require(fds[0] >= 3 && fcntl(fds[0],F_SETFD,0) != -1 && fcntl(fds[1],F_SETFL,O_NONBLOCK) != -1)
        let n = data.withUnsafeBytes { write(fds[1],$0.baseAddress,$0.count) }
        close(fds[1])
        try require(n == data.count)
        argv = ["node",adapter,String(fds[0])] + args
    }
    var raw: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
    try require(raw.allSatisfy { $0 != nil })
    raw.append(nil)
    raw.withUnsafeMutableBufferPointer { _ = execvp("node",$0.baseAddress!) }
    throw Failure.runtime
}

private func configDir(_ path: String?) -> URL {
    if let dir = path ?? ProcessInfo.processInfo.environment["AIMP_BRIDGE_DATA_DIR"] {
        return URL(fileURLWithPath: dir,isDirectory:true)
    }
    return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".aimp-bridge")
}

private func projection(_ profile: URL, _ peer: String, _ tier: String) throws -> Object {
    let identity = try Enrollment(profile)
    if try !identity.pair(peer) { return unsupported }
    let data = try identity.get("/aimp/v1/friends",directory:profile)
    // Keep the exact directory bytes. Reject duplicate keys before extracting
    // facts and never copy any contact's free-form reason into the output.
    let start: Object = ["self":identity.address,"peer":peer,"requested":tier,
                         "now":UInt64(Date().timeIntervalSince1970 * 1000)]
    var input = try encode(start)
    input.removeLast()
    input.append(Data(",\"data\":".utf8))
    input.append(data)
    input.append(125)
    var out = [UInt8](repeating: 0,count:4096)
    let length = try input.withUnsafeBytes {
        try checked(aimp_plan($0.bindMemory(to:UInt8.self).baseAddress,$0.count,&out,4096))
    }
    try require(length > 0 && length <= out.count)
    return try object(Data(out.prefix(Int(length))))
}

private func report(_ profile: URL, _ peer: String, _ tier: String = "L2", mcp: Bool = false) -> Object {
    let started = isoNow()
    var fields = (try? projection(profile, peer, tier)) ?? emptyReport
    fields["flow"] = "proposal-return"
    fields["observed_from"] = started
    fields["observed_until"] = isoNow()
    fields["device"] = "unchecked"
    fields["acceptance"] = "unknown"
    fields["automation"] = "unknown"
    fields["warning"] = warning
    if mcp { fields["recipient"] = peer }
    return fields
}

private func receipt(_ profile: URL, _ id: String, _ peer: String) throws -> Object {
    let identity = try Enrollment(profile)
    try require(try identity.pair(peer))
    try require(id.range(of:"^[A-Za-z0-9_-]{1,160}$",options:.regularExpression) != nil)
    let address = peer.lowercased()
    let target = address.replacingOccurrences(of:"@",with:"%40")
    let data = try identity.get("/aimp/v1/messages/\(id)/status?recipient=\(target)",directory:profile)
    let result = try object(data)
    guard let status = result["status"] as? String, result["id"] as? String == id,
          result["sender_address"] as? String == identity.address,
          result["recipient"] == nil || result["recipient"] as? String == address,
          let index = ["waiting","delivered","expired","held_for_review"].firstIndex(of:status) else { throw Failure.rejected }
    try require(try checked(aimp_receipt(0,UInt32(index+1),0,0)) == 1)
    return ["id":id,"recipient":address,"delivery_status":status,"observed_at":isoNow(),"resent":false]
}

private func rpc(_ frame: Data, _ buffered: Data, profile: URL, readOnly: Bool) throws {
    if frame.allSatisfy({ [9,13,32].contains($0) }) { return }
    let code = try frame.withUnsafeBytes {
        try checked(aimp_method($0.bindMemory(to:UInt8.self).baseAddress,$0.count,readOnly ? 1 : 0))
    }
    if code == 9 { try host(buffered) }
    guard code != 0, let request = try? object(frame) else {
        emit(Data(#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#.utf8))
        return
    }
    guard let id = request["id"] else { return }
    var result: Object = ["id":id,"jsonrpc":"2.0"]
    func reject(_ n: Int, _ text: String) { result["error"] = ["code":n,"message":text] }
    let params = request["params"] as? Object
    let arguments = params?["arguments"] as? Object
    switch code {
    case 1...4:
        let value = code == 1 ? serverInit : code == 2 ? (readOnly ? readCatalog : catalog) :
                    code == 3 ? resources : "{}"
        // Catalog bytes are generated from the matching SDK. Only the JSON-RPC
        // ID is input-dependent and is serialized independently.
        let encodedID = try JSONSerialization.data(withJSONObject:id, options:[.fragmentsAllowed])
        var reply = Data("{\"jsonrpc\":\"2.0\",\"id\":".utf8)
        reply.append(encodedID)
        reply.append(Data(",\"result\":".utf8))
        reply.append(Data(value.utf8))
        reply.append(125)
        emit(reply)
        return
    case 5:
        guard let peer = arguments?["recipient"] as? String else { throw Failure.rejected }
        let tier = arguments?["request_tier"] as? String ?? "L2"
        let data = try encode(report(profile,peer.trimmingCharacters(in:.whitespacesAndNewlines),tier,mcp:true))
        result["result"] = ["content":[["type":"text","text":String(decoding:data,as:UTF8.self)]]]
    case 6:
        let name = params?["name"] as? String ?? "aimp_send"
        reject(-32001,"read_only_mode: bridge started with --read-only; '\(name)' is disabled and no outbound request was made.")
    case 7: reject(-32602,"relay_url_override_forbidden: MCP tools cannot override relay_url; configure relay at bridge startup.")
    case 8: reject(-32602,"invalid_preflight_parameters")
    default: throw Failure.rejected
    }
    emit(try encode(result))
}

private func stdio(profile: URL, readOnly: Bool) throws {
    var buffer = Data()
    var chunk = [UInt8](repeating:0,count:4096)
    while true {
        if let index = buffer.firstIndex(of:10) {
            try autoreleasepool { try rpc(Data(buffer[..<index]),buffer,profile:profile,readOnly:readOnly) }
            buffer = Data(buffer.dropFirst(index+1))
            continue
        }
        if buffer.count == 4096 { try host(buffer) }
        let n = read(STDIN_FILENO,&chunk,4096-buffer.count)
        if n < 0 && errno == EINTR { continue }
        if n < 0 { throw Failure.runtime }
        if n == 0 {
            if !buffer.isEmpty { try rpc(buffer,buffer,profile:profile,readOnly:readOnly) }
            return
        }
        buffer.append(contentsOf:chunk.prefix(n))
    }
}

private func run() throws {
    try require(try checked(aimp_abi()) == 1)
    let cmd = args.first ?? ""
    if cmd == "--version" || cmd == "-v" { emit(Data(version.utf8)); return }
    if !["mcp","preflight","receipt"].contains(cmd) { try host() }
    var i=1, path:String?, target:String?, flow:String?, recipient:String?
    var flags = Set<String>()
    while i < args.count {
        let key = args[i]
        i += 1
        if key.hasPrefix("--") && !flags.insert(key).inserted { try host() }
        if key == "--data-dir" || key == "--flow" || key == "--recipient" {
            if i == args.count || args[i].hasPrefix("--") || args[i].isEmpty { try host() }
            if key == "--data-dir" { path = args[i] }
            if key == "--flow" { flow = args[i] }
            if key == "--recipient" { recipient = args[i] }
            i += 1
        } else if !key.hasPrefix("--") {
            if target != nil { try host() }
            target = key
        }
    }
    let profile = configDir(path)
    if cmd == "mcp" && target == nil && flags.contains("--no-ws") &&
        flags.isSubset(of:["--data-dir","--no-ws","--read-only"]) {
        try stdio(profile:profile,readOnly:flags.contains("--read-only"))
        return
    }
    if cmd == "preflight", let target, flow == "proposal-return", flags.contains("--json"),
       flags.isSubset(of:["--data-dir","--flow","--json"]) {
        let result = report(profile,target)
        emit(try encode(result))
        if let status = result["outbound"] as? String {
            if status == "unknown" { exit(1) }
            if status == "unsupported" { exit(2) }
        }
        return
    }
    if cmd == "receipt", let target, let recipient,
       flags.isSubset(of:["--data-dir","--recipient","--json"]) {
        emit(try encode(receipt(profile,target,recipient)))
        return
    }
    try host()
}

do {
    try run()
} catch Failure.permissions {
    FileHandle.standardError.write(Data("aimp-bridge: unsafe_profile_permissions\n".utf8))
    exit(1)
} catch Failure.network {
    FileHandle.standardError.write(Data("aimp-bridge: receipt_lookup_unavailable\n".utf8))
    exit(1)
} catch {
    FileHandle.standardError.write(Data("aimp-bridge: native_operation_failed\n".utf8))
    exit(1)
}
