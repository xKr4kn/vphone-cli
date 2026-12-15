// KernelCustomFirmwarePatchKcall10Tests.swift — Regression coverage for the
// kcall10 cave's null-check exits.
//
// The cave is called with x0 = proc*, x1 = &uap, x2 = &retval. The three null
// checks (uap, retval, target) must return EINVAL (22) in w0; jumping straight
// to the epilogue leaks the proc pointer low32 as the syscall error instead.

import Foundation
import Testing
import VPhonePatchKit

@testable import FirmwarePatcher

@Suite("kernel-boot-kcall10")
struct KernelCustomFirmwarePatchKcall10Tests {
    static let execFileOff = 0x1000
    static let execSize = 0x2000
    static let dataFileOff = 0x3000
    static let dataSize = 0x4000
    static let sysentRows = 440
    static let sysentEntrySize = 24

    /// Minimal Mach-O with a zero-filled __TEXT_EXEC cave and a 440-row
    /// sysent-shaped __DATA_CONST table. Row 0 is the unique 8-arg munge32
    /// exemplar; every row points into __TEXT_EXEC.
    static func syntheticKernel() -> Data {
        var image = Data()
        func append32(_ value: UInt32) {
            withUnsafeBytes(of: value.littleEndian) { image.append(contentsOf: $0) }
        }
        func append64(_ value: UInt64) {
            withUnsafeBytes(of: value.littleEndian) { image.append(contentsOf: $0) }
        }
        func appendSegment(
            name: String,
            vmaddr: UInt64,
            vmsize: UInt64,
            fileoff: UInt64,
            filesize: UInt64,
            maxprot: UInt32,
            initprot: UInt32,
        ) {
            append32(0x19)  // LC_SEGMENT_64
            append32(72)
            var segname = Data(name.utf8).prefix(16)
            segname.append(contentsOf: [UInt8](repeating: 0, count: 16 - segname.count))
            image.append(segname)
            append64(vmaddr)
            append64(vmsize)
            append64(fileoff)
            append64(filesize)
            append32(maxprot)
            append32(initprot)
            append32(0)  // nsects
            append32(0)  // flags
        }

        append32(0xFEED_FACF)  // magic
        append32(0x0100_000C)  // cputype: arm64
        append32(2)  // cpusubtype: arm64e
        append32(2)  // filetype
        append32(2)  // ncmds
        append32(144)  // sizeofcmds: 2 * 72
        append32(0)  // flags
        append32(0)  // reserved
        appendSegment(
            name: "__TEXT_EXEC",
            vmaddr: 0xFFFF_FE00_0700_4000,
            vmsize: UInt64(execSize),
            fileoff: UInt64(execFileOff),
            filesize: UInt64(execSize),
            maxprot: 5,
            initprot: 5,
        )
        appendSegment(
            name: "__DATA_CONST",
            vmaddr: 0xFFFF_FE00_0702_4000,
            vmsize: UInt64(dataSize),
            fileoff: UInt64(dataFileOff),
            filesize: UInt64(dataSize),
            maxprot: 3,
            initprot: 3,
        )
        image.append(contentsOf: [UInt8](repeating: 0, count: execFileOff - image.count))
        image.append(contentsOf: [UInt8](repeating: 0, count: execSize))
        image.append(contentsOf: [UInt8](repeating: 0, count: dataFileOff - image.count))

        let execTarget: UInt64 = UInt64(execFileOff)
        let mungerTarget: UInt64 = UInt64(execFileOff + 4)
        let syCall = UInt64(1) << 63 | execTarget
        let syMunge = UInt64(1) << 63 | mungerTarget
        for row in 0..<sysentRows {
            append64(syCall)
            append64(row == 0 ? syMunge : 0)
            append32(0)  // sy_return_type
            append32(row == 0 ? 0x0020_0008 : 0)  // narg=8, arg_bytes=32 on row 0
        }
        return image
    }

    static func caveWords(from data: Data) -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(data.count / 4)
        for offset in stride(from: 0, to: data.count - 3, by: 4) {
            let value = data.withUnsafeBytes {
                UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
            words.append(value)
        }
        return words
    }

    @Test func `null error branches return EINVAL in w0 before the epilogue`() throws {
        let patcher = KernelCustomFirmwarePatcher(data: Self.syntheticKernel(), verbose: false)
        patcher.parseMachO()
        #expect(patcher.patchKcall10())

        let cave = try #require(
            patcher.patches.first(where: { $0.patchID == "kernel-boot-kcall10.cave" }))
        let words = Self.caveWords(from: cave.patchedBytes)

        let cbzOffsets = words.indices.filter { (words[$0] & 0xFF00_0000) == 0xB400_0000 }
        #expect(cbzOffsets.count == 3)
        for index in cbzOffsets {
            let imm19 = (words[index] >> 5) & 0x7FFFF
            let signed = Int32(bitPattern: imm19 << 13) >> 13
            let target = index + Int(signed)
            #expect(target >= 0 && target < words.count)
            #expect(
                words[target] == 0x2A13_03E0,
                "cbz at word \(index) must branch to `mov w0, w19`, not the epilogue",
            )
        }
    }
}
