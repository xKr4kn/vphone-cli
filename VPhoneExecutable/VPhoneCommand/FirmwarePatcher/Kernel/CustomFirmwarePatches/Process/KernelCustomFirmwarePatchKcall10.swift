// KernelCustomFirmwarePatchKcall10.swift — CFW kernel patch: kcall10 ABI-correct sysent[439] cave
//
// Historical note: derived from the legacy Python firmware patcher during the Swift migration.
//
// Strategy: Replace SYS_kas_info (sysent[439]) with a cave implementing
// the kcall10 primitive:
//   uap[0] = target function pointer
//   uap[1..7] = arg0..arg6
// Returns 64-bit X0 via retval and _SYSCALL_RET_UINT64_T.
//
// The cave is a standard ARM64e function body with PACIBSP/RETAB.
// The sysent entries use arm64e chained auth-rebase fixup pointers.

import Foundation
import VPhonePatchKit

extension KernelCustomFirmwarePatcher {
    // MARK: - Constants

    private static let sysent_max_entries = 558
    private static let sysent_entry_size = 24
    private static let sysent_pac_diversity: UInt32 = 0xBCAD

    // kcall10 semantics
    private static let kcall10_narg: UInt16 = 8
    private static let kcall10_arg_bytes: UInt16 = 32  // 8 * 4
    private static let kcall10_return_type: UInt32 = 7  // _SYSCALL_RET_UINT64_T
    private static let kcall10_einval: UInt32 = 22

    // MARK: - Entry Point

    /// ABI-correct kcall10 patch: install a sysent[439] cave.
    @discardableResult
    func patchKcall10() -> Bool {
        log("\n[CFW]kcall10: ABI-correct sysent[439] cave")

        // 1. Find sysent table base (structural; this kernel is symbol-stripped).
        guard let sysEntOff = findSysentTable() else {
            log("  [-] sysent table not found")
            return false
        }

        let entry439 = sysEntOff + 439 * Self.sysent_entry_size

        // 3. Find a reusable 8-arg munge32 helper.
        let (mungerTarget, _, matchCount) = findMunge32ForNarg(
            sysEntOff: sysEntOff,
            narg: Self.kcall10_narg,
            argBytes: Self.kcall10_arg_bytes,
        )
        guard mungerTarget >= 0 else {
            log("  [-] no unique reusable 8-arg munge32 helper found")
            return false
        }

        // 4. Build cave and allocate. The slide oracle embeds the cave's own
        //    unslid VA, so the size comes from a VA-0 build and the bytes are
        //    emitted once the cave's file offset is known.
        let caveProbe = buildKcall10Cave(caveVA: 0)
        guard let caveOff = findCodeCave(size: caveProbe.count) else {
            log("  [-] no executable code cave found for kcall10")
            return false
        }
        guard let caveVA = virtualAddress(forFileOffset: caveOff) else {
            log("  [-] cave offset 0x\(String(format: "%X", caveOff)) is outside every segment")
            return false
        }
        let caveBytes = buildKcall10Cave(caveVA: caveVA)

        // 5. Read original sysent[439] chain metadata.
        guard entry439 + Self.sysent_entry_size <= buffer.count else {
            log("  [-] sysent[439] outside file")
            return false
        }
        let oldSyCallRaw = buffer.readU64(at: entry439)
        let callNext = extractChainNext(oldSyCallRaw)

        let oldMungeRaw = buffer.readU64(at: entry439 + 8)
        let mungeNext = extractChainNext(oldMungeRaw)
        let mungeDiv = extractChainDiversity(oldMungeRaw)
        let mungeAddrDiv = extractChainAddrDiv(oldMungeRaw)
        let mungeKey = extractChainKey(oldMungeRaw)

        log("  [+] sysent table at file offset 0x\(String(format: "%X", sysEntOff))")
        log("  [+] sysent[439] entry at 0x\(String(format: "%X", entry439))")
        log(
            "  [+] reusing unique 8-arg munge32 target 0x\(String(format: "%X", mungerTarget)) (\(matchCount) matching sysent rows)"
        )
        log(
            "  [+] cave at foff 0x\(String(format: "%X", caveOff)) va 0x\(String(format: "%X", caveVA)) (0x\(String(format: "%X", caveBytes.count)) bytes)"
        )

        // 6. Emit patches.
        emit(
            caveOff,
            caveBytes,
            patchID: "kernel-boot-kcall10.cave",
            description: "kcall10 ABI-correct cave (target + 7 args -> uint64 x0)",
        )

        emit(
            entry439,
            encodeChainedAuthPtr(
                targetFoff: caveOff,
                nextVal: callNext,
                diversity: Self.sysent_pac_diversity,
                key: 0,
                addrDiv: 0,
            ),
            patchID: "kernel-boot-kcall10.sy_call",
            description:
                "sysent[439].sy_call = cave 0x\(String(format: "%X", caveOff)) (auth rebase, div=0xBCAD, next=\(callNext)) [kcall10]",
        )

        emit(
            entry439 + 8,
            encodeChainedAuthPtr(
                targetFoff: mungerTarget,
                nextVal: mungeNext,
                diversity: mungeDiv,
                key: mungeKey,
                addrDiv: mungeAddrDiv,
            ),
            patchID: "kernel-boot-kcall10.sy_munge",
            description:
                "sysent[439].sy_arg_munge32 = 8-arg helper 0x\(String(format: "%X", mungerTarget)) [kcall10]",
        )

        // sy_return_type (u32) + sy_narg (u16) + sy_arg_bytes (u16)
        var metadata = Data(count: 8)
        metadata.withUnsafeMutableBytes { ptr in
            ptr.storeBytes(
                of: Self.kcall10_return_type.littleEndian, toByteOffset: 0, as: UInt32.self)
            ptr.storeBytes(of: Self.kcall10_narg.littleEndian, toByteOffset: 4, as: UInt16.self)
            ptr.storeBytes(
                of: Self.kcall10_arg_bytes.littleEndian, toByteOffset: 6, as: UInt16.self)
        }
        emit(
            entry439 + 16,
            metadata,
            patchID: "kernel-boot-kcall10.sysent_meta",
            description: "sysent[439].sy_return_type=7,sy_narg=8,sy_arg_bytes=0x20 [kcall10]",
        )

        return true
    }

    // MARK: - Sysent Table Finder

    /// Find the sysent table base structurally — the longest run of valid 24-byte
    /// `struct sysent` rows in a DATA segment. No symbol or `_nosys` dependency:
    /// each row's `sy_call` is an arm64e chained auth-rebase pointer into executable
    /// memory and the `(sy_return_type, sy_narg, sy_arg_bytes)` trailer is sane, a
    /// shape that no unrelated data run reproduces for hundreds of entries. The base
    /// is wherever the longest such run begins (entries are back-to-back from there).
    private func findSysentTable() -> Int? {
        // Executable file-offset ranges that sy_call / sy_arg_munge32 point into.
        let execSegNames: Set = ["__TEXT_EXEC", "__TEXT_BOOT_EXEC"]
        var execRanges: [(Int, Int)] = []
        for seg in segments where execSegNames.contains(seg.name) && seg.fileSize > 0 {
            execRanges.append((Int(seg.fileOffset), Int(seg.fileOffset + seg.fileSize)))
        }
        if execRanges.isEmpty {
            execRanges = codeRanges.map { ($0.start, $0.end) }
        }
        func inExec(_ fo: Int) -> Bool {
            fo > 0 && execRanges.contains { fo >= $0.0 && fo < $0.1 }
        }

        func validEntry(_ o: Int) -> Bool {
            guard o + Self.sysent_entry_size <= buffer.count else { return false }
            guard inExec(decodeChainedPtr(buffer.readU64(at: o))) else { return false }
            let rt = buffer.data.loadLE(UInt32.self, at: o + 16)
            let narg = buffer.data.loadLE(UInt16.self, at: o + 20)
            let argBytes = buffer.data.loadLE(UInt16.self, at: o + 22)
            return rt <= 9 && narg <= 12 && argBytes <= 96
        }

        var bestBase = -1
        var bestLen = 0
        for seg in segments where seg.name.contains("DATA") && seg.fileSize > 0 {
            let sStart = Int(seg.fileOffset)
            let sEnd = min(sStart + Int(seg.fileSize), buffer.count)
            var off = sStart
            while off + Self.sysent_entry_size <= sEnd {
                if validEntry(off) {
                    let runStart = off
                    var n = 0
                    while off + Self.sysent_entry_size <= sEnd, validEntry(off) {
                        n += 1
                        off += Self.sysent_entry_size
                    }
                    if n > bestLen {
                        bestLen = n
                        bestBase = runStart
                    }
                } else {
                    off += 8  // entries are 8-byte aligned
                }
            }
        }

        // The real BSD syscall table has ~550 rows; require a decisively long run.
        guard bestLen >= 256, bestBase >= 0 else {
            log("  [-] no sysent-shaped table found (longest run \(bestLen))")
            return nil
        }
        log(
            "  [+] sysent table base at foff 0x\(String(format: "%X", bestBase)) (\(bestLen) entries)"
        )
        return bestBase
    }

    // MARK: - Munger Finder

    /// Find a reusable 8-arg munge32 helper with matching metadata.
    /// Returns (targetFoff, exemplarEntry, matchCount) or (-1, -1, 0).
    private func findMunge32ForNarg(
        sysEntOff: Int,
        narg: UInt16,
        argBytes: UInt16,
    ) -> (Int, Int, Int) {
        var candidates: [Int: [Int]] = [:]
        for idx in 0..<Self.sysent_max_entries {
            let entry = sysEntOff + idx * Self.sysent_entry_size
            guard entry + Self.sysent_entry_size <= buffer.count else { break }
            let curNarg = buffer.data.loadLE(UInt16.self, at: entry + 20)
            let curArgBytes = buffer.data.loadLE(UInt16.self, at: entry + 22)
            guard curNarg == narg, curArgBytes == argBytes else { continue }
            let rawMunge = buffer.readU64(at: entry + 8)
            let target = decodeChainedPtr(rawMunge)
            guard target > 0 else { continue }
            candidates[target, default: []].append(entry)
        }
        guard !candidates.isEmpty else { return (-1, -1, 0) }
        guard candidates.count == 1 else {
            log(
                "  [-] multiple distinct 8-arg munge32 helpers found: "
                    + candidates.keys.sorted().map { "0x\(String(format: "%X", $0))" }.joined(
                        separator: ", "))
            return (-1, -1, 0)
        }
        let (target, entries) = candidates.first!
        return (target, entries[0], entries.count)
    }

    // MARK: - kcall10 Cave Builder

    /// Virtual address of a file offset, from the parsed segment table.
    private func virtualAddress(forFileOffset foff: Int) -> UInt64? {
        for seg in segments where seg.fileSize > 0 {
            let start = Int(seg.fileOffset)
            let end = start + Int(seg.fileSize)
            if foff >= start, foff < end {
                return seg.vmAddr + UInt64(foff - start)
            }
        }
        return nil
    }

    /// Build the ABI-correct kcall10 function body.
    ///
    /// Contract:
    ///   x0 = proc*
    ///   x1 = &uthread->uu_arg[0]  (uap pointer)
    ///   x2 = &uthread->uu_rval[0] (retval pointer)
    ///
    /// uap layout (8 qwords):
    ///   [0] target function pointer
    ///   [1..7] arg0..arg6
    ///
    /// Slide oracle: a target of 0xDEADBEEF is not a function pointer; the cave
    /// answers it with this boot's KASLR slide instead of calling it. The slide
    /// is computed in-kernel as (runtime address of the `adr` below) minus its
    /// unslid VA, which the patcher embeds. Every kernel segment shares one
    /// slide, so one value addresses code and data alike.
    ///
    /// Returns EINVAL (22) on null uap/retval/target, else stores X0 (or the
    /// slide) into retval and returns 0 with _SYSCALL_RET_UINT64_T.
    private func buildKcall10Cave(caveVA: UInt64) -> Data {
        // The body is assembled as words so the forward branches can be fixed up
        // after the final layout is known; the slide path is appended after the
        // epilogue, so the three null checks skip past it.
        var code: [UInt32] = []

        code.append(ARM64.pacibspU32)
        code.append(0xD103_03FF)  // sub sp, sp, #0xC0 (room for fault_info)
        code.append(0xA901_5BF5)  // stp x21, x22, [sp, #0x10]
        code.append(0xA902_53F3)  // stp x19, x20, [sp, #0x20]
        code.append(0xA903_7BFD)  // stp x29, x30, [sp, #0x30]
        code.append(0x9100_C3FD)  // add x29, sp, #0x30
        code.append(0x5280_02D3)  // movz w19, #0x16 (EINVAL)
        code.append(0xAA01_03F4)  // mov x20, x1  (uap)
        code.append(0xAA02_03F5)  // mov x21, x2  (retval)

        let cbzUap = code.count
        code.append(0xB400_0014)  // cbz x20, exit
        let cbzRetval = code.count
        code.append(0xB400_0015)  // cbz x21, exit
        code.append(0xF940_0290)  // ldr x16, [x20]
        let cbzTarget = code.count
        code.append(0xB400_0010)  // cbz x16, exit

        // Slide oracle: cmp x16, #0xDEADBEEF
        code.append(0xD297_DDF1)  // movz x17, #0xBEEF
        code.append(0xF2BB_D5B1)  // movk x17, #0xDEAD, lsl #16
        code.append(0xEB11_021F)  // cmp x16, x17
        let beqSlide = code.count
        code.append(0x5400_0000)  // b.eq slide

        code.append(0xA940_8680)  // ldp x0, x1, [x20, #0x8]
        code.append(0xA941_8E82)  // ldp x2, x3, [x20, #0x18]
        code.append(0xA942_9684)  // ldp x4, x5, [x20, #0x28]
        code.append(0xF940_1E86)  // ldr x6, [x20, #0x38]
        // fault_info (x7): a zeroed vm_object_fault_info on the cave's own
        // stack.  x7 was forced to 0 before, which blocks vm_fault_internal's
        // fault_info paths (and its COW branch).  Zero fault_type/behavior is
        // VM_BEHAVIOR_DEFAULT, i.e. a non-COW request.
        code.append(0xA904_7FFF)  // stp xzr, xzr, [sp, #0x40]
        code.append(0xA905_7FFF)  // stp xzr, xzr, [sp, #0x50]
        code.append(0xA906_7FFF)  // stp xzr, xzr, [sp, #0x60]
        code.append(0xA907_7FFF)  // stp xzr, xzr, [sp, #0x70]
        code.append(0xA908_7FFF)  // stp xzr, xzr, [sp, #0x80]
        code.append(0xA909_7FFF)  // stp xzr, xzr, [sp, #0x90]
        code.append(0x9101_03E7)  // add x7, sp, #0x40 (fault_info)
        // Stage the callee's stack arguments: AAPCS passes arg9/arg10 at
        // [sp]/[sp+8]. Without this they alias the cave's saved x21/x22.
        code.append(0xA900_7FFF)  // stp xzr, xzr, [sp]
        // Conditional preemption bump: bit 0 of the target word is a "no
        // bump" flag.  vm_fault_internal refuses a non-zero preemption level
        // (get_preemption_level() != 0 -> KERN_FAILURE) but takes the map
        // lock, which asserts when taken at preemption 0 - so the caller
        // chooses.  x22 = flag ^ 1 is the bump amount and survives the call.
        code.append(0x9240_0216)  // and x22, x16, #1
        code.append(0xD240_02D6)  // eor x22, x22, #1
        code.append(0x927F_FA10)  // and x16, x16, #~1
        code.append(0xD538_D08B)  // mrs x11, tpidr_el1
        code.append(0xB941_A16A)  // ldr w10, [x11, #0x1a0]
        code.append(0x0B16_014A)  // add w10, w10, w22
        code.append(0xB901_A16A)  // str w10, [x11, #0x1a0]
        code.append(0xD63F_0200)  // blr x16
        // Re-enable preemption.
        code.append(0xD538_D08B)  // mrs x11, tpidr_el1
        code.append(0xB941_A16A)  // ldr w10, [x11, #0x1a0]
        code.append(0x4B16_014A)  // sub w10, w10, w22
        code.append(0xB901_A16A)  // str w10, [x11, #0x1a0]
        code.append(0xF900_02A0)  // str x0, [x21]
        code.append(0x5280_0013)  // movz w19, #0
        code.append(0x2A13_03E0)  // mov w0, w19

        let exit = code.count
        code.append(0x2A13_03E0)  // mov w0, w19 (null checks jump here with EINVAL)
        code.append(0xA941_5BF5)  // ldp x21, x22, [sp, #0x10]
        code.append(0xA942_53F3)  // ldp x19, x20, [sp, #0x20]
        code.append(0xA943_7BFD)  // ldp x29, x30, [sp, #0x30]
        code.append(0x9103_03FF)  // add sp, sp, #0xC0
        code.append(ARM64.retabU32)

        // Slide path: x17 = runtime(adr) - link VA of the adr.
        let slide = code.count
        code.append(0x1000_0011)  // adr x17, .
        let labelVA = caveVA + UInt64(slide * 4)
        code.append(0xD280_0000 | (UInt32(labelVA & 0xFFFF) << 5) | 18)  // movz x18, #lo
        code.append(0xF280_0000 | (1 << 21) | (UInt32((labelVA >> 16) & 0xFFFF) << 5) | 18)
        code.append(0xF280_0000 | (2 << 21) | (UInt32((labelVA >> 32) & 0xFFFF) << 5) | 18)
        code.append(0xF280_0000 | (3 << 21) | (UInt32((labelVA >> 48) & 0xFFFF) << 5) | 18)
        code.append(0xCB12_0231)  // sub x17, x17, x18
        code.append(0xF900_02B1)  // str x17, [x21]
        code.append(0x5280_0013)  // movz w19, #0
        code.append(0x2A13_03E0)  // mov w0, w19
        let bExit = code.count
        code.append(0x1400_0000)  // b exit

        // Branch fix-ups (imm19/imm26 are instruction counts from each site).
        func patchCBZ(_ idx: Int, to target: Int) {
            let imm = UInt32((target - idx) & 0x7FFFF)
            code[idx] = 0xB400_0000 | (imm << 5) | (code[idx] & 0x1F)
        }
        patchCBZ(cbzUap, to: exit)
        patchCBZ(cbzRetval, to: exit)
        patchCBZ(cbzTarget, to: exit)
        code[beqSlide] = 0x5400_0000 | (UInt32((slide - beqSlide) & 0x7FFFF) << 5)
        code[bExit] = 0x1400_0000 | UInt32((exit - bExit) & 0x3FFFFFF)

        var out = Data(capacity: code.count * 4)
        for word in code {
            withUnsafeBytes(of: word.littleEndian) { out.append(contentsOf: $0) }
        }
        return out
    }

    // MARK: - Chain Pointer Helpers

    /// Encode an arm64e kernel cache auth-rebase chained fixup pointer.
    private func encodeChainedAuthPtr(
        targetFoff: Int,
        nextVal: UInt32,
        diversity: UInt32,
        key: UInt32,
        addrDiv: UInt32,
    ) -> Data {
        let val: UInt64 =
            (UInt64(targetFoff) & 0x3FFF_FFFF) | (UInt64(diversity & 0xFFFF) << 32)
            | (UInt64(addrDiv & 1) << 48) | (UInt64(key & 3) << 49)
            | (UInt64(nextVal & 0xFFF) << 51) | (1 << 63)
        return withUnsafeBytes(of: val.littleEndian) { Data($0) }
    }

    private func extractChainNext(_ raw: UInt64) -> UInt32 {
        UInt32((raw >> 51) & 0xFFF)
    }

    private func extractChainDiversity(_ raw: UInt64) -> UInt32 {
        UInt32((raw >> 32) & 0xFFFF)
    }

    private func extractChainAddrDiv(_ raw: UInt64) -> UInt32 {
        UInt32((raw >> 48) & 1)
    }

    private func extractChainKey(_ raw: UInt64) -> UInt32 {
        UInt32((raw >> 49) & 3)
    }
}
