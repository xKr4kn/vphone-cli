import Foundation
import Testing
import VPhoneCoreKit
import VPhonePatchKit

@testable import FirmwarePatcher

/// The `/osenvironments/trusted-darwinos-environment/set-trusted-darwinos-env`
/// node in the vphone600 tree: `value = 6` asks iBoot to set
/// `chosen/darwinos-security-environment = 6`, which rejects a standard guest's
/// launchd. Standard restores must set it to 0; a trusted-darwinOS restore must
/// leave it at 6.
@Suite("Device tree trusted darwinOS environment")
struct DeviceTreeTrustedDarwinOSTests {
    struct Property {
        let name: String
        let flags: UInt16
        let value: Data

        static func string(_ name: String, _ text: String) -> Property {
            Property(name: name, flags: 0, value: Data((text + "\0").utf8))
        }

        static func integer(_ name: String, _ number: UInt32) -> Property {
            var little = number.littleEndian
            return Property(name: name, flags: 0, value: Data(bytes: &little, count: 4))
        }

        static func bytes(_ name: String, _ value: Data) -> Property {
            Property(name: name, flags: 0, value: value)
        }
    }

    struct Node {
        let properties: [Property]
        let children: [Node]

        func serialized() -> Data {
            var out = Data()
            appendLE(UInt32(properties.count), to: &out)
            appendLE(UInt32(children.count), to: &out)
            for property in properties {
                var name = Data(property.name.utf8)
                name.append(contentsOf: [UInt8](repeating: 0, count: 32 - name.count))
                out.append(name)
                appendLE(UInt16(property.value.count), to: &out)
                appendLE(property.flags, to: &out)
                out.append(property.value)
                let pad = (4 - property.value.count % 4) % 4
                out.append(contentsOf: [UInt8](repeating: 0, count: pad))
            }
            for child in children {
                out.append(child.serialized())
            }
            return out
        }
    }

    static func appendLE(_ value: UInt16, to out: inout Data) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { out.append(contentsOf: $0) }
    }

    static func appendLE(_ value: UInt32, to out: inout Data) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { out.append(contentsOf: $0) }
    }

    static func tree(trustedValue: UInt32 = 6) -> Data {
        Node(
            properties: [
                .string("name", "device-tree"),
                .string("model", "iPhone99,11"),
                .string("target-type", "VPHONE600"),
                .string("target-sub-type", "VPHONE600AP"),
                .bytes(
                    "compatible",
                    Data("VPHONE600AP\0iPhone99,11\0AppleVirtualPlatformARM\0".utf8),
                ),
                .bytes("serial-number", Data(repeating: 0, count: 12)),
            ],
            children: [
                Node(
                    properties: [
                        .string("name", "product"),
                        .integer("artwork-device-subtype", 0),
                        .integer("island-notch-location", 0),
                    ],
                    children: [],
                ),
                Node(
                    properties: [
                        .string("name", "buttons"),
                        .integer("home-button-type", 0),
                    ],
                    children: [],
                ),
                Node(
                    properties: [.string("name", "osenvironments")],
                    children: [
                        Node(
                            properties: [.string("name", "trusted-darwinos-environment")],
                            children: [
                                Node(
                                    properties: [
                                        .string("name", "set-trusted-darwinos-env"),
                                        .integer("value", trustedValue),
                                        .string("node_path", "chosen"),
                                        .string("property_name", "darwinos-security-environment"),
                                    ],
                                    children: [],
                                )
                            ],
                        )
                    ],
                ),
            ],
        ).serialized()
    }

    @Test func `standard restore zeros set-trusted-darwinos-env`() throws {
        let patcher = DeviceTreePatcher(data: Self.tree(), verbose: false)
        patcher.convertsResearchBoard = false
        let records = try patcher.findAll()
        let record = try #require(
            records.first { $0.patchID == "devicetree-cfw-trusted_darwinos_env" })
        #expect(record.originalBytes == Data([6, 0, 0, 0]))
        #expect(record.patchedBytes == Data([0, 0, 0, 0]))
    }

    @Test func `trusted darwinOS restore keeps set-trusted-darwinos-env at 6`() throws {
        let gate = VPhonePatchGate(
            declared: [
                FirmwareRestoreImagePatchSet.trustedDarwinOS,
                "devicetree-cfw-trusted_darwinos_env",
            ],
            enabled: [
                FirmwareRestoreImagePatchSet.trustedDarwinOS,
                "devicetree-cfw-trusted_darwinos_env",
            ],
        )
        let patcher = DeviceTreePatcher(data: Self.tree(), verbose: false)
        patcher.convertsResearchBoard = false
        patcher.gate = gate
        let records = try patcher.findAll()
        #expect(!records.contains { $0.patchID == "devicetree-cfw-trusted_darwinos_env" })
    }
}
