// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "PMSS",
    platforms: [
        .iOS(.v14),
        .macOS(.v13)
    ],
    products: [
        // Core module - foundational dependency for all other modules
        .library(
            name: "PMSSCore",
            targets: ["Core"]
        ),
        // Shield modules
        .library(
            name: "PMSSAppShield",
            targets: ["AppShield"]
        ),
        .library(
            name: "PMSSOverlayShield",
            targets: ["OverlayShield"]
        ),
        .library(
            name: "PMSSRATShield",
            targets: ["RATShield"]
        ),
        .library(
            name: "PMSSDeviceShield",
            targets: ["DeviceShield"]
        ),
        .library(
            name: "PMSSCryptoShield",
            targets: ["CryptoShield"]
        ),
        .library(
            name: "PMSSAuthShield",
            targets: ["AuthShield"]
        ),
        .library(
            name: "PMSSBiometricShield",
            targets: ["BiometricShield"]
        ),
        // Orchestration module
        .library(
            name: "PMSSOrchestration",
            targets: ["Orchestration"]
        ),
        // Full suite convenience library
        .library(
            name: "PMSS",
            targets: [
                "Core",
                "AppShield",
                "OverlayShield",
                "RATShield",
                "DeviceShield",
                "CryptoShield",
                "AuthShield",
                "BiometricShield",
                "Orchestration"
            ]
        )
    ],
    targets: [
        // MARK: - Core
        .target(
            name: "Core",
            dependencies: ["PMSSNativeProbe"],
            path: "Sources/Core",
            swiftSettings: [
                .define("PMSS_SWIFT_PACKAGE")
            ]
        ),

        // MARK: - Shield Modules (stubs for now, depend on Core)
        .target(
            name: "AppShield",
            dependencies: ["Core", "PMSSNativeProbe"],
            path: "Sources/AppShield"
        ),
        .target(
            name: "OverlayShield",
            dependencies: ["Core"],
            path: "Sources/OverlayShield"
        ),
        .target(
            name: "RATShield",
            dependencies: ["Core"],
            path: "Sources/RATShield"
        ),
        // MARK: - Native C Probe (inline assembly syscalls for jailbreak detection)
        .target(
            name: "PMSSNativeProbe",
            path: "Sources/NativeProbe",
            publicHeadersPath: "include",
            cSettings: [
                .define("PMSS_IOS", to: "1")
            ],
            linkerSettings: [
                .linkedFramework("Security", .when(platforms: [.iOS, .macOS, .tvOS, .watchOS]))
            ]
        ),
        .target(
            name: "DeviceShield",
            dependencies: ["Core", "PMSSNativeProbe"],
            path: "Sources/DeviceShield"
        ),
        .target(
            name: "CryptoShield",
            dependencies: ["Core"],
            path: "Sources/CryptoShield",
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .target(
            name: "AuthShield",
            dependencies: ["Core"],
            path: "Sources/AuthShield"
        ),
        .target(
            name: "BiometricShield",
            dependencies: ["Core"],
            path: "Sources/BiometricShield"
        ),

        // MARK: - Orchestration
        .target(
            name: "Orchestration",
            dependencies: [
                "Core",
                "AppShield",
                "OverlayShield",
                "RATShield",
                "DeviceShield",
                "CryptoShield",
                "AuthShield",
                "BiometricShield"
            ],
            path: "Sources/Orchestration"
        ),

        // MARK: - Tests
        .testTarget(
            name: "CoreTests",
            dependencies: ["Core", "PMSSNativeProbe"],
            path: "Tests/CoreTests"
        ),
        .testTarget(
            name: "OverlayShieldTests",
            dependencies: ["OverlayShield", "Core"],
            path: "Tests/OverlayShieldTests"
        ),
        .testTarget(
            name: "AppShieldTests",
            dependencies: ["AppShield", "Core"],
            path: "Tests/AppShieldTests"
        ),
        .testTarget(
            name: "RATShieldTests",
            dependencies: ["RATShield", "Core"],
            path: "Tests/RATShieldTests"
        ),
        .testTarget(
            name: "CryptoShieldTests",
            dependencies: ["CryptoShield", "Core"],
            path: "Tests/CryptoShieldTests"
        )
    ]
)
