// PMSS Sample App - Security Dashboard View
// Copyright (c) 2025 PayMedia. All rights reserved.

import SwiftUI
import DeviceShield
import AppShield
import Core

struct SecurityDashboardView: View {
    @StateObject private var viewModel = DashboardViewModel()

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    // Risk Score Card
                    riskScoreCard

                    // Action Buttons
                    actionButtons

                    // Detection Signals Card
                    signalsCard

                    // Threat Log Card
                    threatLogCard
                }
                .padding()
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("PMSS Sample")
            .onAppear {
                viewModel.runAllChecks()
            }
        }
    }

    // MARK: - Risk Score Card

    private var riskScoreCard: some View {
        VStack(spacing: 8) {
            Text("Device Trust Score")
                .font(.caption)
                .foregroundColor(.secondary)

            Text("\(viewModel.trustScore)")
                .font(.system(size: 48, weight: .bold, design: .rounded))
                .foregroundColor(viewModel.scoreColor)

            Text(viewModel.riskLevel)
                .font(.title2.bold())
                .foregroundColor(viewModel.scoreColor)

            if viewModel.isScanning {
                ProgressView("Scanning...")
                    .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(20)
        .background(Color(.systemBackground))
        .cornerRadius(12)
        .shadow(color: .black.opacity(0.1), radius: 4, y: 2)
    }

    // MARK: - Action Buttons

    private var actionButtons: some View {
        HStack(spacing: 12) {
            Button(action: { viewModel.runAllChecks() }) {
                Text("REFRESH")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
            }
            .buttonStyle(.borderedProminent)

            Button(action: { viewModel.clearLog() }) {
                Text("CLEAR LOG")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
            }
            .buttonStyle(.bordered)
        }
    }

    // MARK: - Signals Card

    private var signalsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Detection Signals (\(viewModel.signals.count))")
                .font(.caption.bold())
                .foregroundColor(.secondary)

            if viewModel.signals.isEmpty {
                Text("No signals detected")
                    .font(.system(.body, design: .monospaced))
                    .foregroundColor(.green)
            } else {
                ForEach(viewModel.signals, id: \.self) { signal in
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundColor(.red)
                            .font(.caption)
                        Text(signal)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundColor(.primary)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.systemBackground))
        .cornerRadius(12)
        .shadow(color: .black.opacity(0.1), radius: 4, y: 2)
    }

    // MARK: - Threat Log Card

    private var threatLogCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Threat Log")
                .font(.caption.bold())
                .foregroundColor(.secondary)

            if viewModel.logEntries.isEmpty {
                Text("No threats detected yet.")
                    .font(.system(.body, design: .monospaced))
                    .foregroundColor(.secondary)
            } else {
                ForEach(viewModel.logEntries, id: \.self) { entry in
                    Text(entry)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.primary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.systemBackground))
        .cornerRadius(12)
        .shadow(color: .black.opacity(0.1), radius: 4, y: 2)
    }
}

// MARK: - ViewModel

// Production usage with backend:
// try await PMSS.shared.initialize(activationToken: "eyJ...")
//
// Standalone demo mode (current):
// Uses detectors directly without backend connection

@MainActor
class DashboardViewModel: ObservableObject {
    @Published var trustScore: Int = 100
    @Published var riskLevel: String = "SCANNING..."
    @Published var signals: [String] = []
    @Published var logEntries: [String] = []
    @Published var isScanning: Bool = false

    var scoreColor: Color {
        switch trustScore {
        case 85...100: return .green
        case 65...84: return .orange
        case 40...64: return Color(.systemOrange)
        default: return .red
        }
    }

    func runAllChecks() {
        isScanning = true
        signals.removeAll()

        Task {
            // Run jailbreak detection
            let jbDetector = JailbreakDetector()
            let jbResult = jbDetector.detect()

            // Run Frida detection
            let fridaDetector = FridaDetector()
            let fridaResult = fridaDetector.detect()

            // Run Substrate detection
            let substrateDetector = SubstrateDetector()
            let substrateResult = substrateDetector.detect()

            // Run Debugger detection
            let debuggerDetector = DebuggerDetector()
            let debuggerResult = debuggerDetector.detect()

            // Run Simulator detection
            let simDetector = SimulatorDetector()
            let simResult = simDetector.detect()

            await MainActor.run {
                var allSignals: [String] = []
                var score = 100

                // Jailbreak signals
                if jbResult.isJailbroken {
                    score = min(score, jbResult.score)
                    for sig in jbResult.signals {
                        allSignals.append(sig.description)
                        addLogEntry("JAILBREAK", sig.type.rawValue, "high")
                    }
                }

                // Frida signals
                if fridaResult.isDetected {
                    score = max(0, score - 30)
                    for sig in fridaResult.signals {
                        allSignals.append("Frida: \(sig.description)")
                        addLogEntry("FRIDA", sig.type.rawValue, "critical")
                    }
                }

                // Substrate signals
                if substrateResult.isDetected {
                    score = max(0, score - 25)
                    for sig in substrateResult.signals {
                        allSignals.append("Substrate: \(sig.description)")
                        addLogEntry("HOOK_FRAMEWORK", sig.type.rawValue, "high")
                    }
                }

                // Debugger signals
                if debuggerResult.isDetected {
                    score = max(0, score - 20)
                    for sig in debuggerResult.signals {
                        allSignals.append("Debugger: \(sig.description)")
                        addLogEntry("DEBUGGER", sig.type.rawValue, "high")
                    }
                }

                // Simulator signals
                if simResult.isSimulator {
                    score = max(0, score - 15)
                    for sig in simResult.signals {
                        allSignals.append("Simulator: \(sig.description)")
                        addLogEntry("SIMULATOR", sig.type.rawValue, "medium")
                    }
                }

                self.signals = allSignals
                self.trustScore = score

                if score >= 85 {
                    self.riskLevel = "TRUSTED"
                } else if score >= 65 {
                    self.riskLevel = "MODERATE"
                } else if score >= 40 {
                    self.riskLevel = "LOW"
                } else {
                    self.riskLevel = "UNTRUSTED"
                }

                self.isScanning = false
            }
        }
    }

    func clearLog() {
        logEntries.removeAll()
    }

    private func addLogEntry(_ threatClass: String, _ detail: String, _ severity: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let time = formatter.string(from: Date())
        let entry = "[\(time)] \(threatClass) (\(severity)) -> \(detail)"
        logEntries.insert(entry, at: 0)
        if logEntries.count > 50 {
            logEntries.removeLast()
        }
    }
}
