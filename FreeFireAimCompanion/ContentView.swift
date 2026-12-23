import SwiftUI
import Foundation

struct ContentView: View {
    @AppStorage("headDrop") private var headDrop: Double = 20
    @AppStorage("horizontalOffset") private var horizontalOffset: Double = 0
    @AppStorage("targetSize") private var targetSize: Double = 44
    @AppStorage("targetSpeed") private var targetSpeed: Double = 1.0
    @AppStorage("sensitivity") private var sensitivity: Double = 1.0
    @AppStorage("autoMove") private var autoMove: Bool = true

    @State private var showMenu = false
    @State private var tripleTapCount = 0
    @State private var lastTripleTap = Date.distantPast
    @State private var showGestureHint = true

    var body: some View {
        ZStack {
            AimTrainerView(
                headDrop: headDrop,
                horizontalOffset: horizontalOffset,
                targetSize: targetSize,
                targetSpeed: targetSpeed,
                sensitivity: sensitivity,
                autoMove: autoMove
            )
            .ignoresSafeArea()

            VStack {
                HStack(alignment: .center) {
                    if showGestureHint {
                        Text("3×3 быстрых тапа — меню")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.white.opacity(0.55))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(.black.opacity(0.35), in: Capsule())
                    }

                    Spacer()

                    Button {
                        showMenu = true
                    } label: {
                        Image(systemName: "slider.horizontal.3")
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(12)
                            .background(.black.opacity(0.35), in: Circle())
                    }
                    .accessibilityLabel("Настройки")
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)

                Spacer()
            }
        }
        .contentShape(Rectangle())
        .simultaneousGesture(
            TapGesture(count: 3).onEnded { _ in
                registerTripleTap()
            }
        )
        .sheet(isPresented: $showMenu) {
            SettingsView(
                headDrop: $headDrop,
                horizontalOffset: $horizontalOffset,
                targetSize: $targetSize,
                targetSpeed: $targetSpeed,
                sensitivity: $sensitivity,
                autoMove: $autoMove
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .onAppear {
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
                withAnimation(.easeOut(duration: 0.3)) {
                    showGestureHint = false
                }
            }
        }
    }

    /// Три быстрых тройных тапа подряд открывают меню.
    private func registerTripleTap() {
        let now = Date()

        if now.timeIntervalSince(lastTripleTap) <= 1.4 {
            tripleTapCount += 1
        } else {
            tripleTapCount = 1
        }
        lastTripleTap = now

        if tripleTapCount >= 3 {
            tripleTapCount = 0
            lastTripleTap = .distantPast
            showGestureHint = false
            showMenu = true
        }
    }
}
