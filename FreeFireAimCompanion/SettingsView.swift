import SwiftUI
import Foundation

struct SettingsView: View {
    @Binding var headDrop: Double
    @Binding var horizontalOffset: Double
    @Binding var targetSize: Double
    @Binding var targetSpeed: Double
    @Binding var sensitivity: Double
    @Binding var autoMove: Bool

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Цель") {
                    sliderRow(
                        title: "Опустить голову",
                        value: $headDrop,
                        range: 0...90,
                        unit: "pt"
                    )

                    sliderRow(
                        title: "Сдвиг влево / вправо",
                        value: $horizontalOffset,
                        range: -80...80,
                        unit: "pt"
                    )

                    sliderRow(
                        title: "Размер головы",
                        value: $targetSize,
                        range: 24...80,
                        unit: "pt"
                    )

                    Toggle("Движение цели", isOn: $autoMove)

                    sliderRow(
                        title: "Скорость цели",
                        value: $targetSpeed,
                        range: 0.2...2.0,
                        unit: "×"
                    )
                    .disabled(!autoMove)
                }

                Section("Управление") {
                    sliderRow(
                        title: "Чувствительность прицела",
                        value: $sensitivity,
                        range: 0.4...2.0,
                        unit: "×"
                    )
                }

                Section {
                    Button(role: .destructive) {
                        resetToDefaults()
                    } label: {
                        Text("Сбросить настройки")
                    }
                } footer: {
                    Text("Это автономный тренажёр прицеливания. Он не подключается к Free Fire, не является оверлеем и не меняет игру.")
                }
            }
            .navigationTitle("Настройки")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") {
                        dismiss()
                    }
                }
            }
        }
    }

    private func sliderRow(
        title: String,
        value: Binding<Double>,
        range: ClosedRange<Double>,
        unit: String
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title)

                Spacer()

                Text("\(formatted(value.wrappedValue)) \(unit)")
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            Slider(value: value, in: range)
        }
        .padding(.vertical, 2)
    }

    private func formatted(_ value: Double) -> String {
        if abs(value.rounded() - value) < 0.05 {
            return String(format: "%.0f", value)
        }
        return String(format: "%.1f", value)
    }

    private func resetToDefaults() {
        headDrop = 20
        horizontalOffset = 0
        targetSize = 44
        targetSpeed = 1.0
        sensitivity = 1.0
        autoMove = true
    }
}
