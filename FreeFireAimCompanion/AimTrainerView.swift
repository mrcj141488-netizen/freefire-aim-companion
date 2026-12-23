import SwiftUI
import Foundation
import UIKit

struct AimTrainerView: View {
    let headDrop: Double
    let horizontalOffset: Double
    let targetSize: Double
    let targetSpeed: Double
    let sensitivity: Double
    let autoMove: Bool

    @State private var crosshair: CGPoint = .zero
    @State private var dragOrigin: CGPoint = .zero
    @State private var isDragging = false

    @State private var shots = 0
    @State private var headHits = 0
    @State private var feedback: Feedback = .idle
    @State private var feedbackToken = 0

    private let baseYRatio: CGFloat = 0.26

    private enum Feedback {
        case idle
        case head
        case body
        case miss
    }

    var body: some View {
        GeometryReader { proxy in
            let size = proxy.size

            TimelineView(.animation(minimumInterval: 1.0 / 60.0)) { timeline in
                let time = timeline.date.timeIntervalSinceReferenceDate
                let center = targetCenter(in: size, time: time)
                let headDiameter = CGFloat(targetSize)
                let body = bodyRect(for: center, headDiameter: headDiameter)

                ZStack {
                    background
                    grid(in: size)

                    silhouette(
                        headCenter: center,
                        headDiameter: headDiameter,
                        bodyRect: body
                    )

                    crosshairView(at: resolvedCrosshair(in: size))

                    if feedback != .idle {
                        feedbackView(in: size)
                    }
                }
                .frame(width: size.width, height: size.height)
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 4)
                        .onChanged { value in
                            if !isDragging {
                                isDragging = true
                                dragOrigin = resolvedCrosshair(in: size)
                            }

                            let proposed = CGPoint(
                                x: dragOrigin.x + value.translation.width * CGFloat(sensitivity),
                                y: dragOrigin.y + value.translation.height * CGFloat(sensitivity)
                            )
                            crosshair = clamped(proposed, in: size)
                        }
                        .onEnded { _ in
                            isDragging = false
                        }
                )
                .simultaneousGesture(
                    TapGesture().onEnded { _ in
                        shoot(in: size, time: Date().timeIntervalSinceReferenceDate)
                    }
                )
            }
            .overlay(alignment: .top) {
                statsView
            }
            .overlay(alignment: .bottom) {
                Text("Тяни — прицел · тап — выстрел")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.45))
                    .padding(.bottom, 22)
            }
            .overlay(alignment: .bottomLeading) {
                resetButton
            }
            .onAppear {
                if crosshair == .zero {
                    crosshair = CGPoint(x: size.width / 2, y: size.height * 0.52)
                }
            }
        }
    }

    private var background: some View {
        LinearGradient(
            colors: [
                Color(red: 0.06, green: 0.08, blue: 0.12),
                Color(red: 0.02, green: 0.03, blue: 0.05)
            ],
            startPoint: .top,
            endPoint: .bottom
        )
        .ignoresSafeArea()
    }

    private var statsView: some View {
        HStack(spacing: 8) {
            Image(systemName: "scope")
            Text("в голову \(headHits) / \(shots)")

            if shots > 0 {
                Text("·")
                    .foregroundStyle(.white.opacity(0.35))
                Text("\(Int((Double(headHits) / Double(shots) * 100).rounded()))%")
                    .foregroundStyle(.green.opacity(0.9))
            }
        }
        .font(.caption.monospacedDigit())
        .foregroundStyle(.white.opacity(0.85))
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(.black.opacity(0.42), in: Capsule())
        .padding(.top, 56)
    }

    private var resetButton: some View {
        Button {
            shots = 0
            headHits = 0
            feedback = .idle
            feedbackToken += 1
        } label: {
            Image(systemName: "arrow.counterclockwise")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.white.opacity(0.7))
                .padding(10)
                .background(.black.opacity(0.32), in: Circle())
        }
        .accessibilityLabel("Сбросить статистику")
        .padding(.leading, 16)
        .padding(.bottom, 18)
    }

    private func grid(in size: CGSize) -> some View {
        Canvas { context, canvasSize in
            let step: CGFloat = 44
            var path = Path()

            var x: CGFloat = 0
            while x <= canvasSize.width {
                path.move(to: CGPoint(x: x, y: 0))
                path.addLine(to: CGPoint(x: x, y: canvasSize.height))
                x += step
            }

            var y: CGFloat = 0
            while y <= canvasSize.height {
                path.move(to: CGPoint(x: 0, y: y))
                path.addLine(to: CGPoint(x: canvasSize.width, y: y))
                y += step
            }

            context.stroke(path, with: .color(.white.opacity(0.045)), lineWidth: 1)
        }
        .frame(width: size.width, height: size.height)
        .allowsHitTesting(false)
    }

    private func silhouette(
        headCenter: CGPoint,
        headDiameter: CGFloat,
        bodyRect: CGRect
    ) -> some View {
        let radius = headDiameter / 2
        let neckWidth = headDiameter * 0.42
        let neckHeight = headDiameter * 0.42
        let neckCenter = CGPoint(
            x: headCenter.x,
            y: headCenter.y + radius * 0.8
        )

        return ZStack {
            RoundedRectangle(cornerRadius: bodyRect.width * 0.26, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color.white.opacity(0.16),
                            Color.white.opacity(0.06)
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                .overlay(
                    RoundedRectangle(cornerRadius: bodyRect.width * 0.26, style: .continuous)
                        .stroke(.white.opacity(0.12), lineWidth: 1)
                )
                .frame(width: bodyRect.width, height: bodyRect.height)
                .position(x: bodyRect.midX, y: bodyRect.midY)

            RoundedRectangle(cornerRadius: neckWidth * 0.3, style: .continuous)
                .fill(Color.white.opacity(0.10))
                .frame(width: neckWidth, height: neckHeight)
                .position(neckCenter)

            Circle()
                .fill(
                    RadialGradient(
                        colors: [
                            Color.red.opacity(0.30),
                            Color.red.opacity(0.14)
                        ],
                        center: .center,
                        startRadius: 2,
                        endRadius: radius
                    )
                )
                .overlay(
                    Circle()
                        .stroke(Color.red.opacity(0.70), lineWidth: 1.5)
                )
                .overlay(
                    Circle()
                        .stroke(Color.white.opacity(0.18), lineWidth: 1)
                        .padding(radius * 0.34)
                )
                .frame(width: headDiameter, height: headDiameter)
                .position(headCenter)
        }
        .allowsHitTesting(false)
    }

    private func crosshairView(at point: CGPoint) -> some View {
        ZStack {
            Circle()
                .stroke(Color.white.opacity(0.18), lineWidth: 1)
                .frame(width: 44, height: 44)

            Rectangle()
                .fill(Color.white.opacity(0.9))
                .frame(width: 1.5, height: 22)

            Rectangle()
                .fill(Color.white.opacity(0.9))
                .frame(width: 22, height: 1.5)

            Circle()
                .fill(Color.green.opacity(0.95))
                .frame(width: 4, height: 4)
        }
        .position(point)
        .allowsHitTesting(false)
    }

    private func feedbackView(in size: CGSize) -> some View {
        let point = resolvedCrosshair(in: size)
        let x = min(max(point.x, 62), size.width - 62)
        let y = max(point.y - 38, 86)

        return Text(feedbackText)
            .font(.caption.bold())
            .foregroundStyle(feedbackColor)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.black.opacity(0.58), in: Capsule())
            .position(x: x, y: y)
            .allowsHitTesting(false)
    }

    private var feedbackText: String {
        switch feedback {
        case .head:
            return "В ГОЛОВУ"
        case .body:
            return "В КОРПУС"
        case .miss:
            return "МИМО"
        case .idle:
            return ""
        }
    }

    private var feedbackColor: Color {
        switch feedback {
        case .head:
            return .green
        case .body:
            return .orange
        case .miss:
            return .red
        case .idle:
            return .clear
        }
    }

    private func shoot(in size: CGSize, time: TimeInterval) {
        let center = targetCenter(in: size, time: time)
        let headDiameter = CGFloat(targetSize)
        let radius = headDiameter / 2
        let point = resolvedCrosshair(in: size)

        // Hitbox of the head sits slightly lower than the visual: aiming at the
        // lower head / upper neck registers as a headshot.
        let headHitCenter = CGPoint(x: center.x, y: center.y + 8)
        let dx = point.x - headHitCenter.x
        let dy = point.y - headHitCenter.y
        let distanceSquared = dx * dx + dy * dy

        shots += 1

        if distanceSquared <= radius * radius {
            headHits += 1
            feedback = .head
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        } else if bodyRect(for: center, headDiameter: headDiameter).contains(point) {
            feedback = .body
            UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        } else {
            feedback = .miss
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
        }

        feedbackToken += 1
        let token = feedbackToken

        DispatchQueue.main.asyncAfter(deadline: .now() + 0.55) {
            if feedbackToken == token {
                withAnimation(.easeOut(duration: 0.15)) {
                    feedback = .idle
                }
            }
        }
    }

    private func targetCenter(in size: CGSize, time: TimeInterval) -> CGPoint {
        let travel = autoMove ? min(size.width * 0.20, 80.0) : 0
        let phase = time * 1.15 * max(0.05, targetSpeed)
        let wave: CGFloat = autoMove ? CGFloat(sin(phase)) * travel : 0

        return CGPoint(
            x: size.width / 2 + CGFloat(horizontalOffset) + wave,
            y: size.height * baseYRatio + CGFloat(headDrop)
        )
    }

    private func bodyRect(for center: CGPoint, headDiameter: CGFloat) -> CGRect {
        let width = headDiameter * 1.85
        let height = headDiameter * 2.15

        return CGRect(
            x: center.x - width / 2,
            y: center.y + headDiameter * 0.36,
            width: width,
            height: height
        )
    }

    private func resolvedCrosshair(in size: CGSize) -> CGPoint {
        if crosshair == .zero {
            return CGPoint(x: size.width / 2, y: size.height * 0.52)
        }
        return crosshair
    }

    private func clamped(_ point: CGPoint, in size: CGSize) -> CGPoint {
        CGPoint(
            x: min(max(point.x, 18), max(18, size.width - 18)),
            y: min(max(point.y, 18), max(18, size.height - 18))
        )
    }
}
