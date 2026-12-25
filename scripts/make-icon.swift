import AppKit
import CoreGraphics
import Foundation

func makeColor(_ hex: UInt32, _ alpha: CGFloat = 1.0) -> CGColor {
    let r = CGFloat((hex >> 16) & 0xFF) / 255.0
    let g = CGFloat((hex >> 8) & 0xFF) / 255.0
    let b = CGFloat(hex & 0xFF) / 255.0
    return CGColor(srgbRed: r, green: g, blue: b, alpha: alpha)
}

func renderIcon(pixels: Int, to url: URL) throws {
    let s = CGFloat(pixels)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        throw NSError(domain: "icon", code: 1)
    }
    rep.size = NSSize(width: pixels, height: pixels)
    guard let gc = NSGraphicsContext(bitmapImageRep: rep) else {
        throw NSError(domain: "icon", code: 2)
    }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = gc
    let ctx = gc.cgContext
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))
    ctx.scaleBy(x: s / 1024.0, y: s / 1024.0)

    let tileRect = CGRect(x: 96, y: 96, width: 832, height: 832)
    let tilePath = CGPath(roundedRect: tileRect, cornerWidth: 196, cornerHeight: 196, transform: nil)

    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let bgGrad = CGGradient(
        colorsSpace: CGColorSpaceCreateDeviceRGB(),
        colors: [makeColor(0x1C2D4D), makeColor(0x121E36), makeColor(0x0B1324)] as CFArray,
        locations: [0.0, 0.55, 1.0]
    )!
    ctx.drawLinearGradient(bgGrad, start: CGPoint(x: 220, y: 928), end: CGPoint(x: 824, y: 96), options: [])

    let glowGrad = CGGradient(
        colorsSpace: CGColorSpaceCreateDeviceRGB(),
        colors: [makeColor(0x22D3EE, 0.26), makeColor(0x2DD4BF, 0.08), makeColor(0x0B1324, 0.0)] as CFArray,
        locations: [0.0, 0.5, 1.0]
    )!
    ctx.drawRadialGradient(
        glowGrad,
        startCenter: CGPoint(x: 512, y: 600), startRadius: 0,
        endCenter: CGPoint(x: 512, y: 600), endRadius: 470,
        options: []
    )

    let archPath = CGMutablePath()
    archPath.move(to: CGPoint(x: 314, y: 290))
    archPath.addLine(to: CGPoint(x: 314, y: 534))
    archPath.addArc(center: CGPoint(x: 512, y: 534), radius: 198, startAngle: .pi, endAngle: 0, clockwise: true)
    archPath.addLine(to: CGPoint(x: 710, y: 290))

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 28, color: makeColor(0x000000, 0.38))
    ctx.addPath(archPath)
    ctx.setLineWidth(88)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.setStrokeColor(makeColor(0xF5F8FF))
    ctx.strokePath()
    ctx.restoreGState()

    let pillRect = CGRect(x: 466, y: 262, width: 92, height: 294)
    let pillPath = CGPath(roundedRect: pillRect, cornerWidth: 46, cornerHeight: 46, transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: 0), blur: 26, color: makeColor(0x2DD4BF, 0.36))
    ctx.addPath(pillPath)
    ctx.setFillColor(makeColor(0x67E8F9))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(pillPath)
    ctx.clip()
    let pillGrad = CGGradient(
        colorsSpace: CGColorSpaceCreateDeviceRGB(),
        colors: [makeColor(0x67E8F9), makeColor(0x2DD4BF)] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(pillGrad, start: CGPoint(x: 512, y: 556), end: CGPoint(x: 512, y: 262), options: [])
    ctx.restoreGState()

    let rimPath = CGPath(roundedRect: tileRect.insetBy(dx: 1.5, dy: 1.5), cornerWidth: 194.5, cornerHeight: 194.5, transform: nil)
    ctx.addPath(rimPath)
    ctx.setLineWidth(3)
    ctx.setStrokeColor(makeColor(0xFFFFFF, 0.12))
    ctx.strokePath()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "icon", code: 3)
    }
    try png.write(to: url)
}

let args = CommandLine.arguments
let outDir = args.count > 1 ? args[1] : "build/AppIcon.iconset"
try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

let mapping: [(Int, String)] = [
    (16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png"),
]
for (size, name) in mapping {
    try renderIcon(pixels: size, to: URL(fileURLWithPath: outDir).appendingPathComponent(name))
}
let previewPath = args.count > 2 ? args[2] : "\(outDir)-preview.png"
try renderIcon(pixels: 1024, to: URL(fileURLWithPath: previewPath))
print("iconset written to \(outDir)")
