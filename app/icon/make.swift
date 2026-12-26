// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
// swift make.swift source.webp out.iconset : cuts the rounded square out of the artwork and renders the macOS icon sizes
import AppKit
let src = NSImage(contentsOfFile: CommandLine.arguments[1])!.cgImage(forProposedRect: nil, context: nil, hints: nil)!
let W = src.width, H = src.height, cs = CGColorSpace(name: CGColorSpace.sRGB)!
var px = [UInt8](repeating: 0, count: W*H*4)
CGContext(data: &px, width: W, height: H, bitsPerComponent: 8, bytesPerRow: W*4, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!.draw(src, in: CGRect(x: 0, y: 0, width: W, height: H))
func opaque(_ x: Int, _ y: Int) -> Bool { px[(y*W+x)*4+3] > 128 }
let L = (0..<W).first { opaque($0, H/2) }!, R = (0..<W).last { opaque($0, H/2) }!, T = (0..<H).first { opaque(W/2, $0) }!, B = (0..<H).last { opaque(W/2, $0) }!
print("art", W, H, "bbox", L, T, R, B)
let crop = src.cropping(to: CGRect(x: L, y: T, width: R-L+1, height: B-T+1))! // keeps the artwork's own transparent corners
func render(_ n: Int) -> CGImage {
  let c = CGContext(data: nil, width: n, height: n, bitsPerComponent: 8, bytesPerRow: 0, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
  c.interpolationQuality = .high
  let s = CGFloat(n)/1024, r = CGRect(x: 100*s, y: 100*s, width: 824*s, height: 824*s) // Apple's icon grid
  c.draw(crop, in: r)
  return c.makeImage()!
}
let out = CommandLine.arguments[2]; try! FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
for (n, name) in [(16,"16x16"),(32,"16x16@2x"),(32,"32x32"),(64,"32x32@2x"),(128,"128x128"),(256,"128x128@2x"),(256,"256x256"),(512,"256x256@2x"),(512,"512x512"),(1024,"512x512@2x")] {
  try! NSBitmapImageRep(cgImage: render(n)).representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}
