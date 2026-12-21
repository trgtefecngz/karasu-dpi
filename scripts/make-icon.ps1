# Draws res\karasu-dpi.ico: the shield of ui\tray-good.svg in every size Windows asks for.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path -Parent $PSScriptRoot) 'res\karasu-dpi.ico'
$pngs = foreach ($size in 16, 20, 24, 32, 48, 64, 256) {
    $bmp = New-Object Drawing.Bitmap $size, $size
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.ScaleTransform($size / 32, $size / 32)
    $shield = New-Object Drawing.Drawing2D.GraphicsPath
    $shield.AddLine(16, 2, 28, 6)
    $shield.AddLine(28, 6, 28, 15)
    $shield.AddBezier(28, 15, 28, 23, 23, 28, 16, 30)
    $shield.AddBezier(16, 30, 9, 28, 4, 23, 4, 15)
    $shield.AddLine(4, 15, 4, 6)
    $shield.CloseFigure()
    $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(0x0F, 0x7B, 0xD4))), $shield)
    $pen = New-Object Drawing.Pen ([Drawing.Color]::White), 3
    $pen.StartCap = $pen.EndCap = 'Round'
    $pen.LineJoin = 'Round'
    $check = [Drawing.PointF[]]@((New-Object Drawing.PointF 10.5, 16), (New-Object Drawing.PointF 14.5, 20), (New-Object Drawing.PointF 22, 12))
    $g.DrawLines($pen, $check)
    $ms = New-Object IO.MemoryStream
    $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)
    [pscustomobject]@{ Size = $size; Bytes = $ms.ToArray() }
}
$w = New-Object IO.BinaryWriter ([IO.File]::Create($out))
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$pngs.Count)
$offset = 6 + 16 * $pngs.Count
foreach ($p in $pngs) {
    $side = if ($p.Size -eq 256) { 0 } else { $p.Size }
    $w.Write([byte]$side); $w.Write([byte]$side); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$p.Bytes.Length); $w.Write([uint32]$offset)
    $offset += $p.Bytes.Length
}
foreach ($p in $pngs) { $w.Write($p.Bytes) }
$w.Close()
Write-Host "Wrote $out"
