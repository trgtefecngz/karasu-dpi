# Draws res\karasu-dpi.ico: the split shield of ui\logo-brand-dark.svg in every size Windows asks for.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path -Parent $PSScriptRoot) 'res\karasu-dpi.ico'
function Get-Gradient([single]$x1, [single]$y1, [single]$x2, [single]$y2, [string]$from, [string]$to) {
    $b = New-Object Drawing.Drawing2D.LinearGradientBrush (New-Object Drawing.PointF $x1, $y1), (New-Object Drawing.PointF $x2, $y2), ([Drawing.ColorTranslator]::FromHtml($from)), ([Drawing.ColorTranslator]::FromHtml($to))
    # Beyond the ends the end colours go on, as in the SVG.
    $b.WrapMode = 'TileFlipXY'
    $b
}
function Get-Polygon([single[]]$p) {
    $path = New-Object Drawing.Drawing2D.GraphicsPath
    $points = for ($i = 0; $i -lt $p.Count; $i += 2) { New-Object Drawing.PointF $p[$i], $p[$i + 1] }
    $path.AddPolygon([Drawing.PointF[]]$points)
    $path
}
$pngs = foreach ($size in 16, 20, 24, 32, 48, 64, 256) {
    # Drawn larger and scaled down, so the cut between the halves gets clean edges.
    $big = $size * 8
    $large = New-Object Drawing.Bitmap $big, $big
    $g = [Drawing.Graphics]::FromImage($large)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.ScaleTransform($big / 32, $big / 32)
    $shield = New-Object Drawing.Drawing2D.GraphicsPath
    $shield.AddBezier(16, 3, 19.5, 3, 23.2, 4.6, 25.3, 5.65)
    $shield.AddBezier(25.3, 5.65, 26.3, 6.15, 26.8, 6.967, 26.8, 8.1)
    $shield.AddLine(26.8, 8.1, 26.8, 13.8)
    $shield.AddBezier(26.8, 13.8, 26.8, 20.9, 22.3, 26, 17.3, 28.55)
    $shield.AddBezier(17.3, 28.55, 16.433, 28.983, 15.567, 28.983, 14.7, 28.55)
    $shield.AddBezier(14.7, 28.55, 9.7, 26, 5.2, 20.9, 5.2, 13.8)
    $shield.AddLine(5.2, 13.8, 5.2, 8.1)
    $shield.AddBezier(5.2, 8.1, 5.2, 6.967, 5.7, 6.15, 6.7, 5.65)
    $shield.AddBezier(6.7, 5.65, 8.8, 4.6, 12.5, 3, 16, 3)
    $shield.CloseFigure()
    $g.SetClip((Get-Polygon 0, 0, 31.5, 0, 0, 31.5))
    $g.FillPath((Get-Gradient 5 3 18 25 '#f4f6fa' '#b5becd'), $shield)
    $g.SetClip((Get-Polygon 31.5, 0, 32, 0, 32, 32, 0, 32, 0, 31.5))
    $g.FillPath((Get-Gradient 14 4 27 29 '#38e2f8' '#0b87a1'), $shield)
    $g.ResetClip()
    $g.CompositingMode = 'SourceCopy'
    $g.DrawLine((New-Object Drawing.Pen ([Drawing.Color]::Transparent), 2.6), 2, 29.5, 30, 1.5)
    $g.CompositingMode = 'SourceOver'
    $g.FillEllipse((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(61, 0, 0, 0))), 11.5, 11.65, 9, 9)
    $g.FillEllipse((Get-Gradient 12.5 12 19.5 19.5 '#fda45a' '#f97316'), 12.05, 11.55, 7.9, 7.9)
    $g.Dispose()
    $bmp = New-Object Drawing.Bitmap $size, $size
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.DrawImage($large, 0, 0, $size, $size)
    $g.Dispose()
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
