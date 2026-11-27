$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$sourcePath = Join-Path $PSScriptRoot 'assets\dtel-white.png'
$outputPath = Join-Path $PSScriptRoot 'assets\dtel-brand.ico'
$source = [Drawing.Image]::FromFile($sourcePath)
$sizes = @(16, 24, 32, 48, 64, 128, 256)
$entries = New-Object 'System.Collections.Generic.List[byte[]]'
try {
    foreach ($size in $sizes) {
        $bitmap = [Drawing.Bitmap]::new($size, $size)
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.Clear([Drawing.Color]::FromArgb(255, 16, 40, 61))
            $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::HighQuality
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $crop = [Drawing.Rectangle]::new(255, 210, 460, 310)
            if ($size -le 32) {
                $destination = [Drawing.Rectangle]::new(
                    [int]($size * 0.07), [int]($size * 0.19),
                    [int]($size * 0.86), [int]($size * 0.62))
            } else {
                $destination = [Drawing.Rectangle]::new(
                    [int]($size * 0.11), [int]($size * 0.08),
                    [int]($size * 0.78), [int]($size * 0.53))
            }
            $graphics.DrawImage($source, $destination, $crop, [Drawing.GraphicsUnit]::Pixel)
            if ($size -ge 48) {
                $font = [Drawing.Font]::new('Arial', [float]($size * 0.18), [Drawing.FontStyle]::Bold,
                                             [Drawing.GraphicsUnit]::Pixel)
                $format = [Drawing.StringFormat]::new()
                $format.Alignment = [Drawing.StringAlignment]::Center
                $brush = [Drawing.SolidBrush]::new([Drawing.Color]::White)
                try {
                    $box = [Drawing.RectangleF]::new(0, [float]($size * 0.68),
                                                      [float]$size, [float]($size * 0.25))
                    $graphics.DrawString('Dtel', $font, $brush, $box, $format)
                } finally {
                    $brush.Dispose()
                    $format.Dispose()
                    $font.Dispose()
                }
            }
        } finally {
            $graphics.Dispose()
        }
        $memory = [IO.MemoryStream]::new()
        try {
            $bitmap.Save($memory, [Drawing.Imaging.ImageFormat]::Png)
            $entries.Add($memory.ToArray())
        } finally {
            $memory.Dispose()
            $bitmap.Dispose()
        }
    }
} finally {
    $source.Dispose()
}

$stream = [IO.File]::Create($outputPath)
$writer = [IO.BinaryWriter]::new($stream)
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$entries.Count)
    $offset = 6 + 16 * $entries.Count
    for ($index = 0; $index -lt $entries.Count; $index++) {
        $size = $sizes[$index]
        $writer.Write([byte]($size -band 255))
        $writer.Write([byte]($size -band 255))
        $writer.Write([byte]0)
        $writer.Write([byte]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$entries[$index].Length)
        $writer.Write([uint32]$offset)
        $offset += $entries[$index].Length
    }
    foreach ($entry in $entries) {
        $writer.Write($entry)
    }
} finally {
    $writer.Dispose()
}
Write-Host "Created Dtel icon with $($entries.Count) sizes: $outputPath"
