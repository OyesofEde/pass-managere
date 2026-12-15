# Draws the launcher icon (teal tile + white padlock) at all densities.
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$res = Join-Path $root "res"
$densities = @{ "mdpi" = 48; "hdpi" = 72; "xhdpi" = 96; "xxhdpi" = 144; "xxxhdpi" = 192 }

$teal = [System.Drawing.ColorTranslator]::FromHtml("#0E7490")
$white = [System.Drawing.Color]::White

foreach ($density in $densities.Keys) {
    $s = [float]$densities[$density]
    $bmp = New-Object System.Drawing.Bitmap([int]$s, [int]$s)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear($teal)

    # shackle (drawn first so the body covers its ends)
    $pen = New-Object System.Drawing.Pen($white, [float]($s * 0.075))
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $sw = $s * 0.26
    $sx = ($s - $sw) / 2
    $sy = $s * 0.48 - $sw
    $g.DrawArc($pen, $sx, $sy, $sw, $sw, 180, 180)

    # body
    $bw = $s * 0.42
    $bh = $s * 0.34
    $bx = ($s - $bw) / 2
    $by = $s * 0.46
    $r = $s * 0.06
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc($bx, $by, $r * 2, $r * 2, 180, 90)
    $path.AddArc($bx + $bw - $r * 2, $by, $r * 2, $r * 2, 270, 90)
    $path.AddArc($bx + $bw - $r * 2, $by + $bh - $r * 2, $r * 2, $r * 2, 0, 90)
    $path.AddArc($bx, $by + $bh - $r * 2, $r * 2, $r * 2, 90, 90)
    $path.CloseFigure()
    $brush = New-Object System.Drawing.SolidBrush($white)
    $g.FillPath($brush, $path)

    # keyhole
    $kb = New-Object System.Drawing.SolidBrush($teal)
    $kr = $s * 0.055
    $g.FillEllipse($kb, ($s / 2) - $kr, ($s * 0.55) - $kr, $kr * 2, $kr * 2)
    $g.FillRectangle($kb, ($s / 2) - ($kr * 0.4), ($s * 0.55), $kr * 0.8, $s * 0.09)

    $dir = Join-Path $res "mipmap-$density"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $bmp.Save((Join-Path $dir "ic_launcher.png"), [System.Drawing.Imaging.ImageFormat]::Png)

    $g.Dispose()
    $bmp.Dispose()
}

Write-Output "icons written to $res\mipmap-*"
