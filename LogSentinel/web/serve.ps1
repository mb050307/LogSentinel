$port = 8080
$webRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$repoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $webRoot))
$reportsRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot "reports"))

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$port/")
$listener.Start()
Write-Host "LogSentinel web server active at http://127.0.0.1:$port/"

try {
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        $request = $context.Request
        $response = $context.Response

        $localPath = $request.Url.LocalPath
        if ($localPath -eq "/" -or [string]::IsNullOrEmpty($localPath)) {
            $localPath = "/index.html"
        }

        $baseDir = $webRoot
        $relPath = $localPath.TrimStart('/')
        if ($relPath.StartsWith("reports/")) {
            $baseDir = $reportsRoot
            $relPath = $relPath.Substring(8)
        }

        $candidate = Join-Path $baseDir ($relPath.Replace('/', '\'))
        $fullPath = [System.IO.Path]::GetFullPath($candidate)

        # Prevent directory traversal outside baseDir
        $isAllowed = $fullPath.StartsWith($baseDir + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)
        if ($isAllowed -and (Test-Path $fullPath -PathType Leaf)) {
            $ext = [System.IO.Path]::GetExtension($fullPath).ToLower()
            switch ($ext) {
                ".html" { $response.ContentType = "text/html; charset=utf-8" }
                ".css"  { $response.ContentType = "text/css; charset=utf-8" }
                ".js"   { $response.ContentType = "application/javascript; charset=utf-8" }
                ".json" { $response.ContentType = "application/json; charset=utf-8" }
                ".md"   { $response.ContentType = "text/markdown; charset=utf-8" }
                ".txt"  { $response.ContentType = "text/plain; charset=utf-8" }
                default { $response.ContentType = "application/octet-stream" }
            }
            $bytes = [System.IO.File]::ReadAllBytes($fullPath)
            $response.ContentLength64 = $bytes.Length
            $response.OutputStream.Write($bytes, 0, $bytes.Length)
        } else {
            $response.StatusCode = 404
            $notFound = [System.Text.Encoding]::UTF8.GetBytes("404 Not Found")
            $response.OutputStream.Write($notFound, 0, $notFound.Length)
        }
        $response.OutputStream.Close()
    }
} finally {
    $listener.Stop()
}
