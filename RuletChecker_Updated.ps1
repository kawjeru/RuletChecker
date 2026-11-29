# RuletChecker - Windows PowerShell 5.1 / WPF
# Read-only diagnostic prototype. Reports remain in memory and are sent only to the configured webhook.
# Configure webhook in the current PowerShell process:
#   $env:RULETCHECKER_WEBHOOK = 'https://discord.com/api/webhooks/...'
# RAM-only launcher usage: download this file's Raw URL and execute its content with ScriptBlock::Create.
#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$script:Findings = New-Object System.Collections.ArrayList
$script:ScanRoot = @()
$script:KeywordDb = @(
    'wurst','aristois','impact','meteor','liquidbounce','rusherhack','future client',
    'sigma client','inertia','kami blue','vape','rise client','raven b+','wildclient',
    'wild client','baritone','bleachhack','lambda client','injected','injector','cheat engine',
    'autoclicker','macro recorder','xray','x-ray','freecam','kill aura','killaura'
)
$script:SuspiciousPorts = @(4444,5555,6666,7777,1337,31337,27015,25565)

function Add-Finding {
    param([string]$Category,[string]$Severity,[string]$Name,[string]$Location,[string]$Details)
    $item = [pscustomobject]@{
        Time = (Get-Date).ToString('s')
        Category = $Category; Severity = $Severity; Name = $Name
        Location = $Location; Details = $Details
    }
    [void]$script:Findings.Add($item)
}

function Test-Keyword {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($word in $script:KeywordDb) {
        if ($Text.IndexOf($word,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            if (-not $hits.Contains($word)) { $hits.Add($word) }
        }
    }
    return $hits.ToArray()
}

function Get-MinecraftRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    $candidates = @(
        (Join-Path $env:APPDATA '.minecraft'),
        (Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\LocalCache\Roaming\.minecraft'),
        (Join-Path $env:USERPROFILE 'PrismLauncher'),
        (Join-Path $env:APPDATA 'PrismLauncher'),
        (Join-Path $env:APPDATA '.technic'),
        (Join-Path $env:APPDATA '.tlauncher'),
        (Join-Path $env:APPDATA 'MultiMC'),
        (Join-Path $env:USERPROFILE 'curseforge\minecraft')
    )
    foreach ($p in $candidates) { if (Test-Path -LiteralPath $p) { $roots.Add((Get-Item -LiteralPath $p).FullName) } }
    return $roots.ToArray()
}

function Invoke-EverythingSearch {
    param([string[]]$Terms)
    $es = Get-Command 'es.exe' -ErrorAction SilentlyContinue
    if (-not $es) {
        $possible = @("$env:ProgramFiles\Everything\es.exe","${env:ProgramFiles(x86)}\Everything\es.exe")
        foreach ($p in $possible) { if (Test-Path $p) { $es = Get-Item $p; break } }
    }
    if (-not $es) { return }
    foreach ($term in $Terms) {
        try {
            $out = & $es.Source -n 100 $term 2>$null
            foreach ($line in $out) {
                if ($line -and (Test-Path -LiteralPath $line -PathType Leaf)) {
                    $hits = Test-Keyword $line
                    if ($hits.Count -gt 0) { Add-Finding 'Everything' 'MEDIUM' ($hits -join ', ') $line 'Совпадение имени/пути, требуется ручная проверка.' }
                }
            }
        } catch { }
    }
}

function Scan-FileSystem {
    param([string[]]$Roots,[System.ComponentModel.BackgroundWorker]$Worker)
    $count = 0
    $extensions = @('.jar','.zip','.dll','.exe','.json')
    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $files = Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($file in $files) {
            $count++
            if (($count % 100) -eq 0) {
                $pct = [Math]::Min(75,[int](($count % 5000) / 5000.0 * 75))
                $Worker.ReportProgress($pct,"Проверено файлов: $count")
            }
            $hits = Test-Keyword ($file.FullName + ' ' + $file.Name)
            if ($hits.Count -gt 0) {
                Add-Finding 'File/Path' 'MEDIUM' ($hits -join ', ') $file.FullName ("Размер: {0} bytes; Изменён: {1}" -f $file.Length,$file.LastWriteTime)
            }
            if ($extensions -contains $file.Extension.ToLowerInvariant()) {
                if ($file.Extension -in @('.jar','.zip')) { Inspect-Archive $file.FullName }
                if ($file.Extension -in @('.dll','.exe')) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
                        $company = ''
                        try { $company = (Get-Item -LiteralPath $file.FullName).VersionInfo.CompanyName } catch {}
                        if ($sig.Status -ne 'Valid' -and $hits.Count -gt 0) {
                            Add-Finding 'Binary metadata' 'HIGH' $file.Name $file.FullName ("Подпись: {0}; Компания: {1}" -f $sig.Status,$company)
                        }
                    } catch {}
                }
            }
        }
    }
}

function Inspect-Archive {
    param([string]$Path)
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $entryCount = 0
        foreach ($entry in $zip.Entries) {
            $entryCount++
            $hits = Test-Keyword ($entry.FullName)
            if ($hits.Count -gt 0) {
                Add-Finding 'Archive entry' 'MEDIUM' ($hits -join ', ') ($Path + '!' + $entry.FullName) 'Совпадение имени записи архива; содержимое не исполнялось.'
            }
            if ($entry.FullName -match '(?i)(xray|x-ray|transparent|assets/minecraft/textures|shaders|models/)') {
                Add-Finding 'Resource pack / archive' 'LOW' 'Потенциально интересный ресурс' ($Path + '!' + $entry.FullName) 'Путь/имя записи заслуживает ручной проверки; это не доказательство X-Ray.'
            }
            if ($entryCount -ge 50000) { break }
        }
    } catch {
        Add-Finding 'Archive' 'LOW' 'Не удалось прочитать архив' $Path $_.Exception.Message
    } finally { if ($zip) { $zip.Dispose() } }
}

function Scan-HostsAndNetwork {
    $hosts = Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (Test-Path $hosts) {
        foreach ($line in Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue) {
            $trim = $line.Trim()
            if ($trim -and -not $trim.StartsWith('#')) {
                $hits = Test-Keyword $trim
                if ($hits.Count -gt 0 -or $trim -match '\s\*\S*') {
                    Add-Finding 'Hosts' 'MEDIUM' 'Подозрительная hosts-запись' $hosts $trim
                }
            }
        }
    }
    try {
        foreach ($c in Get-NetTCPConnection -State Established -ErrorAction Stop) {
            if ($script:SuspiciousPorts -contains [int]$c.RemotePort) {
                Add-Finding 'Network' 'LOW' 'TCP remote port match' ("{0}:{1}" -f $c.RemoteAddress,$c.RemotePort) ("PID: {0}" -f $c.OwningProcess)
            }
        }
    } catch {
        try {
            netstat -ano -p tcp | ForEach-Object {
                if ($_ -match '^\s*TCP\s+\S+\s+(\S+):(\d+)\s+ESTABLISHED') {
                    if ($script:SuspiciousPorts -contains [int]$Matches[2]) {
                        Add-Finding 'Network' 'LOW' 'TCP remote port match' $Matches[1] ("Port: {0}" -f $Matches[2])
                    }
                }
            }
        } catch {}
    }
    try {
        foreach ($d in Get-DnsClientCache -ErrorAction Stop) {
            $hits = Test-Keyword $d.Entry
            if ($hits.Count -gt 0) { Add-Finding 'DNS cache' 'LOW' ($hits -join ', ') $d.Entry 'Совпадение имени DNS-кэша.' }
        }
    } catch {}
}

function Scan-ShellBagRegistry {
    # Enumerates BagMRU/Bags registry keys and value names. This is not a full PIDL decoder.
    $paths = @(
      'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU',
      'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags',
      'HKCU:\Software\Microsoft\Windows\Shell\BagMRU',
      'HKCU:\Software\Microsoft\Windows\Shell\Bags'
    )
    foreach ($base in $paths) {
        if (Test-Path $base) {
            try {
                Get-ChildItem -LiteralPath $base -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                    $hits = Test-Keyword $_.Name
                    if ($hits.Count -gt 0) {
                        Add-Finding 'ShellBags registry' 'LOW' ($hits -join ', ') $_.Name 'Совпадение имени ключа; полная реконструкция PIDL не выполняется.'
                    }
                }
            } catch {}
        }
    }
}

function Scan-LoadedModules {
    try {
        foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
            try {
                foreach ($mod in $proc.Modules) {
                    $path = $mod.FileName
                    $hits = Test-Keyword ($path + ' ' + $mod.ModuleName)
                    if ($hits.Count -gt 0) {
                        Add-Finding 'Loaded DLL' 'HIGH' ($hits -join ', ') $path ("Процесс: {0}; PID: {1}" -f $proc.ProcessName,$proc.Id)
                    }
                }
            } catch {}
        }
    } catch {}
}

function Send-DiscordReport {
    param([string]$Text,[string]$Webhook)
    if ($Webhook -notmatch '^https://discord(?:app)?\.com/api/webhooks/\d+/[^\s]+$') { throw 'Webhook URL имеет неверный формат.' }
    $boundary = '---------------------------' + [Guid]::NewGuid().ToString('N')
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $ms = New-Object System.IO.MemoryStream
    $writer = New-Object System.IO.StreamWriter($ms,[System.Text.Encoding]::UTF8)
    $writer.Write("--$boundary`r`n")
    $writer.Write('Content-Disposition: form-data; name="file"; filename="RuletChecker_Report.txt"' + "`r`n")
    $writer.Write("Content-Type: text/plain; charset=utf-8`r`n`r`n")
    $writer.Flush()
    $ms.Write($bytes,0,$bytes.Length)
    $tail = [System.Text.Encoding]::UTF8.GetBytes("`r`n--$boundary--`r`n")
    $ms.Write($tail,0,$tail.Length)
    $writer.Dispose()
    $body = $ms.ToArray()
    $ms.Dispose()
    $req = [System.Net.HttpWebRequest]::Create($Webhook)
    $req.Method = 'POST'
    $req.ContentType = "multipart/form-data; boundary=$boundary"
    $req.ContentLength = $body.Length
    $req.Timeout = 20000
    $stream = $req.GetRequestStream()
    $stream.Write($body,0,$body.Length)
    $stream.Close()
    $response = $req.GetResponse()
    $status = [int]$response.StatusCode
    $response.Close()
    if ($status -lt 200 -or $status -ge 300) { throw "Discord вернул HTTP $status" }
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="RuletChecker" Height="560" Width="760" WindowStartupLocation="CenterScreen"
        Background="#111116" Foreground="#F2F2F2" ResizeMode="CanMinimize">
  <Grid Margin="24">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Grid.Row="0">
      <TextBlock Text="RULETCHECKER" FontSize="28" FontWeight="Bold" Foreground="#E53945"/>
      <TextBlock Text="Minecraft diagnostic scanner" Foreground="#A7A7B0" Margin="0,4,0,18"/>
    </StackPanel>
    <Border Grid.Row="1" Background="#1B1B23" CornerRadius="14" Padding="20">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <StackPanel VerticalAlignment="Center" HorizontalAlignment="Center">
          <TextBlock x:Name="Spinner" Text="✣" FontSize="76" Foreground="#E53945" HorizontalAlignment="Center"/>
          <TextBlock x:Name="Status" Text="Готов к проверке" FontSize="17" Margin="0,12,0,0" HorizontalAlignment="Center"/>
          <TextBlock x:Name="SubStatus" Text="Отчёт будет отправлен в Discord после сканирования" Foreground="#A7A7B0" Margin="0,6,0,0" HorizontalAlignment="Center"/>
        </StackPanel>
        <ProgressBar x:Name="Progress" Grid.Row="1" Height="9" Minimum="0" Maximum="100" Value="0" Background="#30303A" Foreground="#E53945" BorderThickness="0" Margin="0,14,0,14"/>
        <TextBox x:Name="Log" Grid.Row="2" Height="110" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                 Background="#111116" Foreground="#D8D8DE" BorderBrush="#34343D" Padding="10"/>
      </Grid>
    </Border>
    <Button x:Name="Start" Grid.Row="2" Content="START SCAN" Height="48" Margin="0,18,0,0"
            Background="#C62835" Foreground="White" FontWeight="Bold" FontSize="15" BorderThickness="0"/>
  </Grid>
</Window>
'@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)
$start = $window.FindName('Start')
$status = $window.FindName('Status')
$sub = $window.FindName('SubStatus')
$progress = $window.FindName('Progress')
$log = $window.FindName('Log')
$spinner = $window.FindName('Spinner')

$script:Angle = 0
$animTimer = New-Object Windows.Threading.DispatcherTimer
$animTimer.Interval = [TimeSpan]::FromMilliseconds(70)
$animTimer.Add_Tick({
    $script:Angle = ($script:Angle + 12) % 360
    $spinner.RenderTransform = New-Object Windows.Media.RotateTransform($script:Angle)
})
$worker = New-Object System.ComponentModel.BackgroundWorker
$worker.WorkerReportsProgress = $true

$worker.add_DoWork({
    param($sender,$e)
    $script:Findings.Clear()
    $roots = @(Get-MinecraftRoots)
    $roots += @((Join-Path $env:USERPROFILE 'Downloads'),(Join-Path $env:USERPROFILE 'Desktop')) | Where-Object { Test-Path $_ }
    $roots = @($roots | Select-Object -Unique)
    $sender.ReportProgress(2,"Найдены корни: $($roots.Count)")
    Invoke-EverythingSearch -Terms @('*.jar','*.dll','*wild*','*xray*','*inject*')
    Scan-FileSystem -Roots $roots -Worker $sender
    $sender.ReportProgress(80,'Проверка hosts и сети...')
    Scan-HostsAndNetwork
    $sender.ReportProgress(86,'Проверка ShellBags...')
    Scan-ShellBagRegistry
    $sender.ReportProgress(92,'Проверка загруженных DLL...')
    Scan-LoadedModules
    $e.Result = [pscustomobject]@{ Roots=$roots; Findings=@($script:Findings.ToArray()) }
})

$worker.add_ProgressChanged({
    param($sender,$e)
    $progress.Value = $e.ProgressPercentage
    $sub.Text = $e.UserState
    $log.AppendText(($e.UserState + "`r`n"))
    $log.ScrollToEnd()
})

$worker.add_RunWorkerCompleted({
    param($sender,$e)
    $animTimer.Stop()
    $start.IsEnabled = $true
    if ($e.Error) {
        $status.Text = 'Ошибка сканирования'
        $details = $e.Error.ToString()
        if ($e.Error.Exception.InnerException) {
            $details += "`r`nВнутренняя ошибка: " + $e.Error.Exception.InnerException.ToString()
        }
        if ($e.Error.ScriptStackTrace) { $details += "`r`nСтек PowerShell: " + $e.Error.ScriptStackTrace }
        $sub.Text = $details
        $log.AppendText("ОШИБКА ПОЛНОСТЬЮ:`r`n$details`r`n")
        return
    }
    $data = $e.Result
    $rows = @()
    $rows += 'RULETCHECKER REPORT'
    $rows += ('Дата: ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    $rows += ('Компьютер: ' + $env:COMPUTERNAME)
    $rows += ('Пользователь: ' + $env:USERNAME)
    $rows += ('Найденные корни: ' + ($data.Roots -join '; '))
    $rows += ('Количество находок: ' + $data.Findings.Count)
    $rows += ''
    foreach ($f in $data.Findings) {
        $rows += ('[{0}] {1} | {2} | {3} | {4}' -f $f.Severity,$f.Category,$f.Name,$f.Location,$f.Details)
    }
    if ($data.Findings.Count -eq 0) { $rows += 'Совпадений по текущим эвристикам не найдено.' }
    $report = $rows -join "`r`n"
    $hook = $env:RULETCHECKER_WEBHOOK
    if ([string]::IsNullOrWhiteSpace($hook)) {
        $status.Text = 'Сканирование завершено'
        $sub.Text = 'Не задан RULETCHECKER_WEBHOOK. Окно оставлено открытым.'
        $log.AppendText("Найдены совпадения: $($data.Findings.Count). Укажи webhook в переменной окружения и перезапусти.`r`n")
        return
    }
    try {
        $status.Text = 'Отправка отчёта в Discord...'
        $sub.Text = 'Отчёт хранится только в памяти до завершения отправки.'
        Send-DiscordReport -Text $report -Webhook $hook
        $progress.Value = 100
        $status.Text = 'Отчёт отправлен'
        $sub.Text = "Найдено совпадений: $($data.Findings.Count). Окно закроется."
        $window.Dispatcher.Invoke([action]{ Start-Sleep -Milliseconds 900; $window.Close() })
    } catch {
        $status.Text = 'Ошибка отправки'
        $sub.Text = $_.Exception.Message
        $log.AppendText("ОШИБКА DISCORD: $($_.Exception.Message)`r`n")
    }
})

$start.Add_Click({
    if ($worker.IsBusy) { return }
    $start.IsEnabled = $false
    $progress.Value = 0
    $status.Text = 'Сканирование...'
    $sub.Text = 'Идёт проверка файлов и системных следов'
    $log.Clear()
    $animTimer.Start()
    $worker.RunWorkerAsync()
})

$window.Add_Closed({ $animTimer.Stop() })
[void]$window.ShowDialog()
