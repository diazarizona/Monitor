# Monitor-Proses.ps1 (v5)
# Monitor proses, koneksi internet, bandwidth, dan aplikasi desktop.
# Kompatibel: Windows 7 (PowerShell 2.0) sampai Windows 11, 32-bit & 64-bit.
# Catatan: heuristik untuk investigasi awal, BUKAN pengganti antivirus.
# Catatan bandwidth: Windows tidak memberi bandwidth per koneksi tanpa driver/ETW,
# jadi per proses ditampilkan "I/O data" (termasuk jaringan) dan per IP berupa jumlah koneksi.

$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace Win32 -Name DetailMsg -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);'

# Folder aplikasi: untuk .ps1 pakai $PSCommandPath, untuk .exe (ps2exe) pakai lokasi exe
if ($PSCommandPath) {
    $AppDir = Split-Path -Parent $PSCommandPath
} else {
    $AppDir = Split-Path -Parent ([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
}
$SelfPid = $PID

# ---------- Pemanggilan iphlpapi untuk byte per koneksi TCP (dikompilasi sekali di runspace) ----------
$TcpCs = @'
using System;
using System.Runtime.InteropServices;
public class TcpStat {
    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW { public uint dwState; public uint dwLocalAddr; public uint dwLocalPort; public uint dwRemoteAddr; public uint dwRemotePort; }
    [StructLayout(LayoutKind.Sequential)]
    public struct ROD {
        public ulong DataBytesOut; public ulong DataSegsOut; public ulong DataBytesIn; public ulong DataSegsIn;
        public ulong SegsOut; public ulong SegsIn; public uint SoftErrors; public uint SoftErrorReason;
        public uint SndUna; public uint SndNxt; public uint SndMax; public ulong ThruBytesAcked;
        public uint RcvNxt; public ulong ThruBytesReceived;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint SetPerTcpConnectionEStats(ref MIB_TCPROW Row, int EstatsType, byte[] Rw, uint RwVersion, uint RwSize, uint RwOffset);
    [DllImport("iphlpapi.dll")]
    static extern uint GetPerTcpConnectionEStats(ref MIB_TCPROW Row, int EstatsType, IntPtr Rw, uint RwVersion, uint RwSize, IntPtr Ros, uint RosVersion, uint RosSize, ref ROD Rod, uint RodVersion, uint RodSize);
    [StructLayout(LayoutKind.Sequential)]
    public struct R6 {
        public uint s;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] la;
        public uint lsc; public uint lp;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] ra;
        public uint rsc; public uint rp;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint SetPerTcp6ConnectionEStats(ref R6 Row, int EstatsType, byte[] Rw, uint RwVersion, uint RwSize, uint RwOffset);
    [DllImport("iphlpapi.dll")]
    static extern uint GetPerTcp6ConnectionEStats(ref R6 Row, int EstatsType, IntPtr Rw, uint RwVersion, uint RwSize, IntPtr Ros, uint RosVersion, uint RosSize, ref ROD Rod, uint RodVersion, uint RodSize);
    public static long[] Read6(byte[] la, uint lp, byte[] ra, uint rp, bool enable) {
        R6 row = new R6();
        row.s = 5; row.la = la; row.lsc = 0; row.lp = lp; row.ra = ra; row.rsc = 0; row.rp = rp;
        if (enable) {
            R6 r2 = row;
            SetPerTcp6ConnectionEStats(ref r2, 1, new byte[] { 1 }, 0, 1, 0);
        }
        ROD rod = new ROD();
        uint rc = GetPerTcp6ConnectionEStats(ref row, 1, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, ref rod, 0, (uint)Marshal.SizeOf(typeof(ROD)));
        if (rc != 0) return null;
        return new long[] { (long)rod.DataBytesIn, (long)rod.DataBytesOut };
    }
    public static long[] Read(uint la, uint lp, uint ra, uint rp, bool enable) {
        MIB_TCPROW row = new MIB_TCPROW();
        row.dwState = 5; row.dwLocalAddr = la; row.dwLocalPort = lp; row.dwRemoteAddr = ra; row.dwRemotePort = rp;
        if (enable) {
            MIB_TCPROW r2 = row;
            SetPerTcpConnectionEStats(ref r2, 1, new byte[] { 1 }, 0, 1, 0);
        }
        ROD rod = new ROD();
        uint rc = GetPerTcpConnectionEStats(ref row, 1, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, ref rod, 0, (uint)Marshal.SizeOf(typeof(ROD)));
        if (rc != 0) return null;
        return new long[] { (long)rod.DataBytesIn, (long)rod.DataBytesOut };
    }
}
'@

# ---------- Skrip pengumpul data (berjalan di background runspace) ----------
# Semua pemanggilan WMI, netstat, dan pengecekan tanda tangan dilakukan di sini,
# sehingga thread UI (animasi) tidak pernah menunggu.
$CollectorScript = @'
$global:Cores         = [math]::Max(1, [int]$env:NUMBER_OF_PROCESSORS)
$global:SysRoot       = ([string]$env:SystemRoot).ToLower()
$global:SuspPorts     = @(4444, 1337, 31337, 5555, 6666, 6667, 9001, 12345, 54321)
$global:RiskyInPorts  = @{ 21 = 'FTP tanpa enkripsi'; 23 = 'Telnet tanpa enkripsi'; 445 = 'berbagi file (SMB) terbuka ke jaringan'; 3389 = 'Remote Desktop terbuka ke jaringan'; 5900 = 'VNC terbuka ke jaringan' }
$global:SysNames      = @('svchost.exe','lsass.exe','csrss.exe','winlogon.exe','services.exe','smss.exe','wininit.exe')
$global:OfficeParents = @('winword.exe','excel.exe','powerpnt.exe','outlook.exe','acrord32.exe','msaccess.exe')
$global:ScriptHosts   = @('cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe')
$global:SigCache      = @{}
$global:SigBudget     = 0

$global:EstPrev = @{}
$global:EstOn   = @{}
# Total byte per PID dari koneksi yang sudah tertutup (sejak mulai dipantau)
$global:PidIn   = @{}
$global:PidOut  = @{}
$global:EstOk   = $false
$global:EstType = $false

function Get-U32([string]$ip) {
    $b = [System.Net.IPAddress]::Parse($ip).GetAddressBytes()
    return [BitConverter]::ToUInt32($b, 0)
}

function Get-NetPort([int]$p) {
    return [uint32]((($p -band 0xFF) -shl 8) -bor (($p -shr 8) -band 0xFF))
}

function Get-Bytes16([string]$ip) {
    $s = $ip.Trim('[', ']')
    if ($s -match '%') { return $null }
    try {
        $a = [System.Net.IPAddress]::Parse($s)
        if ($a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $null }
        return ,$a.GetAddressBytes()
    } catch { return $null }
}

function Get-IpKind($ip) {
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|fe80|fc|fd)') { return 'privat' }
    return 'publik'
}

function Split-Addr([string]$a) {
    if ($a -match '^(.*):(\d+)$') { return ,@($matches[1], [int]$matches[2]) }
    return ,@($a, 0)
}

# Ambil lokasi file program dari baris perintah (menangani tanda kutip dan variabel lingkungan)
function Get-AutorunPath($cmd) {
    $c = ([string]$cmd).Trim()
    $p = ''
    if ($c -match '^"([^"]+)"') { $p = $matches[1] }
    elseif ($c -match '^(\S+?\.(exe|bat|cmd|ps1|vbs|js|lnk|dll))\b') { $p = $matches[1] }
    if ($p) { $p = [Environment]::ExpandEnvironmentVariables($p) }
    return $p
}

# Satu entri autorun beserta penilaian tingkat risikonya (0 = aman, 1 = perlu dicek, 2 = tinggi)
function New-AutoItem($src, $name, $cmd) {
    $exe = Get-AutorunPath $cmd
    $le = ([string]$exe).ToLower()
    $lvl = 0
    $notes = @()
    if ($le -match '\\(temp|downloads|recycle)' -or $le -match '\\users\\public\\') { $lvl = 2; $notes += 'lokasi temp/unduhan' }
    if ([string]$cmd -match '(?i)-enc(odedcommand)?\s|\biex\b|downloadstring|frombase64') { $lvl = 2; $notes += 'argumen mencurigakan' }
    if (-not $exe) {
        $notes += 'lokasi tidak terbaca'
    } elseif (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        $notes += 'file tidak ditemukan'
    } elseif (($le -match '\.(exe|dll)$') -and ($le -notmatch '\\windows\\|\\program files')) {
        if (-not $global:SigCache.ContainsKey($le) -and $global:SigBudget -gt 0) {
            $global:SigBudget--
            $sg = Get-AuthenticodeSignature -FilePath $exe
            $global:SigCache[$le] = ([string]$sg.Status -eq 'Valid')
        }
        if ($global:SigCache.ContainsKey($le) -and -not $global:SigCache[$le]) {
            if ($lvl -lt 1) { $lvl = 1 }
            $notes += 'tanpa tanda tangan digital valid'
        }
    }
    return New-Object PSObject -Property @{ Source = $src; Name = $name; Command = [string]$cmd; Exe = $exe; Level = $lvl; Note = ($notes -join ', ') }
}

# Daftar program yang otomatis berjalan: Registry Run, folder Startup, dan Scheduled Task non-Microsoft.
# Diperbarui tiap 20 siklus (~1 menit) karena Scheduled Task cukup berat.
function Get-Autoruns {
    $global:AutoTick = [int]$global:AutoTick + 1
    if ($null -ne $global:AutoCache -and (($global:AutoTick % 20) -ne 1)) { return $global:AutoCache }
    $items = New-Object System.Collections.ArrayList
    $regs = @(
        @('Registry HKLM Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'),
        @('Registry HKCU Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'),
        @('Registry HKLM Run (32-bit)', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
    )
    foreach ($rg in $regs) {
        try {
            $props = Get-ItemProperty -Path $rg[1] -ErrorAction Stop
            foreach ($pr in $props.PSObject.Properties) {
                if ($pr.Name -like 'PS*') { continue }
                [void]$items.Add((New-AutoItem $rg[0] $pr.Name ([string]$pr.Value)))
            }
        } catch { }
    }
    $startDirs = @((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
    foreach ($sd in $startDirs) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $sd -File -ErrorAction Stop)) {
                [void]$items.Add((New-AutoItem 'Folder Startup' $f.Name $f.FullName))
            }
        } catch { }
    }
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
        foreach ($t in $tasks) {
            foreach ($a in @($t.Actions)) {
                if ($a.Execute) { [void]$items.Add((New-AutoItem 'Scheduled task' $t.TaskName ([string]($a.Execute + ' ' + $a.Arguments)))) }
            }
        }
    } catch { }
    $paths = @{}
    $curIt = $null
    try {
        foreach ($it in $items) {
            $curIt = $it
            if ($it.Exe) { $paths[([string]$it.Exe).ToLower()] = 1 }
        }
    } catch {
        $tp = 'null'; if ($curIt -and $curIt.Exe) { $tp = $curIt.Exe.GetType().FullName }
        Write-Error ('Autorun: ' + $_.Exception.Message + ' | nama: ' + [string]$curIt.Name + ' | tipe exe: ' + $tp + ' | perintah: ' + [string]$curIt.Command)
    }
    $global:AutoPaths = $paths
    $global:AutoCache = @($items.ToArray())
    return $global:AutoCache
}

# Deteksi pola beacon: koneksi baru yang berulang ke tujuan yang sama dengan jeda hampir tetap
# (ciri umum malware yang menghubungi server kendali). Hanya tujuan publik, jendela 15 menit.
function Update-Beacons($rows) {
    if ($null -eq $global:BeatSeen) { $global:BeatSeen = @{}; $global:BeatPrevKeys = @{} }
    $now = [DateTime]::UtcNow.Subtract([DateTime]::new(1970, 1, 1)).TotalSeconds
    $cur = @{}
    foreach ($cr in $rows) {
        if ($cr.Proto -ne 'TCP' -or $cr.State -ne 'ESTABLISHED') { continue }
        if ($cr.Kind -ne 'publik') { continue }
        $cur[([string]$cr.Pid + '|' + $cr.RAddr + ':' + $cr.RPort)] = 1
    }
    # Catat kemunculan koneksi baru (belum ada pada sampel sebelumnya)
    foreach ($ck in @($cur.Keys)) {
        if (-not $global:BeatPrevKeys.ContainsKey($ck)) {
            if (-not $global:BeatSeen.ContainsKey($ck)) { $global:BeatSeen[$ck] = New-Object System.Collections.Generic.List[double] }
            $lst = $global:BeatSeen[$ck]
            $lst.Add($now)
            if ($lst.Count -gt 30) { $lst.RemoveAt(0) }
        }
    }
    $global:BeatPrevKeys = $cur
    # Buang catatan yang lebih tua dari 15 menit
    foreach ($ck in @($global:BeatSeen.Keys)) {
        $lst = $global:BeatSeen[$ck]
        while ($lst.Count -gt 0 -and ($now - $lst[0]) -gt 900) { $lst.RemoveAt(0) }
        if ($lst.Count -eq 0) { [void]$global:BeatSeen.Remove($ck) }
    }
    # Hitung pola jeda: minimal 5 kemunculan, rata-rata 10 detik sampai 10 menit, variasi kecil
    $global:BeatInfo = @{}
    foreach ($ck in @($global:BeatSeen.Keys)) {
        $lst = $global:BeatSeen[$ck]
        if ($lst.Count -lt 5) { continue }
        $iv = @()
        for ($i = 1; $i -lt $lst.Count; $i++) { $iv += ($lst[$i] - $lst[$i - 1]) }
        $mean = ($iv | Measure-Object -Average).Average
        if ($mean -lt 10 -or $mean -gt 600) { continue }
        $var = 0.0
        foreach ($x in $iv) { $var += ($x - $mean) * ($x - $mean) }
        $sd = [math]::Sqrt($var / $iv.Count)
        if (($sd / $mean) -gt 0.25) { continue }
        $bar = $ck.IndexOf('|')
        $bpid = [int]$ck.Substring(0, $bar)
        $btgt = $ck.Substring($bar + 1)
        $global:BeatInfo[$bpid] = ('koneksi berulang berpola ke ' + $btgt + ' (tiap ~' + [math]::Round($mean) + ' dtk, perlu dicek)')
    }
}

function Set-ProcRisk($p) {
    # Aplikasi ini sendiri tidak dinilai
    if ($p.Pid -eq $global:SelfPid) { $p.Score = 0; $p.Why = @(); return }
    $score = 0
    $why   = @()
    $path  = [string]$p.Path
    $lp    = $path.ToLower()
    $name  = ([string]$p.Name).ToLower()

    if ($lp -and ($lp -match '\\(temp|downloads|recycle)' -or $lp -match '\\users\\public\\')) {
        $score += 3; $why += 'berjalan dari folder sementara/unduhan'
    }
    if (($global:SysNames -contains $name) -and $lp -and -not $lp.StartsWith($global:SysRoot)) {
        $score += 4; $why += 'nama meniru proses sistem, lokasi tidak wajar'
    }
    if (($global:ScriptHosts -contains $name) -and ($global:OfficeParents -contains $p.ParentName)) {
        $score += 4; $why += ('dijalankan dari aplikasi perkantoran (' + $p.ParentName + ')')
    }
    if ([string]$p.CmdLine -match '(?i)-enc(odedcommand)?\s|\biex\b|downloadstring|frombase64') {
        $score += 4; $why += 'argumen perintah mencurigakan'
    }
    foreach ($c in $p.Conns) {
        if ($global:SuspPorts -contains $c.RPort) {
            $score += 3; $why += ('koneksi ke port ' + $c.RPort + ' (sering dipakai backdoor)'); break
        }
    }
    if ($lp -and ($lp -match '\\users\\|\\programdata\\' -or $lp -notmatch '\\windows\\|\\program files')) {
        if (-not $global:SigCache.ContainsKey($lp)) {
            if ($global:SigBudget -gt 0) {
                $global:SigBudget--
                $sig = Get-AuthenticodeSignature -FilePath $path
                $global:SigCache[$lp] = ([string]$sig.Status -eq 'Valid')
            }
        }
        if ($global:SigCache.ContainsKey($lp) -and (-not $global:SigCache[$lp])) {
            $score += 2; $why += 'tidak ada tanda tangan digital valid'
        }
    }
    if ($lp -and $global:AutoPaths -and $global:AutoPaths.ContainsKey($lp)) {
        $score += 1; $why += 'terdaftar untuk berjalan otomatis saat startup'
    }
    if ($global:BeatInfo -and $global:BeatInfo.ContainsKey([int]$p.Pid)) {
        $score += 2; $why += [string]$global:BeatInfo[[int]$p.Pid]
    }
    $p.Score = $score
    $p.Why   = $why
}

# Nama situs (query DNS) per PID dari log Microsoft-Windows-DNS-Client/Operational (event 3008).
# Diambil tiap 3 siklus (~9 detik) dan disimpan di cache agar ringan.
function Get-DnsByPid {
    if ($null -eq $global:DnsMap) { $global:DnsMap = @{} }
    $global:DnsTick = [int]$global:DnsTick + 1
    if (($global:DnsTick % 3) -ne 1) { return $global:DnsMap }
    $map = @{}
    try {
        $evs = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-DNS-Client/Operational'; Id = 3008; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 400 -ErrorAction Stop
        foreach ($ev in $evs) {
            $qn = $null
            try {
                $xe = [xml]$ev.ToXml()
                $qn = [string](@($xe.Event.EventData.Data | Where-Object { $_.Name -eq 'QueryName' })[0].'#text')
            } catch { }
            if (-not $qn) { continue }
            $qn = $qn.TrimEnd('.').ToLower()
            if ($qn -notmatch '^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$') { continue }
            $dp = [int]$ev.ProcessId
            if (-not $map.ContainsKey($dp)) { $map[$dp] = New-Object System.Collections.Generic.List[string] }
            if (-not $map[$dp].Contains($qn)) { $map[$dp].Add($qn) }
        }
    } catch { }
    $out = @{}
    foreach ($k in $map.Keys) { $out[[int]$k] = @($map[$k]) }
    $global:DnsMap = $out
    return $out
}

# Port HTTP.sys: daftar port yang terdaftar dan PID yang terpasang di antrean permintaan (netsh)
function Get-HttpInfo {
    $ports = @{}
    $qpids = @()
    $inQ = $false
    foreach ($ln in @(netsh http show servicestate 2>$null)) {
        $t = [string]$ln
        if ($t -match '^\s*HTTPS?://[^:/]+:(\d+)') { $ports[[int]$matches[1]] = 1; $inQ = $false; continue }
        if ($t -match 'Process IDs:') { $inQ = $true; continue }
        if ($inQ) {
            if ($t -match '^\s+(\d+)\s*$') { $qpids += [int]$matches[1]; continue }
            $inQ = $false
        }
    }
    $global:HttpPorts = $ports
    $global:HttpQueuePids = @($qpids | Sort-Object -Unique)
}

# Nama layanan Windows per PID
function Get-SvcMap {
    $map = @{}
    foreach ($sv in (Get-WmiObject Win32_Service)) {
        $sp = [int]$sv.ProcessId
        if ($sp -le 0) { continue }
        if (-not $map.ContainsKey($sp)) { $map[$sp] = @() }
        $map[$sp] += [string]$sv.DisplayName
    }
    $global:SvcByPid = $map
}

# Nama penerbit dari tanda tangan digital (CN), dengan cache per path
function Get-Publisher([string]$path) {
    if (-not $path) { return '' }
    $k = $path.ToLower()
    if ($global:PubCache.ContainsKey($k)) { return [string]$global:PubCache[$k] }
    if ($global:SigBudget -le 0) { return '' }
    $global:SigBudget--
    $pub = ''
    try {
        $sig = Get-AuthenticodeSignature -FilePath $path
        if ($sig.SignerCertificate) {
            $m = [regex]::Match([string]$sig.SignerCertificate.Subject, 'CN=([^,]+)')
            if ($m.Success) { $pub = $m.Groups[1].Value }
        }
        if ([string]$sig.Status -ne 'Valid') { $pub = ($pub + ' (tanda tangan: ' + [string]$sig.Status + ')').Trim() }
    } catch { }
    $global:PubCache[$k] = $pub
    return $pub
}

function Collect-Data {
    $global:CMarks = New-Object System.Collections.ArrayList
    $global:AutoErr = $null
    $global:CSw = [System.Diagnostics.Stopwatch]::StartNew()
    function Mark([string]$n) { [void]$global:CMarks.Add($n + ' ' + $global:CSw.ElapsedMilliseconds) }
    $global:SigBudget = 2

    $titles = @{}
    Mark 'start'
    if ($null -eq $global:TitleCycle) { $global:TitleCycle = 0; $global:TitleCache = @{} }
    if (($global:TitleCycle % 5) -eq 0) {
        $global:TitleCache = @{}
        foreach ($g in (Get-Process)) { $global:TitleCache[[int]$g.Id] = [string]$g.MainWindowTitle }
    }
    $global:TitleCycle++
    foreach ($tk in @($global:TitleCache.Keys)) { $titles[$tk] = $global:TitleCache[$tk] }

    Mark 'titles'
    $perf = @{}
    foreach ($pf in (Get-CimInstance Win32_PerfFormattedData_PerfProc_Process)) {
        $pn = [int]$pf.IDProcess
        if ($pn -gt 0) { $perf[$pn] = $pf }
    }

    Mark 'wmi-proc'
    $byPid = @{}
    $list  = @()
    foreach ($w in (Get-CimInstance Win32_Process)) {
        $id  = [int]$w.ProcessId
        $pf  = $perf[$id]
        $cpu = 0.0
        $io  = 0.0
        if ($pf) {
            $cpu = [double]$pf.PercentProcessorTime
            $io  = [double]$pf.IODataBytesPersec
        }
        $start = ''
        try { $start = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$w.CreationDate).ToString('dd/MM HH:mm:ss') } catch {}

        $o = New-Object PSObject -Property @{
            Pid        = $id
            PPid       = [int]$w.ParentProcessId
            Name       = [string]$w.Name
            WbSession  = ([string]$w.Name -match '^winbox' -and [string]$titles[$id] -match '@')
            Path       = [string]$w.ExecutablePath
            CmdLine    = [string]$w.CommandLine
            MemMB      = [math]::Round(([double]$w.WorkingSetSize) / 1MB, 1)
            Cpu        = [math]::Round($cpu / $global:Cores, 1)
            IoBps      = $io
            Threads    = [int]$w.ThreadCount
            Handles    = [int]$w.HandleCount
            User       = ''
            Start      = $start
            Title      = [string]$titles[$id]
            ParentName = ''
            Conns      = @()
            Listen     = 0
            LanTcp     = 0
            LanUdp     = 0
            TotIn      = 0.0
            TotOut     = 0.0
            Score      = 0
            Why        = @()
        }
        $byPid[$id] = $o
        $list += $o
    }

    foreach ($o in $list) {
        if ($byPid.ContainsKey($o.PPid)) { $o.ParentName = ([string]$byPid[$o.PPid].Name).ToLower() }
    }

    $rows   = @()
    $listen = @{}
    $udpLan = @{}
    $listRows = @()
    Mark 'netstat-proc'
    foreach ($ln in (netstat -ano)) {
        if ($ln -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?(\d+)\s*$') {
            $proto = $matches[1]; $loc = $matches[2]; $rem = $matches[3]
            $state = [string]$matches[4]; $cpid = [int]$matches[5]
            if ($state -eq 'LISTENING') {
                $listen[$cpid] = 1 + [int]$listen[$cpid]
                $la0 = Split-Addr $loc
                $listRows += New-Object PSObject -Property @{ Proto = $proto; LAddr = $la0[0]; LPort = $la0[1]; Pid = $cpid }
                continue
            }
            if ($proto -eq 'UDP') {
                $la1 = Split-Addr $loc
                if ($la1[1] -gt 0) { $listRows += New-Object PSObject -Property @{ Proto = 'UDP'; LAddr = $la1[0]; LPort = $la1[1]; Pid = $cpid } }
                if ($la1[1] -gt 0 -and (Get-IpKind $la1[0]) -eq 'privat') { $udpLan[$cpid] = 1 + [int]$udpLan[$cpid] }
            }
            if (-not $state) { $state = '-' }
            $ra = Split-Addr $rem
            if ($ra[1] -eq 0) { continue }
            if ($ra[0] -match '^(127\.|::1|0\.0\.0\.0|\[::1\]|\*)') { continue }
            $la = Split-Addr $loc
            $cr = New-Object PSObject -Property @{
                Proto = $proto; Pid = $cpid
                LAddr = $la[0]; LPort = $la[1]
                RAddr = $ra[0]; RPort = $ra[1]
                State = $state; Kind = (Get-IpKind $ra[0]); Dl = 0.0; Ul = 0.0
            }
            $rows += $cr
            if ($byPid.ContainsKey($cpid)) { $byPid[$cpid].Conns = @($byPid[$cpid].Conns) + $cr }
        }
    }
    Mark 'netstat-end'
    foreach ($o in $list) { $o.Listen = [int]$listen[$o.Pid]; $o.LanTcp = @($o.Conns | Where-Object { $_.Kind -eq 'privat' }).Count; $o.LanUdp = [int]$udpLan[$o.Pid] }

    # Port terbuka: jangkauan, tingkat risiko, dan pemilik port (termasuk antrean HTTP.sys)
    Mark 'port-ctx'
    if ($null -eq $global:PortCycle) {
        $global:PortCycle = 0; $global:HttpPorts = @{}; $global:HttpQueuePids = @()
        $global:SvcByPid = @{}; $global:PubCache = @{}
    }
    if (($global:PortCycle % 20) -eq 0) { Get-HttpInfo; Get-SvcMap }
    $global:PortCycle++

    Mark 'port-rows'
    $portRows = @()
    $seenPort = @{}
    foreach ($lr in $listRows) {
        $lk = $lr.Proto + ':' + $lr.LAddr + ':' + $lr.LPort + ':' + $lr.Pid
        if ($seenPort.ContainsKey($lk)) { continue }
        $seenPort[$lk] = 1
        $lpn = [int]$lr.LPort
        $wide = (@('0.0.0.0', '[::]', '::', '*') -contains $lr.LAddr)
        $reach = 'Lokal saja'
        if ($wide) { $reach = 'Semua antarmuka' }
        $lvl = 0; $note = ''
        if ($global:SuspPorts -contains $lpn) { $lvl = 2; $note = 'port sering dipakai backdoor' }
        elseif ($wide -and $global:RiskyInPorts.ContainsKey($lpn)) { $lvl = 1; $note = [string]$global:RiskyInPorts[$lpn] }

        $pidNum = [int]$lr.Pid
        $pn = ''; $pp = ''
        if ($byPid.ContainsKey($pidNum)) { $pn = $byPid[$pidNum].Name; $pp = $byPid[$pidNum].Path }

        $owner = ''; $svcText = ''; $pubText = ''
        if ($pidNum -eq 4 -and $global:HttpPorts.ContainsKey($lpn)) {
            $names = @(); $svcs = @(); $pubPath = ''
            foreach ($cp in $global:HttpQueuePids) {
                $ci = [int]$cp
                $cn = [string]$ci
                if ($byPid.ContainsKey($ci)) {
                    $cn = [string]$byPid[$ci].Name + ' (' + $ci + ')'
                    if (-not $pubPath) { $pubPath = [string]$byPid[$ci].Path }
                }
                $names += $cn
                if ($global:SvcByPid.ContainsKey($ci)) { $svcs += @($global:SvcByPid[$ci]) }
            }
            if ($names.Count -gt 0) { $owner = 'HTTP.sys: ' + ($names -join ', ') }
            else { $owner = 'HTTP.sys (pemilik tidak diketahui)' }
            $svcText = ($svcs -join ', ')
            $pubText = Get-Publisher $pubPath
        } else {
            if ($pidNum -eq 4) { $owner = 'System (kernel)' } else { $owner = $pn + ' (' + $pidNum + ')' }
            if ($global:SvcByPid.ContainsKey($pidNum)) { $svcText = (@($global:SvcByPid[$pidNum]) -join ', ') }
            $pubText = Get-Publisher $pp
        }

        $portRows += New-Object PSObject -Property @{
            Proto = $lr.Proto; LAddr = $lr.LAddr; LPort = $lpn; Pid = $pidNum
            Name = $pn; Owner = $owner; Svc = $svcText; Pub = $pubText; Path = $pp
            Reach = $reach; Level = $lvl; Note = $note
        }
    }

    Mark 'stats-start'
    # Byte masuk/keluar per koneksi TCP untuk arah download/upload (butuh Administrator)
    if ($global:EstType) {
        $tried = 0; $okCount = 0; $seen = @{}
        $estList = @($rows | Where-Object { $_.Proto -eq 'TCP' -and $_.State -eq 'ESTABLISHED' })
        foreach ($cr in $estList) { $seen[($cr.LAddr + ':' + $cr.LPort + '>' + $cr.RAddr + ':' + $cr.RPort)] = 1 }
        # Maksimal 20 koneksi per siklus, bergilir; riwayat semua koneksi tetap dipertahankan lewat $seen
        if ($null -eq $global:EstRate) { $global:EstRate = @{} }
        foreach ($cr in $estList) {
            $ck = $cr.LAddr + ':' + $cr.LPort + '>' + $cr.RAddr + ':' + $cr.RPort
            if ($global:EstRate.ContainsKey($ck)) { $cr.Dl = [double]$global:EstRate[$ck].Dl; $cr.Ul = [double]$global:EstRate[$ck].Ul }
        }
        $estCap = 20; $estN = $estList.Count; $estStart = 0
        if ($estN -gt $estCap) { $global:EstRR = ([int]$global:EstRR + $estCap) % $estN; $estStart = [int]$global:EstRR }
        $estRun = [math]::Min($estCap, $estN)
        for ($ei = 0; $ei -lt $estRun; $ei++) {
            $cr = $estList[($estStart + $ei) % $estN]
            $key = $cr.LAddr + ':' + $cr.LPort + '>' + $cr.RAddr + ':' + $cr.RPort
            $lpN = Get-NetPort $cr.LPort
            $rpN = Get-NetPort $cr.RPort
            $first = -not $global:EstOn.ContainsKey($key)
            $global:EstOn[$key] = $true
            $tried++
            $v = $null
            if ($cr.LAddr -match '^\d+\.\d+\.\d+\.\d+$' -and $cr.RAddr -match '^\d+\.\d+\.\d+\.\d+$') {
                $v = [TcpStat]::Read([uint32](Get-U32 $cr.LAddr), $lpN, [uint32](Get-U32 $cr.RAddr), $rpN, $first)
            } else {
                $lb = Get-Bytes16 $cr.LAddr
                $rb = Get-Bytes16 $cr.RAddr
                if ($null -ne $lb -and $null -ne $rb) { $v = [TcpStat]::Read6($lb, $lpN, $rb, $rpN, $first) }
            }
            if ($null -eq $v) { continue }
            $okCount++
            $now = [DateTime]::UtcNow
            $prev = $global:EstPrev[$key]
            if ($prev) {
                $dt = ($now - $prev.T).TotalSeconds
                if ($dt -gt 0) {
                    $cr.Dl = [math]::Max(0.0, ($v[0] - $prev.In) / $dt)
                    $cr.Ul = [math]::Max(0.0, ($v[1] - $prev.Out) / $dt)
                }
            }
            $global:EstPrev[$key] = @{ In = $v[0]; Out = $v[1]; T = $now; Pid = [int]$cr.Pid }
            $global:EstRate[$key] = @{ Dl = [double]$cr.Dl; Ul = [double]$cr.Ul }
        }
        foreach ($k in @($global:EstPrev.Keys)) {
            if (-not $seen.ContainsKey($k)) {
                # Simpan total koneksi yang sudah tertutup agar total proses tidak turun
                $gp = $global:EstPrev[$k]
                $dpid = [int]$gp.Pid
                $global:PidIn[$dpid]  = [double]$global:PidIn[$dpid] + [double]$gp.In
                $global:PidOut[$dpid] = [double]$global:PidOut[$dpid] + [double]$gp.Out
                [void]$global:EstPrev.Remove($k); [void]$global:EstOn.Remove($k); [void]$global:EstRate.Remove($k)
            }
        }
        if ($tried -gt 0) { $global:EstOk = ($okCount -gt 0) }
    }

    Mark 'stats-end'
    # Total byte per proses = total koneksi tertutup + total koneksi aktif (TCP)
    $actIn = @{}; $actOut = @{}
    foreach ($pv in @($global:EstPrev.Values)) {
        $kp = [int]$pv.Pid
        $actIn[$kp]  = [double]$actIn[$kp] + [double]$pv.In
        $actOut[$kp] = [double]$actOut[$kp] + [double]$pv.Out
    }
    foreach ($o in $list) {
        $kp = [int]$o.Pid
        $o.TotIn  = [double]$global:PidIn[$kp] + [double]$actIn[$kp]
        $o.TotOut = [double]$global:PidOut[$kp] + [double]$actOut[$kp]
    }

    $ipMap = @{}
    foreach ($cr in $rows) {
        $k = [string]$cr.RAddr
        if (-not $ipMap.ContainsKey($k)) {
            $ipMap[$k] = @{ IP = $k; Kind = $cr.Kind; N = 0; Ports = @(); Procs = @(); States = @(); Dl = 0.0; Ul = 0.0 }
        }
        $e = $ipMap[$k]
        $e.N = [int]$e.N + 1
        $e.Dl = [double]$e.Dl + [double]$cr.Dl
        $e.Ul = [double]$e.Ul + [double]$cr.Ul
        if (-not ($e.Ports -contains $cr.RPort)) { $e.Ports += $cr.RPort }
        $pn2 = '?'
        if ($byPid.ContainsKey($cr.Pid)) { $pn2 = $byPid[$cr.Pid].Name }
        if (-not ($e.Procs -contains $pn2)) { $e.Procs += $pn2 }
        if (-not ($e.States -contains $cr.State)) { $e.States += $cr.State }
    }
    Mark 'conn-map'
    Mark 'ipmap-start'
    $ipList = @()
    foreach ($e in $ipMap.Values) {
        $ipList += New-Object PSObject -Property @{
            IP = $e.IP; Kind = $e.Kind; N = $e.N
            Ports = (@($e.Ports) -join ','); Procs = (@($e.Procs) -join ', '); States = (@($e.States) -join ',')
            Dl = [double]$e.Dl; Ul = [double]$e.Ul
        }
    }
    $ipList = @($ipList | Sort-Object -Property N -Descending)

    # Total adapter dihitung dari selisih counter mentah (kumulatif) per detik.
    # Nilai 'Persec' terformat sering 0 jika dibaca dengan interval pendek, jadi tidak dipakai lagi.
    $rawIn = 0.0; $rawOut = 0.0
    Mark 'nic'
    foreach ($nic in (Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface)) {
        $nm = [string]$nic.Name
        if ($nm -match 'Loopback|isatap|Teredo|6to4|Pseudo') { continue }
        $rawIn  += [double]$nic.BytesReceivedPersec
        $rawOut += [double]$nic.BytesSentPersec
    }
    $nowT = [DateTime]::UtcNow
    $down = 0.0; $up = 0.0
    if ($global:NicPrev) {
        $dtN = ($nowT - $global:NicPrev.T).TotalSeconds
        if ($dtN -gt 0.2) {
            $down = [math]::Max(0.0, ($rawIn - $global:NicPrev.In) / $dtN)
            $up   = [math]::Max(0.0, ($rawOut - $global:NicPrev.Out) / $dtN)
        }
    }
    $global:NicPrev = @{ In = $rawIn; Out = $rawOut; T = $nowT }
    # Total adapter tidak boleh lebih kecil dari jumlah laju per koneksi TCP
    $connDl = 0.0; $connUl = 0.0
    foreach ($cr in $rows) { $connDl += [double]$cr.Dl; $connUl += [double]$cr.Ul }
    $down = [math]::Max($down, $connDl); $up = [math]::Max($up, $connUl)

    Mark 'ads'
    $ads = @()
    foreach ($a in (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true')) {
        $ads += New-Object PSObject -Property @{
            Nama    = [string]$a.Description
            IP      = (@($a.IPAddress) -join ', ')
            Gateway = (@($a.DefaultIPGateway) -join ', ')
            DNS     = (@($a.DNSServerSearchOrder) -join ', ')
            MAC     = [string]$a.MACAddress
            DHCP    = [string]$a.DHCPEnabled
        }
    }

    # Perangkat di jaringan lokal dari tabel ARP (termasuk yang sedang diam); gateway/modem diberi tanda
    try {
        $gwAll = (@($ads | ForEach-Object { [string]$_.Gateway }) -join ',')
        foreach ($ln in @(& arp -a 2>$null)) {
            if ($ln -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)') {
                $aip = $matches[1]; $amac = $matches[2].ToUpper(); $akind = $matches[3]
                if ($aip -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') { continue }
                if ($amac -eq 'FF-FF-FF-FF-FF-FF' -or $amac -like '01-00-5E*') { continue }
                $isGw = ($gwAll -match [regex]::Escape($aip))
                $ads += New-Object PSObject -Property @{
                    Nama    = $(if ($isGw) { 'Gateway / modem' } else { 'Perangkat LAN (ARP)' })
                    IP      = $aip
                    Gateway = $(if ($isGw) { 'ya' } else { '' })
                    DNS     = ''
                    MAC     = $amac
                    DHCP    = $akind
                }
            }
        }
    } catch { }
    Mark 'arp+autos'
    try { $autos = @(Get-Autoruns) } catch {
        $global:AutoErr = ('Autoruns: ' + $_.Exception.GetType().FullName + ' | ' + $_.Exception.Message + ' | baris ' + $_.InvocationInfo.ScriptLineNumber + ' | ' + ([string]$_.InvocationInfo.Line).Trim())
        $autos = @()
    }
    Update-Beacons $rows
    foreach ($o in $list) { Set-ProcRisk $o }

    $suspList = @($list | Where-Object { $_.Score -ge 2 })
    $rates = @($rows.Count, $list.Count, $suspList.Count, [math]::Round($down / 1KB, 1), [math]::Round($up / 1KB, 1))

    return @{
        ByPid    = $byPid
        Procs    = @($list)
        NetRows  = @($rows)
        IpRows   = @($ipList)
        Suspect  = $suspList
        Adapters = $ads
        NetDown  = $down
        NetUp    = $up
        Rates    = $rates
        EstOk    = [bool]$global:EstOk
        Dns      = (Get-DnsByPid)
        Autoruns = $autos
        Ports    = @($portRows)
    }
}
'@

# ---------- Utilitas (thread UI) ----------
$script:Procs      = @()
$script:ByPid      = @{}
$script:NetRows    = @()
$script:IpRows     = @()
$script:Suspect    = @()
$script:PortRows = @()
$script:Nodes      = @()
$script:Tone       = @{}
$script:SuspPorts  = @(4444, 1337, 31337, 5555, 6666, 6667, 9001, 12345, 54321)
$script:LocalCount = 0
$script:Adapters   = @()
$script:Hist       = New-Object System.Collections.ArrayList
$script:OwnerCache = @{}
$script:RdnsCache  = @{}
$script:RdnsPend   = @{}
$script:NetDown    = 0.0
$script:NetUp      = 0.0
$script:Pos        = @{}
$script:Chips      = @()
$script:Filter     = 'Semua'
$script:Selected   = -1
$script:HoverPid   = -1
$script:Mouse      = New-Object System.Drawing.Point 0, 0
$script:Frame      = 0
$script:Layer      = $null
# Zoom dan geser tampilan visual (hanya area bubble; legenda, chip, dan grafik tetap di posisi)
$script:Zoom       = 1.0
$script:PanX       = 0.0
$script:PanY       = 0.0
$script:PanDrag    = $false
$script:PanLast    = $null
$script:LayerW     = 0
$script:LayerH     = 0
$script:LayerDirty = $true
$script:BrCache    = @{}
$script:PenCache   = @{}
$script:DataVer    = 0
$script:TabVer     = @{}
$script:Job        = $null
$script:Rs         = $null
$script:LastErr    = ''
$script:LastKey    = ''
$script:Flow       = @{}
$script:CtxPid    = -1
$script:EstOk      = $false
$script:Loaded     = $false
$script:NetAct    = 'IDLE'
$script:DragPid   = -1
$script:TrJob     = $null
$script:TrCache   = @{}
$script:TrIp      = ''
$script:PillLbl   = @{}
$script:SearchText = @{}

function Get-Col($a, $r, $g, $b) { return [System.Drawing.Color]::FromArgb([int]$a, [int]$r, [int]$g, [int]$b) }

# Brush dan pen di-cache agar tidak dibuat ulang setiap frame
function Get-Brush($a, $r, $g, $b) {
    # Warna dibulatkan ke kelipatan 8 supaya cache brush/pen tidak membengkak tiap frame
    $a = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$a / 8.0) * 8))); $r = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$r / 8.0) * 8))); $g = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$g / 8.0) * 8))); $b = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$b / 8.0) * 8)))
    $k = [string]$a + ',' + [string]$r + ',' + [string]$g + ',' + [string]$b
    if (-not $script:BrCache.ContainsKey($k)) {
        $script:BrCache[$k] = New-Object System.Drawing.SolidBrush (Get-Col $a $r $g $b)
    }
    return $script:BrCache[$k]
}

function Get-Pen($a, $r, $g, $b, $w) {
    # Warna dibulatkan ke kelipatan 8 supaya cache brush/pen tidak membengkak tiap frame
    $a = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$a / 8.0) * 8))); $r = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$r / 8.0) * 8))); $g = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$g / 8.0) * 8))); $b = [math]::Max(0, [math]::Min(255, [int]([math]::Round([double]$b / 8.0) * 8)))
    $k = [string]$a + ',' + [string]$r + ',' + [string]$g + ',' + [string]$b + ',' + [string]$w
    if (-not $script:PenCache.ContainsKey($k)) {
        $script:PenCache[$k] = New-Object System.Drawing.Pen -ArgumentList @((Get-Col $a $r $g $b), [single]$w)
    }
    return $script:PenCache[$k]
}

function Get-ScoreColor($s) {
    if ($s -ge 4) { return (Get-Col 255 255 80 95) }
    if ($s -ge 2) { return (Get-Col 255 255 190 60) }
    return (Get-Col 255 70 220 150)
}

# Jenis koneksi untuk warna garis: susp (port mencurigakan), pub (internet publik), priv (lokal)
function Get-Tone($nd) {
    $hasPub = $false; $hasSusp = $false
    foreach ($c in $nd.Conns) {
        if ($c.Kind -eq 'publik') { $hasPub = $true }
        if ($script:SuspPorts -contains [int]$c.RPort) { $hasSusp = $true }
    }
    if ($hasSusp) { return 'susp' }
    if ($hasPub) { return 'pub' }
    return 'priv'
}

function Get-ToneColor($t) {
    if ($t -eq 'susp') { return (Get-Col 255 255 80 95) }
    if ($t -eq 'pub')  { return (Get-Col 255 0 210 255) }
    return (Get-Col 255 170 130 255)
}

function Get-RiskLabel($s) {
    if ($s -ge 4) { return 'TINGGI' }
    if ($s -ge 2) { return 'SEDANG' }
    return 'AMAN'
}

function Get-Rad($mem) {
    return [int](14 + [math]::Min(16, [math]::Sqrt([math]::Max(0, [double]$mem)) / 2.5))
}

function Format-Bytes($b) {
    $v = [double]$b
    if ($v -ge 1GB) { return ('{0:N2} GB' -f ($v / 1GB)) }
    if ($v -ge 1MB) { return ('{0:N1} MB' -f ($v / 1MB)) }
    if ($v -ge 1KB) { return ('{0:N1} KB' -f ($v / 1KB)) }
    return ('{0:N0} B' -f $v)
}

function Format-Rate($b) {
    $v = [double]$b
    if ($v -ge 1MB) { return ('{0:N1} MB/s' -f ($v / 1MB)) }
    if ($v -ge 1KB) { return ('{0:N1} KB/s' -f ($v / 1KB)) }
    return ('{0:N0} B/s' -f $v)
}

# ---------- Bahasa (Indonesia / English) ----------
$script:DetailShownSel = $null
$script:Lang = 'en'
$script:LangFile = Join-Path $AppDir 'lang.txt'
try { if (Test-Path $script:LangFile) { if ((Get-Content -Path $script:LangFile -Raw).Trim() -eq 'id') { $script:Lang = 'id' } } } catch {}
$script:Orig = @{}
$script:I18n = @(
    @('BORNEO MONITOR PROSES', 'BORNEO MONITOR PROCESS'),
    @('Borneo Monitor Proses', 'Borneo Monitor Process'),
    @('Detail proses', 'Process details'),
    @('Aplikasi desktop', 'Desktop apps'),
    @('Koneksi aktif', 'Active connections'),
    @('Koneksi', 'Connections'),
    @('IP remote', 'Remote IP'),
    @('Mencurigakan', 'Suspicious'),
    @('Semua proses', 'All processes'),
    @('Info jaringan', 'Network info'),
    @('Rute jaringan', 'Network route'),
    @('Port terbuka', 'Open ports'),
    @('Jaringan', 'Network'),
    @('Semua antarmuka', 'All interfaces'),
    @('Semua', 'All'),
    @('Susun ulang', 'Rearrange'),
    @('Ekspor', 'Export'),
    @('Cari:', 'Search:'),
    @('Proses: ', 'Processes: '),
    @('Internet: menunggu data', 'Internet: waiting for data'),
    @('Internet: ', 'Internet: '),
    @(' proses / ', ' processes / '),
    @(' koneksi / ', ' connections / '),
    @('Total bandwidth semua adapter (kecuali loopback/tunnel)', 'Total bandwidth of all adapters (except loopback/tunnel)'),
    @('Mengumpulkan data pertama', 'Collecting first data'),
    @('Memuat data...', 'Loading data...'),
    @('Update: -', 'Updated: -'),
    @('Update ', 'Updated '),
    @('Error data: lihat tab Detail', 'Data error: see the Details tab'),
    @('Error saat mengambil data:', 'Error while fetching data:'),
    @('Terjadi kesalahan:', 'An error occurred:'),
    @('Detail tersimpan di: ', 'Details saved in: '),
    @('Laporan disimpan:', 'Report saved:'),
    @('Terbatas (non-admin)', 'Limited (non-admin)'),
    @('Klik sebuah bubble di visual untuk melihat detail lengkap proses.', 'Click a bubble in the visual to see full process details.'),
    @('Hentikan proses ini', 'Stop this process'),
    @('Buka lokasi file', 'Open file location'),
    @('Tampilkan detail', 'Show details'),
    @('Salin detail ke clipboard', 'Copy details to clipboard'),
    @('Lacak rute ke server', 'Trace route to server'),
    @('Cek hash di VirusTotal', 'Check hash on VirusTotal'),
    @('Melacak rute ke ', 'Tracing route to '),
    @('Rute ke ', 'Route to '),
    @(' hop (klik kanan proses untuk melacak lagi)', ' hops (right-click a process to trace again)'),
    @(' hop', ' hops'),
    @('Gagal melacak: ', 'Trace failed: '),
    @('Pelacakan lain masih berjalan, tunggu sebentar.', 'Another trace is still running, please wait.'),
    @('Proses ini tidak punya koneksi internet aktif.', 'This process has no active internet connection.'),
    @('Proses sistem / aplikasi ini tidak boleh dihentikan dari sini.', 'This system process or application cannot be stopped from here.'),
    @('Hentikan ''', 'Stop '''),
    @('Data yang belum disimpan bisa hilang.', 'Unsaved data may be lost.'),
    @('Konfirmasi', 'Confirm'),
    @('File program tidak ditemukan.', 'Program file not found.'),
    @('Gagal menghitung hash: ', 'Failed to compute hash: '),
    @('Path proses tidak terbaca. Coba jalankan sebagai Administrator, atau proses sudah berhenti.', 'Process path cannot be read. Try running as Administrator, or the process has stopped.'),
    @('Hasil pengumpulan data kosong.', 'Data collection result is empty.'),
    @('Garis cyan = publik | ungu = lokal | merah = port curiga | partikel hijau = download | oranye = upload | bubble = risiko | proses lokal: ', 'Cyan line = public | purple = local | red = suspicious port | green particle = download | orange = upload | bubble = risk | local processes: '),
    @('Riwayat bandwidth: DL (cyan) / UL (kuning)', 'Bandwidth history: DL (cyan) / UL (yellow)'),
    @('Situs yang diakses (nama DNS, 5 menit terakhir):', 'Sites accessed (DNS names, last 5 minutes):'),
    @('(kosong: hasil mungkin dari cache DNS, browser memakai DoH, atau aplikasi tidak dijalankan sebagai admin)', '(empty: results may come from the DNS cache, the browser uses DoH, or the app was not run as admin)'),
    @('(termasuk jaringan, perkiraan)', '(including network, estimated)'),
    @('(TCP, sejak dipantau)', '(TCP, since monitoring started)'),
    @('(tiap ~', '(every ~'),
    @(' dtk, perlu dicek)', ' s, needs checking)'),
    @('(tanda tangan: ', '(signature: '),
    @('(sering dipakai backdoor)', '(often used as a backdoor)'),
    @('(induk: ', '(parent: '),
    @('(tidak ada)', '(none)'),
    @('(skor ', '(score '),
    @('(PID ', '(PID '),
    @('Port listen : ', 'Listening port : '),
    @('Port yang sedang terbuka (LISTENING) di komputer ini. "Semua antarmuka" bisa dihubungi dari jaringan lain.', 'Ports currently open (LISTENING) on this computer. "All interfaces" can be reached from other networks.'),
    @('Lokal saja', 'Local only'),
    @('Lokal', 'Local'),
    @('publik', 'public'),
    @('privat', 'private'),
    @('PERLU DICEK', 'NEEDS CHECK'),
    @('TINGGI', 'HIGH'),
    @('SEDANG', 'MEDIUM'),
    @('AMAN', 'SAFE'),
    @('Risiko', 'Risk'),
    @('KONEKSI', 'CONNECTION'),
    @('Nama host', 'Host name'),
    @('Nama', 'Name'),
    @('Alamat', 'Address'),
    @('Jenis', 'Type'),
    @('Jangkauan', 'Reach'),
    @('Catatan', 'Note'),
    @('Layanan', 'Service'),
    @('Penerbit', 'Publisher'),
    @('Dimiliki oleh', 'Owned by'),
    @('Judul jendela', 'Window title'),
    @('Memori MB', 'Memory MB'),
    @('Memori', 'Memory'),
    @('Mulai : ', 'Started : '),
    @('Perintah / lokasi', 'Command / location'),
    @('Sumber', 'Source'),
    @('Skor', 'Score'),
    @('Alasan', 'Reason'),
    @('Argumen : ', 'Arguments : '),
    @('I/O proses', 'Process I/O'),
    @('Folder Startup', 'Startup folder'),
    @('terdaftar untuk berjalan otomatis saat startup', 'registered to run automatically at startup'),
    @('Baris ', 'Line '),
    @('Rute', 'Route'),
    @(' (naik)', ' (asc)'),
    @(' (turun)', ' (desc)'),
    @('tidak merespons', 'not responding'),
    @('tidak ada tanda tangan digital valid', 'no valid digital signature'),
    @('tanpa tanda tangan digital valid', 'without a valid digital signature'),
    @('port sering dipakai backdoor', 'port often used by backdoors'),
    @('nama meniru proses sistem, lokasi tidak wajar', 'name imitates a system process, unusual location'),
    @('lokasi tidak terbaca', 'location unreadable'),
    @('lokasi temp/unduhan', 'temp/download location'),
    @('koneksi ke port ', 'connection to port '),
    @('koneksi berulang berpola ke ', 'repeated patterned connections to '),
    @('dijalankan dari aplikasi perkantoran (', 'started from an office application ('),
    @('berjalan dari folder sementara/unduhan', 'running from a temp/download folder'),
    @('berbagi file (SMB) terbuka ke jaringan', 'file sharing (SMB) open to the network'),
    @('argumen perintah mencurigakan', 'suspicious command arguments'),
    @('argumen mencurigakan', 'suspicious arguments'),
    @('VNC terbuka ke jaringan', 'VNC open to the network'),
    @('Remote Desktop terbuka ke jaringan', 'Remote Desktop open to the network'),
    @('Telnet tanpa enkripsi', 'Telnet without encryption'),
    @('FTP tanpa enkripsi', 'FTP without encryption'),
    @('Risiko : ', 'Risk : '),
    @('Nama : ', 'Name : '),
    @('PID / PPID : ', 'PID / PPID : '),
    @('Path : ', 'Path : '),
    @('User : ', 'User : '),
    @('Thread : ', 'Thread : '),
    @('I/O : ', 'I/O : '),
    @('Memory : ', 'Memory : '),
    @('Mencurigakan: ', 'Suspicious: '),
    @('ungu', 'purple'),
    @('lokal', 'local'),
    @('merah', 'red'),
    @('port curiga', 'suspicious port'),
    @('partikel hijau', 'green particle'),
    @('oranye', 'orange'),
    @('risiko', 'risk'),
    @('Klik kanan ', 'Right-click '),
    @(' lalu pilih ', ' then choose '),
    @('proses', 'process'),
    @('koneksi', 'connection'),
    @('lokasi', 'location'),
    @('tidak', 'not')
)
$script:I18nSorted = @($script:I18n | Sort-Object -Property @{Expression={ ([string]$_[0]).Length }; Descending=$true})

# Menerjemahkan teks tampilan dari Indonesia ke Inggris; teks lain dibiarkan
# Hasil terjemahan disimpan di cache: label digambar tiap frame, jadi tanpa cache tabel dicari berulang
function Tr([string]$s) {
    if ($script:Lang -ne 'en' -or [string]::IsNullOrEmpty($s)) { return $s }
    if ($null -eq $script:TrCache) { $script:TrCache = @{} }
    if ($script:TrCache.ContainsKey($s)) { return $script:TrCache[$s] }
    $r = $s
    foreach ($p in $script:I18nSorted) { if ($r.Contains([string]$p[0])) { $r = $r.Replace([string]$p[0], [string]$p[1]) } }
    if ($script:TrCache.Count -gt 3000) { $script:TrCache = @{} }
    $script:TrCache[$s] = $r
    return $r
}

# Mengganti teks semua kontrol (kecuali kotak isian) dengan versi bahasa aktif
function Set-WalkText($c) {
    if ($null -eq $c) { return }
    $skip = ($c -is [System.Windows.Forms.ListView]) -or ($c -is [System.Windows.Forms.TextBox]) -or ($c -is [System.Windows.Forms.ComboBox])
    if (($c -is [System.Windows.Forms.Control]) -and -not $skip -and -not [string]::IsNullOrEmpty($c.Text)) {
        if (-not $script:Orig.ContainsKey($c)) { $script:Orig[$c] = [string]$c.Text }
        $c.Text = Tr ([string]$script:Orig[$c])
    }
    if ($c -is [System.Windows.Forms.Control]) { foreach ($ch in @($c.Controls)) { Set-WalkText $ch } }
}

# Menerapkan bahasa aktif ke seluruh antarmuka
function Apply-Lang {
    Set-WalkText $form
    foreach ($tpg in @($tabs.TabPages)) { Set-WalkText $tpg }
    foreach ($it in @($ctx.Items)) {
        if (-not $script:Orig.ContainsKey($it)) { $script:Orig[$it] = [string]$it.Text }
        $it.Text = Tr ([string]$script:Orig[$it])
    }
    foreach ($lvx in @($lvAuto, $lvPort, $lvRoute, $lvApp, $lvConn, $lvIp, $lvSus, $lvAll, $lvNic)) { Set-SortArrows $lvx }
}

function Set-Lang($isEn) {
    $script:Lang = $(if ($isEn) { 'en' } else { 'id' })
    try { Set-Content -Path $script:LangFile -Value $script:Lang -Encoding ASCII } catch {}
    Apply-Lang
    $script:TabVer = @{}
    $script:DataVer++
    $script:LayerDirty = $true
    if ($script:Loaded) { Update-Stats; Update-Detail }
}

# ---------- Pengukur waktu (hanya mencatat tahap yang lebih dari 50 ms) ----------
function Write-Timing($msg) {
    try {
        $tp = Join-Path $AppDir 'monitor-timing.log'
        Add-Content -Path $tp -Value ((Get-Date).ToString('HH:mm:ss.fff') + '  ' + [string]$msg) -Encoding UTF8
    } catch {}
}

# ---------- Background collector ----------
function Start-Collect {
    if ($script:Job) { return }
    if (-not $script:Rs) { return }
    $p = [System.Management.Automation.PowerShell]::Create()
    $p.Runspace = $script:Rs
    [void]$p.AddScript('$global:CollectResult = Collect-Data')
    $script:Job = @{ PS = $p; Async = $p.BeginInvoke(); T0 = (Get-Date) }
}

function Write-ErrLog($key) {
    if ($key -eq $script:LastKey) { return }
    $script:LastKey = $key
    $logPath = Join-Path $AppDir 'monitor-error.log'
    try {
        if ((Test-Path $logPath) -and ((Get-Item $logPath).Length -gt 524288)) { Remove-Item $logPath -Force }
        Add-Content -Path $logPath -Value ((Get-Date).ToString('s') + '  ' + $key) -Encoding UTF8
    } catch {}
}

function Show-Error($errs) {
    Write-ErrLog ($errs -join ' | ')
    $script:LastErr = 'Error saat mengambil data:' + "`r`n" + ($errs -join "`r`n") + "`r`n`r`nDetail tersimpan di: " + (Join-Path $AppDir 'monitor-error.log')
    $lblProc.Text = Tr ('Error data: lihat tab Detail')
    Layout-Top
    Update-Detail
}

function Poll-Collect {
    if (-not $script:Job) { return }
    if (-not $script:Job.Async.IsCompleted) { return }
    $job = $script:Job
    $script:Job = $null
    $errs = @()
    $warn = @()
    try {
        [void]$job.PS.EndInvoke($job.Async)
        foreach ($se in @($job.PS.Streams.Error)) {
            $warn += ('Baris ' + $se.InvocationInfo.ScriptLineNumber + ': ' + $se.Exception.Message)
        }
        # Hasil diambil dari variabel global runspace, bukan dari keluaran EndInvoke
        $payload = $script:Rs.SessionStateProxy.GetVariable('CollectResult')
        if ($null -eq $payload) {
            $errs += 'Hasil pengumpulan data kosong.'
        } else {
            $swA = [System.Diagnostics.Stopwatch]::StartNew()
            Apply-Data $payload
            if ($swA.ElapsedMilliseconds -gt 50) { Write-Timing ('Apply-Data ' + $swA.ElapsedMilliseconds + ' ms') }
        }
    } catch {
        $errs += ('Baris ' + $_.InvocationInfo.ScriptLineNumber + ': ' + $_.Exception.Message)
    }
    try { $cm = $script:Rs.SessionStateProxy.GetVariable('CMarks'); if ($cm) { Write-Timing ('Collect marks: ' + (@($cm) -join ' | ')) } } catch {}
    try { $ae = $script:Rs.SessionStateProxy.GetVariable('AutoErr'); if ($ae) { Write-Timing ([string]$ae) } } catch {}
    if ($job.T0) { Write-Timing ('Collect-Data total ' + [int]((Get-Date) - $job.T0).TotalMilliseconds + ' ms') }
    $job.PS.Dispose()
    if ($warn.Count -gt 0) { Write-ErrLog ($warn -join ' | ') }
    if ($errs.Count -gt 0) { Show-Error $errs }
}

# Dipanggil di thread UI setelah data dari background tiba
function Apply-Data($x) {
    if ($x -is [System.Management.Automation.PSObject]) { $x = $x.BaseObject }
    $script:LastErr = ''
    $byPid = $x['ByPid']
    $list  = @($x['Procs'])
    foreach ($p in $list) { $p.User = [string]$script:OwnerCache[$p.Pid] }

    $script:ByPid    = $byPid
    $script:Procs    = $list
    $script:NetRows  = @($x['NetRows'])
    $script:IpRows   = @($x['IpRows'])
    $script:Suspect  = @($x['Suspect'])
    $script:Adapters = @($x['Adapters'])
    $script:NetDown  = [double]$x['NetDown']
    $script:NetUp    = [double]$x['NetUp']
    $script:EstOk   = [bool]$x['EstOk']
    $script:DnsMap  = $x['Dns']
    $script:Autoruns = @($x['Autoruns'])
    $script:PortRows = @($x['Ports'])

    [void]$script:Hist.Add($x['Rates'])
    if ($script:Hist.Count -gt 120) { $script:Hist.RemoveAt(0) }

    $swS = [System.Diagnostics.Stopwatch]::StartNew()
    $swR = [System.Diagnostics.Stopwatch]::StartNew()
    Update-Rdns @($script:IpRows | ForEach-Object { $_.IP })
    if ($swR.ElapsedMilliseconds -gt 30) { Write-Timing ('Update-Rdns ' + $swR.ElapsedMilliseconds + ' ms') }
    $swR = [System.Diagnostics.Stopwatch]::StartNew()
    Update-MyPub
    if ($swR.ElapsedMilliseconds -gt 30) { Write-Timing ('Update-MyPub ' + $swR.ElapsedMilliseconds + ' ms') }
    if ($swS.ElapsedMilliseconds -gt 30) { Write-Timing ('rdns+mypub ' + $swS.ElapsedMilliseconds + ' ms') }
    $swS = [System.Diagnostics.Stopwatch]::StartNew()
    Update-Nodes
    if ($swS.ElapsedMilliseconds -gt 30) { Write-Timing ('Update-Nodes ' + $swS.ElapsedMilliseconds + ' ms') }
    $script:LayerDirty = $true
    $script:DataVer++
    $script:Loaded = $true
    # Label statistik dan tabel diperbarui maksimal tiap 2 detik agar UI tidak tersendat
    if ($null -eq $script:UiT) { $script:UiT = [datetime]::MinValue }
    if (((Get-Date) - $script:UiT).TotalSeconds -ge 2) {
        $script:UiT = Get-Date
        $swS = [System.Diagnostics.Stopwatch]::StartNew()
        Update-Stats
        Update-Tab
        if ($swS.ElapsedMilliseconds -gt 30) { Write-Timing ('Update-Stats+Tab ' + $swS.ElapsedMilliseconds + ' ms') }
    }
}

function Update-Rdns($ips) {
    $started = 0
    foreach ($ip in $ips) {
        if ($script:RdnsCache.ContainsKey($ip) -or $script:RdnsPend.ContainsKey($ip)) { continue }
        if ($started -ge 20) { break }
        try {
            $script:RdnsPend[$ip] = [System.Net.Dns]::BeginGetHostEntry([string]$ip, $null, $null)
            $started++
        } catch { $script:RdnsCache[$ip] = '' }
    }
    foreach ($ip in @($script:RdnsPend.Keys)) {
        $ar = $script:RdnsPend[$ip]
        if ($ar.IsCompleted) {
            $hn = ''
            try { $hn = [string]([System.Net.Dns]::EndGetHostEntry($ar).HostName) } catch {}
            $script:RdnsCache[$ip] = $hn
            [void]$script:RdnsPend.Remove($ip)
        }
    }
}

# Lookup negara dan ISP lewat ip-api.com (online saja). Asinkron, satu permintaan baru tiap 1.5 detik.
$script:GeoCache    = @{}
$script:GeoPend     = @{}
$script:GeoErrT     = @{}
$script:GeoLastStart = [datetime]::MinValue
$script:GeoOnline   = $null

function Test-PrivIp($ip) {
    return ([string]$ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|fe80|fc|fd)')
}

$script:GeoHttp = $null
function Get-GeoHttp {
    if ($null -eq $script:GeoHttp) {
        Add-Type -AssemblyName System.Net.Http
        $script:GeoHttp = New-Object System.Net.Http.HttpClient
        $script:GeoHttp.Timeout = [TimeSpan]::FromSeconds(6)
    }
    return $script:GeoHttp
}

# Permintaan HTTP asinkron (tidak menahan thread UI). Hasil diperiksa tiap detik.
function Update-Geo($ips) {
    $now = Get-Date
    foreach ($ip in @($script:GeoPend.Keys)) {
        $p = $script:GeoPend[$ip]
        $done = $p.Task.IsCompleted
        $expired = (($now - $p.T0).TotalSeconds -gt 8)
        if (-not $done -and -not $expired) { continue }
        [void]$script:GeoPend.Remove($ip)
        if (-not $done -or $p.Task.IsFaulted -or $p.Task.IsCanceled) {
            $script:GeoErrT[$ip] = $now; $script:GeoOnline = $false
            continue
        }
        try {
            $j = ([string]$p.Task.Result | ConvertFrom-Json)
            if ([string]$j.status -eq 'success') { $script:GeoCache[$ip] = ([string]$j.country + ' | ' + [string]$j.isp) }
            else { $script:GeoCache[$ip] = '-' }
            $script:GeoOnline = $true
        } catch {
            $script:GeoErrT[$ip] = $now; $script:GeoOnline = $false
        }
    }
    if (($now - $script:GeoLastStart).TotalSeconds -lt 1.5) { return }
    foreach ($ip in $ips) {
        if ($script:GeoCache.ContainsKey($ip) -or $script:GeoPend.ContainsKey($ip)) { continue }
        if (Test-PrivIp $ip) { $script:GeoCache[$ip] = 'LAN (privat)'; continue }
        if ($script:GeoErrT.ContainsKey($ip) -and (($now - $script:GeoErrT[$ip]).TotalSeconds -lt 30)) { continue }
        try {
            $task = (Get-GeoHttp).GetStringAsync('http://ip-api.com/json/' + [string]$ip + '?fields=status,country,isp')
            $script:GeoPend[$ip] = @{ Task = $task; T0 = $now }
            $script:GeoLastStart = $now
        } catch {
            $script:GeoErrT[$ip] = $now; $script:GeoOnline = $false
        }
        break
    }
}

# IP publik PC ini (IP keluar, ISP, negara) lewat ip-api.com. Diperbarui tiap 5 menit, coba lagi tiap 30 detik bila gagal.
$script:MyPub       = $null
$script:MyPubPend   = $null
$script:MyPubT      = [datetime]::MinValue
$script:MyPubOnline = $null

# Alamat IPv6 global dari adaptor PC (ip-api.com hanya bisa dipanggil lewat IPv4)
function Get-LocalV6 {
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                if ($ua.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { continue }
                $a = [string]$ua.Address.ToString()
                if ($a -match '^[23][0-9a-f]{3}:') { return $a }
            }
        }
    } catch {}
    return ''
}

function Update-MyPub {
    $now = Get-Date
    if ($script:MyPubPend) {
        $p = $script:MyPubPend
        $done = $p.Task.IsCompleted
        $expired = (($now - $p.T0).TotalSeconds -gt 8)
        if (-not $done -and -not $expired) { return }
        $script:MyPubPend = $null
        $script:MyPubT = $now
        if (-not $done -or $p.Task.IsFaulted -or $p.Task.IsCanceled) { $script:MyPubOnline = $false; return }
        try {
            $j = ([string]$p.Task.Result | ConvertFrom-Json)
            if ([string]$j.status -eq 'success') {
                $script:MyPub = @{ IP = [string]$j.query; Country = [string]$j.country; Region = [string]$j.regionName; City = [string]$j.city; Zip = [string]$j.zip; Lat = [string]$j.lat; Lon = [string]$j.lon; Tz = [string]$j.timezone; Isp = [string]$j.isp; Org = [string]$j.org; As = [string]$j.as; V6 = (Get-LocalV6) }
                $script:MyPubOnline = $true
            } else { $script:MyPubOnline = $false }
        } catch { $script:MyPubOnline = $false }
        return
    }
    $wait = 300
    if ($script:MyPubOnline -eq $false) { $wait = 30 }
    if (($now - $script:MyPubT).TotalSeconds -lt $wait) { return }
    try {
        $task = (Get-GeoHttp).GetStringAsync('http://ip-api.com/json/?fields=status,query,country,regionName,city,zip,lat,lon,timezone,isp,org,as')
        $script:MyPubPend = @{ Task = $task; T0 = $now }
    } catch { $script:MyPubOnline = $false; $script:MyPubT = $now }
}

function Get-GeoText($ip) {
    if (Test-PrivIp $ip) { return 'LAN (privat)' }
    if ($script:GeoCache.ContainsKey($ip)) { return [string]$script:GeoCache[$ip] }
    if ($script:GeoOnline -eq $false) { return 'Butuh internet' }
    return 'Menunggu...'
}

# Dihitung sekali per refresh data (bukan per frame)
function Update-Nodes {
    $all = @($script:Procs)
    if ($script:Filter -eq 'Jaringan') {
        $sel = @($all | Where-Object { $_.Conns.Count -gt 0 -or $_.WbSession })
    } elseif ($script:Filter -eq 'Mencurigakan') {
        $sel = @($all | Where-Object { $_.Score -ge 2 })
    } else {
        $sel = @($all | Where-Object { $_.Conns.Count -gt 0 -or $_.Score -ge 2 -or $_.WbSession -or $_.LanUdp -gt 0 })
    }
    # Proses mencurigakan (skor >= 2) diutamakan supaya tidak terpotong oleh batas 12 node
    $sorted = @($sel | Sort-Object -Property @{Expression={ $(if ($_.Score -ge 2) { 1000000000.0 } else { 0.0 }) + $(if ($_.WbSession) { 500000000.0 } else { 0.0 }) + [double]$_.Conns.Count * 1000000 + $_.IoBps }; Descending=$true})
    if ($sorted.Count -gt 20) { $sorted = @($sorted[0..19]) }
    $script:Nodes = $sorted
    $script:Tone = @{}
    foreach ($nd in $sorted) { $script:Tone[$nd.Pid] = Get-Tone $nd }
    $script:Flow = @{}
    foreach ($nd in $sorted) {
        $dl = 0.0; $ul = 0.0
        foreach ($c in $nd.Conns) { $dl += [double]$c.Dl; $ul += [double]$c.Ul }
        $script:Flow[$nd.Pid] = @($dl, $ul)
    }
    # Status aktivitas per proses: rata-rata bergerak agar lonjakan sesaat tidak mengacak urutan
    if (-not $script:ActState) { $script:ActState = @{} }
    $nowS = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($nd in $all) {
        $tot = 0.0
        foreach ($c in @($nd.Conns)) { $tot += [double]$c.Dl + [double]$c.Ul }
        if (-not $script:ActState.ContainsKey($nd.Pid)) { $script:ActState[$nd.Pid] = @{ Ema = 0.0; LastAct = ($nowS - 9999); Freq = 0.0; Slow = 0.0; ActStart = 0.0 } }
        $st = $script:ActState[$nd.Pid]
        $wasAct = ([long]$st.LastAct -gt ($nowS - 120))
        $st.Ema = $st.Ema * 0.7 + $tot * 0.3
        $st.Slow = $st.Slow * 0.9 + $tot * 0.1
        $st.Freq = $st.Freq * 0.97
        if ($st.Ema -ge 256) { if (-not $wasAct) { $st.ActStart = $nowS }; $st.LastAct = $nowS; $st.Freq = $st.Freq + 1.0 }
    }
    $livePids = @{}
    foreach ($nd in $all) { $livePids[$nd.Pid] = $true }
    foreach ($k in @($script:ActState.Keys)) { if (-not $livePids.ContainsKey($k)) { [void]$script:ActState.Remove($k) } }
    $lc = 0
    foreach ($p in $all) { if ($p.Conns.Count -eq 0) { $lc++ } }
    $script:LocalCount = $lc
    $script:LayerDirty = $true
}

# ---------- Teks detail ----------
function Get-DetailText($p) {
    $sb = New-Object System.Text.StringBuilder
    $parent = [string]$p.ParentName
    if (-not $parent) { $parent = '-' }
    $cmd = [string]$p.CmdLine
    if ($cmd.Length -gt 300) { $cmd = $cmd.Substring(0, 300) + '...' }
    [void]$sb.AppendLine('Nama        : ' + $p.Name)
    [void]$sb.AppendLine('PID / PPID  : ' + $p.Pid + ' / ' + $p.PPid + ' (induk: ' + $parent + ')')
    [void]$sb.AppendLine('User        : ' + $p.User)
    [void]$sb.AppendLine('Mulai       : ' + $p.Start)
    [void]$sb.AppendLine('Path        : ' + $p.Path)
    [void]$sb.AppendLine('Argumen     : ' + $cmd)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('CPU         : ' + $p.Cpu + ' %')
    [void]$sb.AppendLine('Memori      : ' + $p.MemMB + ' MB')
    [void]$sb.AppendLine('I/O         : ' + (Format-Rate $p.IoBps) + '  (termasuk jaringan, perkiraan)')
    [void]$sb.AppendLine('Thread      : ' + $p.Threads + '    Handle: ' + $p.Handles)
    [void]$sb.AppendLine('Port listen : ' + $p.Listen + '    Koneksi aktif: ' + $p.Conns.Count)
    [void]$sb.AppendLine('Jaringan lokal (LAN): ' + $p.LanTcp + ' koneksi TCP, ' + $p.LanUdp + ' socket UDP')
    [void]$sb.AppendLine('Total data  : DL ' + (Format-Bytes $p.TotIn) + '    UL ' + (Format-Bytes $p.TotOut) + '  (TCP, sejak dipantau)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Koneksi aktif:')
    if ($p.Conns.Count -eq 0) { [void]$sb.AppendLine('  (tidak ada)') }
    foreach ($c in $p.Conns) {
        $hn = [string]$script:RdnsCache[$c.RAddr]
        $line = '  ' + $c.Proto + '  ' + $c.LAddr + ':' + $c.LPort + ' -> ' + $c.RAddr + ':' + $c.RPort + '  [' + $c.State + ']  ' + $c.Kind
        if ($hn) { $line = $line + '  ' + $hn }
        [void]$sb.AppendLine($line)
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Situs yang diakses (nama DNS, 5 menit terakhir):')
    $siteNames = @()
    if ($script:DnsMap -and $script:DnsMap.ContainsKey([int]$p.Pid)) { $siteNames = @($script:DnsMap[[int]$p.Pid]) }
    if ($siteNames.Count -eq 0) {
        [void]$sb.AppendLine('  (kosong: hasil mungkin dari cache DNS, browser memakai DoH, atau aplikasi tidak dijalankan sebagai admin)')
    }
    foreach ($sn in @($siteNames | Select-Object -First 40)) { [void]$sb.AppendLine('  ' + $sn) }
    [void]$sb.AppendLine('')
    if ($p.Score -gt 0) {
        [void]$sb.AppendLine('Risiko      : ' + (Get-RiskLabel $p.Score) + ' (skor ' + $p.Score + ')')
        foreach ($w2 in $p.Why) { [void]$sb.AppendLine('  - ' + $w2) }
    } else {
        [void]$sb.AppendLine('Risiko      : AMAN')
    }
    return $sb.ToString()
}

# Adaptor lokal yang aktif beserta IPv4-nya (LAN, Wi-Fi, hotspot). Jalur internet ditandai.
function Get-LocalNetLines {
    $out = @()
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
            $props = $ni.GetIPProperties()
            $v4 = @($props.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
            if ($v4.Count -eq 0) { continue }
            $gw = @($props.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $_.Address.ToString() -ne '0.0.0.0' })
            $line = '  ' + [string]$ni.Name + ' (' + [string]$ni.NetworkInterfaceType + ')   IP: ' + [string]$v4[0].Address.ToString()
            if ($gw.Count -gt 0) { $line += '   Gateway: ' + [string]$gw[0].Address.ToString() + '   <- ' + $(if ($script:Lang -eq 'en') { 'internet route' } else { 'jalur internet' }) }
            $out += $line
        }
    } catch {}
    if ($out.Count -eq 0) { $out = @('  ' + $(if ($script:Lang -eq 'en') { '(no active adapter)' } else { '(tidak ada adaptor aktif)' })) }
    return $out
}

function Get-HubDetailText {
    $en = ($script:Lang -eq 'en')
    if ($en) {
        $T = @{ ttl='INTERNET CONNECTION (OUTBOUND)'; ttlOff='INTERNET CONNECTION'; wait='Waiting for data...'; needNet='Requires internet (public IP not checked yet)';
            ip4='Public IP (IPv4)  : '; ip6='Public IP (IPv6)  : '; isp='ISP              : '; org='Organization     : '; as='AS               : ';
            country='Country          : '; prov='Province         : '; city='City             : '; zip='Postal code      : '; tz='Time zone        : ';
            coord='Coordinates      : '; hLocal='LOCAL CONNECTION (this PC)'; src='Internet data source: ip-api.com (requires internet)' }
    } else {
        $T = @{ ttl='KONEKSI INTERNET (KELUAR)'; ttlOff='KONEKSI INTERNET'; wait='Menunggu data...'; needNet='Butuh internet (IP publik belum bisa dicek)';
            ip4='IP publik (IPv4)  : '; ip6='IP publik (IPv6)  : '; isp='ISP              : '; org='Organisasi       : '; as='AS               : ';
            country='Negara           : '; prov='Provinsi         : '; city='Kota             : '; zip='Kode pos         : '; tz='Zona waktu       : ';
            coord='Koordinat        : '; hLocal='KONEKSI LOKAL (PC ini)'; src='Sumber data internet: ip-api.com (perlu internet)' }
    }
    $dl = Format-Rate $script:NetDown; $ul = Format-Rate $script:NetUp
    $local = @(Get-LocalNetLines)
    if (-not $script:MyPub) {
        $st = $T.wait
        if ($script:MyPubOnline -eq $false) { $st = $T.needNet }
        $lines = @($T.ttlOff, '', ('Status           : ' + $st), ('Download         : ' + $dl), ('Upload           : ' + $ul), '', $T.hLocal) + $local
        return ($lines -join "`r`n")
    }
    $m = $script:MyPub
    $v6 = '-'; if ($m.V6) { $v6 = $m.V6 }
    $orgTxt = '-'; if ($m.Org) { $orgTxt = $m.Org }
    $asTxt = '-'; if ($m.As) { $asTxt = $m.As }
    $lines = @(
        $T.ttl, '',
        ($T.ip4 + $m.IP),
        ($T.ip6 + $v6),
        ($T.isp + $m.Isp),
        ($T.org + $orgTxt),
        ($T.as + $asTxt),
        ($T.country + $m.Country),
        ($T.prov + $m.Region),
        ($T.city + $m.City),
        ($T.zip + $m.Zip),
        ($T.tz + $m.Tz),
        ($T.coord + $m.Lat + ', ' + $m.Lon),
        '',
        ('Download         : ' + $dl),
        ('Upload           : ' + $ul),
        '',
        $T.hLocal
    ) + $local + @(
        '',
        $T.src
    )
    return ($lines -join "`r`n")
}

function Update-Detail {
    $txt = 'Klik sebuah bubble di visual untuk melihat detail lengkap proses.'
    if ($script:LastErr) { $txt = $script:LastErr }
    if ($script:Selected -ge 0 -and $script:ByPid.ContainsKey($script:Selected)) {
        $sp = $script:ByPid[$script:Selected]
        # Owner hanya diambil untuk proses yang dipilih (satu panggilan WMI)
        if (-not $script:OwnerCache.ContainsKey($sp.Pid)) {
            $script:OwnerCache[$sp.Pid] = ''
            try {
                $wp  = Get-WmiObject Win32_Process -Filter ('ProcessId=' + $sp.Pid)
                $own = $wp.GetOwner()
                if ($own -and $own.ReturnValue -eq 0) { $script:OwnerCache[$sp.Pid] = ([string]$own.Domain + '\' + [string]$own.User) }
            } catch {}
            $sp.User = [string]$script:OwnerCache[$sp.Pid]
        }
        $txt = Get-DetailText $sp
    }
    $script:MapUrl = ''
    $wantMap = $false
    if ($script:Selected -eq -2) {
        $txt = Get-HubDetailText
        if ($script:MyPub -and $script:MyPub.Lat -and $script:MyPub.Lon) {
            $inv = [System.Globalization.CultureInfo]::InvariantCulture
            $latS = ([double]$script:MyPub.Lat).ToString($inv)
            $lonS = ([double]$script:MyPub.Lon).ToString($inv)
            $script:MapUrl = 'https://www.google.com/maps?q=' + $latS + ',' + $lonS
            $lbl = $(if ($script:Lang -eq 'en') { 'Open coordinates in Google Maps: ' } else { 'Buka koordinat di Google Maps: ' })
            $newLnk = $lbl + $latS + ', ' + $lonS
            # Teks tautan hanya diganti bila berubah (mengubah visibilitas/teks memicu relayout dan kotak detail berkedip)
            if ($lnkMap.Text -ne $newLnk) {
                $lnkMap.Text = $newLnk
                $lnkMap.Links.Clear()
                [void]$lnkMap.Links.Add(0, $lnkMap.Text.Length, $script:MapUrl)
            }
            $wantMap = $true
        }
    }
    if ($lnkMap.Visible -ne $wantMap) { $lnkMap.Visible = $wantMap }
    $txt = Tr $txt
    # Saat kursor ada di kotak detail (atau kotak sedang difokus), pembaruan teks ditunda agar gulungan tidak ditimpa.
    # Pilihan proses/hub yang baru tetap langsung tampil.
    $ptr = $txtDetail.PointToClient([System.Windows.Forms.Control]::MousePosition)
    $hoverNow = ($txtDetail.Focused -or $txtDetail.ClientRectangle.Contains($ptr))
    $pauseText = ($hoverNow -and $script:DetailShownSel -eq $script:Selected -and $txtDetail.TextLength -gt 0)
    if (-not $pauseText -and $txtDetail.Text -ne $txt) {
        $script:DetailShownSel = $script:Selected
        # Simpan posisi scroll dan seleksi, lalu pulihkan tanpa menggulir ke caret.
        # Penggambaran dimatikan selama teks diganti agar kotak tidak bergerak sendiri (WM_SETREDRAW).
        $h = $txtDetail.Handle
        $firstLine = [Win32.DetailMsg]::SendMessage($h, 0xCE, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        $selStart  = $txtDetail.SelectionStart
        $selLen    = $txtDetail.SelectionLength
        [void][Win32.DetailMsg]::SendMessage($h, 0x0B, [IntPtr]::Zero, [IntPtr]::Zero)
        $txtDetail.Text = $txt
        $maxSel = $txtDetail.TextLength
        $s0 = [math]::Min($selStart, $maxSel)
        $e0 = [math]::Min($selStart + $selLen, $maxSel)
        [void][Win32.DetailMsg]::SendMessage($h, 0xB1, [IntPtr]$s0, [IntPtr]$e0)
        $nowLine = [Win32.DetailMsg]::SendMessage($h, 0xCE, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        $delta = $firstLine - $nowLine
        if ($delta -ne 0) { [void][Win32.DetailMsg]::SendMessage($h, 0xB6, [IntPtr]::Zero, [IntPtr]$delta) }
        [void][Win32.DetailMsg]::SendMessage($h, 0x0B, [IntPtr]1, [IntPtr]::Zero)
        $txtDetail.Invalidate()
    }
}

# PID disimpan saat klik kanan, karena daftar diperbarui setiap 3 detik dan pilihan bisa hilang
function Get-CtxPid {
    return [int]$script:CtxPid
}

function Export-Report {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $f1 = Join-Path $AppDir ('proses-' + $stamp + '.csv')
    $f2 = Join-Path $AppDir ('koneksi-' + $stamp + '.csv')
    $out = @()
    foreach ($p in $script:Procs) {
        $out += New-Object PSObject -Property @{
            Waktu = (Get-Date).ToString('s'); PID = $p.Pid; Proses = $p.Name; User = $p.User; Path = $p.Path
            MemMB = $p.MemMB; CPU = $p.Cpu; IO_Bps = [math]::Round($p.IoBps, 0); Thread = $p.Threads
            Koneksi = $p.Conns.Count; Listen = $p.Listen; Skor = $p.Score; Alasan = (($p.Why) -join '; ')
        }
    }
    $out | Export-Csv -Path $f1 -NoTypeInformation -Encoding UTF8
    $out2 = @()
    foreach ($c in $script:NetRows) {
        $out2 += New-Object PSObject -Property @{
            Waktu = (Get-Date).ToString('s'); Proto = $c.Proto; PID = $c.Pid; Lokal = ($c.LAddr + ':' + $c.LPort)
            Remote = ($c.RAddr + ':' + $c.RPort); Host = [string]$script:RdnsCache[$c.RAddr]; Status = $c.State; Jenis = $c.Kind
        }
    }
    $out2 | Export-Csv -Path $f2 -NoTypeInformation -Encoding UTF8
    [void][System.Windows.Forms.MessageBox]::Show(((Tr 'Laporan disimpan:') + "`n" + $f1 + "`n" + $f2), 'Ekspor')
}

# ---------- Pelacakan rute (on-demand, di runspace terpisah) ----------
function Get-KindUi([string]$ip) {
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.)') { return 'privat' }
    return 'publik'
}

function Show-Route([string]$ip, $hops) {
    $lvRoute.BeginUpdate()
    $lvRoute.Items.Clear()
    if ($hops.Count -gt 0 -and ([string]$hops[0]).StartsWith('ERR:')) {
        $lblRoute.Text = Tr ('Gagal melacak: ' + ([string]$hops[0]).Substring(4))
        $lvRoute.EndUpdate(); Sort-List $lvRoute
        return
    }
    $no = 0
    foreach ($h in $hops) {
        $no++
        $hip = [string]$h
        if (-not $hip -or $hip -eq '0.0.0.0') { Add-Item $lvRoute @($no, '*', '-', 'tidak merespons') $null $null; continue }
        Add-Item $lvRoute @($no, $hip, [string]$script:RdnsCache[$hip], (Get-KindUi $hip)) $null $null
    }
    $lblRoute.Text = Tr ('Rute ke ' + $ip + ': ' + $hops.Count + ' hop (klik kanan proses untuk melacak lagi)')
    $lvRoute.EndUpdate(); Sort-List $lvRoute
    Update-Rdns @($hops | Where-Object { $_ -and $_ -ne '0.0.0.0' -and -not ([string]$_).StartsWith('ERR:') })
}

function Start-Trace([string]$ip, [string]$label) {
    if ($script:TrJob) {
        [void][System.Windows.Forms.MessageBox]::Show((Tr 'Pelacakan lain masih berjalan, tunggu sebentar.'), 'Rute')
        return
    }
    $script:TrIp = $ip
    if ($script:TrCache.ContainsKey($ip) -and ((Get-Date) - $script:TrCache[$ip].T).TotalMinutes -lt 5) {
        Show-Route $ip $script:TrCache[$ip].Hops
        return
    }
    $lblRoute.Text = Tr ('Melacak rute ke ' + $ip + ' (' + $label + ') ...')
    $lvRoute.Items.Clear()
    $p = [System.Management.Automation.PowerShell]::Create()
    $p.Runspace = $script:TrRs
    [void]$p.AddScript('param($ip) try { @((Test-NetConnection -ComputerName $ip -TraceRoute -WarningAction SilentlyContinue).TraceRoute | ForEach-Object { [string]$_ }) } catch { @("ERR:" + $_.Exception.Message) }')
    [void]$p.AddArgument($ip)
    $script:TrJob = @{ PS = $p; Async = $p.BeginInvoke() }
}

function Poll-Trace {
    if (-not $script:TrJob) { return }
    if (-not $script:TrJob.Async.IsCompleted) { return }
    $job = $script:TrJob
    $script:TrJob = $null
    $hops = @()
    try {
        $res = $job.PS.EndInvoke($job.Async)
        $hops = @($res | ForEach-Object { [string]$_ })
    } catch {
        $hops = @('ERR:' + $_.Exception.Message)
    }
    $job.PS.Dispose()
    $script:TrCache[$script:TrIp] = @{ T = (Get-Date); Hops = $hops }
    Show-Route $script:TrIp $hops
}

# ---------- Daftar ----------
function Add-Item($lv, $cols, $tag, $fore) {
    $cols = @($cols | ForEach-Object { Tr ([string]$_) })
    $q = [string]$script:SearchText[$lv]
    if ($q -ne '') {
        $hit = $false
        foreach ($cv in $cols) { if (([string]$cv).IndexOf($q, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break } }
        if (-not $hit) { return }
    }
    $it = New-Object System.Windows.Forms.ListViewItem -ArgumentList ([string]$cols[0])
    for ($i = 1; $i -lt $cols.Count; $i++) { [void]$it.SubItems.Add([string]$cols[$i]) }
    $it.Tag = $tag
    if ($fore) { $it.ForeColor = $fore }
    [void]$lv.Items.Add($it)
}

function Update-Stats {
    $netProcs = @($script:Procs | Where-Object { $_.Conns.Count -gt 0 }).Count
    $lblProc.Text = Tr ('Proses: ' + $script:Procs.Count)
    $lblNet.Text  = Tr ('Internet: ' + $netProcs + ' proses / ' + $script:NetRows.Count + ' koneksi / ' + $script:IpRows.Count + ' IP')
    $lblRate.Text = Tr ('DL ' + (Format-Rate $script:NetDown) + '   UL ' + (Format-Rate $script:NetUp))
    $lblSusp.Text = Tr ('Mencurigakan: ' + $script:Suspect.Count)
    if ($script:Suspect.Count -gt 0) { $lblSusp.ForeColor = (Get-Col 255 255 90 100) } else { $lblSusp.ForeColor = (Get-Col 255 70 220 150) }
    $lblUpd.Text  = Tr ('Update ' + (Get-Date).ToString('HH:mm:ss'))
    $script:NetAct = Get-Activity $script:NetDown $script:NetUp
    Layout-Top
    $pnlTop.Invalidate()
    $lblTotal.Text = Tr ('Total bandwidth semua adapter (kecuali loopback/tunnel)   DL: ' + (Format-Rate $script:NetDown) + '    UL: ' + (Format-Rate $script:NetUp))
    Update-Detail
}

function Get-TabLv($cur) {
    if ($cur -eq $tpAuto) { return $lvAuto }
    if ($cur -eq $tpPort) { return $lvPort }
    if ($cur -eq $tpApp)  { return $lvApp }
    if ($cur -eq $tpConn) { return $lvConn }
    if ($cur -eq $tpIp)   { return $lvIp }
    if ($cur -eq $tpSus)  { return $lvSus }
    if ($cur -eq $tpAll)  { return $lvAll }
    if ($cur -eq $tpNic)  { return $lvNic }
    return $null
}

# Simpan baris paling atas dan baris yang dipilih, dikenali dari Tag + teks
function Get-LvState($lv) {
    $sel = @()
    foreach ($it in $lv.SelectedItems) { $sel += ([string]$it.Tag + '|' + [string]$it.Text) }
    $top = $null
    if ($lv.Items.Count -gt 0 -and $lv.TopItem) { $top = ([string]$lv.TopItem.Tag + '|' + [string]$lv.TopItem.Text) }
    return @{ Top = $top; Sel = $sel }
}

function Set-LvState($lv, $st) {
    if (-not $st -or $lv.Items.Count -eq 0) { return }
    $topItem = $null
    foreach ($it in $lv.Items) {
        $k = ([string]$it.Tag + '|' + [string]$it.Text)
        if ($st.Top -and $k -eq $st.Top) { $topItem = $it }
        if ($st.Sel.Count -gt 0 -and ($st.Sel -contains $k)) { $it.Selected = $true }
    }
    if ($topItem) { $lv.TopItem = $topItem }
}

# Daftar dibangun ulang tiap ada data baru; posisi scroll dan pilihan dikembalikan agar tidak loncat ke atas
function Update-Tab {
    $cur = $tabs.SelectedTab
    $key = [string]$cur.Text
    if ($script:TabVer.ContainsKey($key) -and $script:TabVer[$key] -eq $script:DataVer) { return }
    $script:TabVer[$key] = $script:DataVer
    $lvCur = Get-TabLv $cur
    $st = $null
    if ($lvCur) { $st = Get-LvState $lvCur }
    $swT = [System.Diagnostics.Stopwatch]::StartNew()
    Build-TabContent $cur
    if ($swT.ElapsedMilliseconds -gt 50) { Write-Timing ('Build-TabContent ' + $key + ' ' + $swT.ElapsedMilliseconds + ' ms') }
    if ($lvCur) { Set-LvState $lvCur $st }
}

function Build-TabContent($cur) {
    if ($cur -eq $tpAuto) {
        $lvAuto.BeginUpdate(); $lvAuto.Items.Clear()
        foreach ($a in @($script:Autoruns | Sort-Object -Property Level -Descending)) {
            $stt = 'AMAN'; $col = Get-Col 255 120 255 160
            if ($a.Level -eq 1) { $stt = 'PERLU DICEK'; $col = Get-Col 255 255 190 60 }
            if ($a.Level -eq 2) { $stt = 'TINGGI'; $col = Get-Col 255 255 80 95 }
            Add-Item $lvAuto @($a.Source, $a.Name, $a.Command, $stt, $a.Note) $null $col
        }
        $lvAuto.EndUpdate(); Sort-List $lvAuto
        return
    }
    if ($cur -eq $tpPort) {
        $lvPort.BeginUpdate(); $lvPort.Items.Clear()
        $sortedPorts = @($script:PortRows | Sort-Object -Property @{Expression={$_.Level}; Descending=$true}, @{Expression={$_.LPort}; Descending=$false})
        foreach ($r in $sortedPorts) {
            $stt = 'AMAN'; $col = Get-Col 255 120 255 160
            if ($r.Level -eq 1) { $stt = 'PERLU DICEK'; $col = Get-Col 255 255 190 60 }
            if ($r.Level -eq 2) { $stt = 'TINGGI'; $col = Get-Col 255 255 80 95 }
            Add-Item $lvPort @($stt, $r.Proto, $r.LAddr, [string]$r.LPort, [string]$r.Pid, $r.Name, $r.Owner, $r.Svc, $r.Pub, $r.Reach, $r.Note, $r.Path) $r.Pid $col
        }
        $lvPort.EndUpdate(); Sort-List $lvPort
        return
    }
    if ($cur -eq $tpApp) {
        $lvApp.BeginUpdate(); $lvApp.Items.Clear()
        foreach ($p in @($script:Procs | Where-Object { $_.Title -ne '' } | Sort-Object -Property Name)) {
            Add-Item $lvApp @($p.Name, $p.Title, [string]$p.Pid, [string]$p.MemMB, [string]$p.Cpu, (Format-Rate $p.IoBps), (Get-RiskLabel $p.Score)) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvApp.EndUpdate(); Sort-List $lvApp
    } elseif ($cur -eq $tpConn) {
        $lvConn.BeginUpdate(); $lvConn.Items.Clear()
        foreach ($r in $script:NetRows) {
            $p = $script:ByPid[$r.Pid]
            $nm = '?'; $sc = 0; $io = 0
            if ($p) { $nm = $p.Name; $sc = $p.Score; $io = $p.IoBps }
            Add-Item $lvConn @($nm, [string]$r.Pid, $r.Proto, ($r.LAddr + ':' + $r.LPort), ($r.RAddr + ':' + $r.RPort), [string]$script:RdnsCache[$r.RAddr], $r.State, $r.Kind, (Format-Rate $io), (Get-RiskLabel $sc)) $r.Pid (Get-ScoreColor $sc)
        }
        $lvConn.EndUpdate(); Sort-List $lvConn
    } elseif ($cur -eq $tpIp) {
        $lvIp.BeginUpdate(); $lvIp.Items.Clear()
        foreach ($e in $script:IpRows) {
            $tagColor = Get-Col 255 225 230 240
            if ($e.Kind -eq 'publik') { $tagColor = Get-Col 255 120 200 255 }
            Add-Item $lvIp @($e.IP, [string]$script:RdnsCache[$e.IP], $e.Kind, [string]$e.N, $e.Ports, $e.Procs, $e.States, (Format-Rate $e.Dl), (Format-Rate $e.Ul)) $e.IP $tagColor
        }
        $lvIp.EndUpdate(); Sort-List $lvIp
    } elseif ($cur -eq $tpSus) {
        $lvSus.BeginUpdate(); $lvSus.Items.Clear()
        foreach ($p in @($script:Procs | Where-Object { $_.Score -ge 2 } | Sort-Object -Property Score -Descending)) {
            Add-Item $lvSus @($p.Name, [string]$p.Pid, (Get-RiskLabel $p.Score), [string]$p.Score, (($p.Why) -join '; '), $p.Path) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvSus.EndUpdate(); Sort-List $lvSus
    } elseif ($cur -eq $tpAll) {
        $lvAll.BeginUpdate(); $lvAll.Items.Clear()
        foreach ($p in @($script:Procs | Sort-Object -Property MemMB -Descending)) {
            Add-Item $lvAll @($p.Name, [string]$p.Pid, [string]$p.PPid, $p.User, [string]$p.MemMB, [string]$p.Cpu, (Format-Rate $p.IoBps), [string]$p.Threads, [string]$p.Conns.Count, [string]$p.Listen, (Get-RiskLabel $p.Score), $p.Path) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvAll.EndUpdate(); Sort-List $lvAll
    } elseif ($cur -eq $tpNic) {
        $lvNic.BeginUpdate(); $lvNic.Items.Clear()
        foreach ($a in $script:Adapters) {
            Add-Item $lvNic @($a.Nama, $a.IP, $a.Gateway, $a.DNS, $a.MAC, $a.DHCP) $null $null
        }
        $lvNic.EndUpdate(); Sort-List $lvNic
    }
}

# ---------- Visual ----------
function Draw-Series($g, $hist, [int]$idx, $color, [int]$sx, [int]$sy, [int]$sw, [int]$sh, [double]$max) {
    $cnt = $hist.Count
    if ($cnt -lt 2) { return }
    $pts = New-Object 'System.Drawing.PointF[]' $cnt
    for ($i = 0; $i -lt $cnt; $i++) {
        $px = $sx + $i * ($sw / ($cnt - 1))
        $py = $sy + $sh - ([double]$hist[$i][$idx] / $max) * $sh
        $pts[$i] = New-Object System.Drawing.PointF -ArgumentList @([single]$px, [single]$py)
    }
    $g.DrawLines((Get-Pen 255 ([int]$color.R) ([int]$color.G) ([int]$color.B) 2), $pts)
}

function Render-Layer([int]$W, [int]$H) {
    if ($script:BgBase -and ($script:BgBase.Width -ne $W -or $script:BgBase.Height -ne $H)) { $script:BgBase.Dispose(); $script:BgBase = $null }
    if ($null -eq $script:BgBase) {
        $script:BgBase = New-Object System.Drawing.Bitmap -ArgumentList @($W, $H)
        $gb = [System.Drawing.Graphics]::FromImage($script:BgBase)
        $gb.SmoothingMode = 'AntiAlias'
        $rectB = New-Object System.Drawing.Rectangle -ArgumentList @(0, 0, $W, $H)
        $bgb = New-Object System.Drawing.Drawing2D.LinearGradientBrush -ArgumentList @($rectB, (Get-Col 255 16 20 32), (Get-Col 255 5 7 12), [single]90)
        $gb.FillRectangle($bgb, $rectB); $bgb.Dispose()
        $gp = Get-Pen 22 90 140 220 1
        for ($gx = 0; $gx -lt $W; $gx += 40) { $gb.DrawLine($gp, $gx, 0, $gx, $H) }
        for ($gy = 0; $gy -lt $H; $gy += 40) { $gb.DrawLine($gp, 0, $gy, $W, $gy) }
        $gb.Dispose()
    }
    if ($script:Layer) { $script:Layer.Dispose() }
    $bmp = New-Object System.Drawing.Bitmap -ArgumentList @($W, $H)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.TextRenderingHint = 'ClearTypeGridFit'
    $g.DrawImageUnscaled($script:BgBase, 0, 0)

    $legend = 'Garis cyan = publik  |  ungu = lokal  |  merah = port curiga  |  partikel hijau = download  |  oranye = upload  |  bubble = risiko  |  proses lokal: ' + $script:LocalCount
    $g.DrawString((Tr $legend), $fontS, $brDim, 12, 6)

    $cLocal = Get-Brush 150 80 110 150
    $cRed   = Get-Brush 230 255 80 90
    $cAmber = Get-Brush 230 255 190 60
    foreach ($p in $script:Procs) {
        if ($p.Conns.Count -gt 0) { continue }
        $dx = [int](12 + (($p.Pid * 37) % [math]::Max(1, $W - 24)))
        $br = $cLocal
        if ($p.Score -ge 4) { $br = $cRed } elseif ($p.Score -ge 2) { $br = $cAmber }
        $g.FillEllipse($br, $dx, ($H - 16 + (($p.Pid % 3) * 3)), 5, 5)
    }

    $chipList = @()
    $cnames = @('Semua', 'Jaringan', 'Mencurigakan', 'Susun ulang')
    for ($ci = 0; $ci -lt 4; $ci++) {
        $cx = 12 + $ci * 100
        if ($script:Filter -eq $cnames[$ci]) { $cf = Get-Brush 255 0 120 150 } else { $cf = Get-Brush 255 26 32 46 }
        $g.FillRectangle($cf, $cx, 26, 92, 22)
        $g.DrawRectangle((Get-Pen 255 0 210 255 1), $cx, 26, 92, 22)
        $g.DrawString((Tr $cnames[$ci]), $fontS, $brWhite, ($cx + 10), 30)
        $chipList += New-Object PSObject -Property @{ Name = $cnames[$ci]; X = $cx; Y = 26; W = 92; H = 22 }
    }
    # Tombol zoom: -, persen saat ini (klik untuk reset), +
    $zoomPct = [int][math]::Round($script:Zoom * 100)
    $zoomChips = @(
        @('Zoom -', '-', 412, 44),
        @('Zoom reset', ('Zoom ' + $zoomPct + '%'), 460, 84),
        @('Zoom +', '+', 548, 44)
    )
    foreach ($zc in $zoomChips) {
        $g.FillRectangle((Get-Brush 255 26 32 46), $zc[2], 26, $zc[3], 22)
        $g.DrawRectangle((Get-Pen 255 0 210 255 1), $zc[2], 26, $zc[3], 22)
        $g.DrawString((Tr $zc[1]), $fontS, $brWhite, ($zc[2] + 8), 30)
        $chipList += New-Object PSObject -Property @{ Name = $zc[0]; X = $zc[2]; Y = 26; W = $zc[3]; H = 22 }
    }
    $script:Chips = $chipList

    $sx = $W - 330; $sy = 34; $sw = 318; $sh = 52
    $g.DrawRectangle((Get-Pen 60 120 160 220 1), $sx, $sy, $sw, $sh)
    $g.DrawString((Tr 'Riwayat bandwidth: DL (cyan) / UL (kuning)'), $fontS, $brDim, $sx, ($sy - 16))
    $hist = @($script:Hist)
    $hmax = 1.0
    foreach ($hv in $hist) {
        if ([double]$hv[3] -gt $hmax) { $hmax = [double]$hv[3] }
        if ([double]$hv[4] -gt $hmax) { $hmax = [double]$hv[4] }
    }
    Draw-Series $g $hist 3 (Get-Col 255 0 210 255) $sx $sy $sw $sh $hmax
    Draw-Series $g $hist 4 (Get-Col 255 255 190 60) $sx $sy $sw $sh $hmax

    $g.Dispose()
    $script:Layer = $bmp
    $script:LayerW = $W
    $script:LayerH = $H
    $script:LayerDirty = $false
}

# Animasi memuat di tengah kanvas, tampil sampai data pertama datang atau terjadi error
function Draw-CenterText($g, [string]$text, $font, $brush, [single]$cx, [single]$y) {
    $text = Tr $text
    $sz = $g.MeasureString($text, $font)
    $g.DrawString($text, $font, $brush, ($cx - $sz.Width / 2), $y)
}

function Draw-Loading($g, [int]$CW, [int]$CH) {
    $g.SmoothingMode = 'AntiAlias'
    $cx = [single]($CW * 0.5); $cy = [single]($CH * 0.5)
    $ang = [single](($script:Frame * 9) % 360)
    $g.DrawArc((Get-Pen 255 0 210 255 3), ($cx - 26), ($cy - 26), [single]52, [single]52, $ang, [single]270)
    $g.DrawArc((Get-Pen 90 0 210 255 2), ($cx - 36), ($cy - 36), [single]72, [single]72, [single](360 - $ang), [single]120)
    $dots = '.' * ((([int][math]::Floor($script:Frame / 12)) % 3) + 1)
    $msg = (Tr 'Mengumpulkan data pertama') + $dots
    $sz = $g.MeasureString($msg, $fontM)
    $g.DrawString($msg, $fontM, (Get-Brush 255 150 240 255), ($cx - $sz.Width / 2), ($cy + 44))
}

function Draw-Canvas($g, [int]$CW, [int]$CH) {
    if ($script:LayerDirty -or $script:LayerW -ne $CW -or $script:LayerH -ne $CH) {
        $swL = [System.Diagnostics.Stopwatch]::StartNew()
        Render-Layer $CW $CH
        if ($swL.ElapsedMilliseconds -gt 50) { Write-Timing ('Render-Layer ' + $swL.ElapsedMilliseconds + ' ms') }
    }
    $g.DrawImageUnscaled($script:Layer, 0, 0)
    $g.SmoothingMode = 'AntiAlias'
    $g.TranslateTransform([single]$script:PanX, [single]$script:PanY)
    $g.ScaleTransform([single]$script:Zoom, [single]$script:Zoom)

    $hx = [int]($CW * 0.86); $hy = [int]($CH * 0.5)
    if ($null -eq $script:DispDl) { $script:DispDl = [double]$script:NetDown; $script:DispUl = [double]$script:NetUp }
    $script:DispDl = $script:DispDl + ([double]$script:NetDown - $script:DispDl) * 0.22
    $script:DispUl = $script:DispUl + ([double]$script:NetUp - $script:DispUl) * 0.22
    # Energi download (0-1) mengikuti besarnya download; upload hanya kuat jika download juga besar
    $dlE = [math]::Min(1.0, [math]::Log10(1 + $script:DispDl / 1KB) / 3.0)
    $ulE = [math]::Min(1.0, [math]::Log10(1 + $script:DispUl / 1KB) / 3.0)
    $ulGate = [math]::Min(1.0, [math]::Log10(1 + $script:DispDl / 1KB) / 2.0)
    $ulEnergy = $ulE * $ulGate
    $pulse = [math]::Sin($script:Frame * (0.05 + 0.25 * $dlE)) * (2 + 6 * $dlE)
    $fr = $script:Frame
    if ($null -eq $script:ShareDl) { $script:ShareDl = 0.5 }
    if (-not $script:PenArcDl) {
        $script:PenArcDl = New-Object System.Drawing.Pen -ArgumentList @((Get-Col 255 110 255 160), [single]6)
        $script:PenArcDl.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $script:PenArcDl.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $script:PenArcUl = New-Object System.Drawing.Pen -ArgumentList @((Get-Col 255 255 190 60), [single]6)
        $script:PenArcUl.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $script:PenArcUl.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $script:PenTrack = New-Object System.Drawing.Pen -ArgumentList @((Get-Col 255 30 42 60), [single]6)
    }
    # Warna hub mengikuti arah trafik: biru = download, oranye = upload, bergantian saat dua arah sama-sama besar
    $hubUp = ($script:DispUl -gt $script:DispDl)
    $mxH = [math]::Max([double]$script:DispDl, [double]$script:DispUl); $mnH = [math]::Min([double]$script:DispDl, [double]$script:DispUl)
    if (($mxH -ge 1024) -and ($mnH -ge 0.3 * $mxH)) { $hubUp = ([math]::Sin($fr * (0.05 + 0.25 * $dlE)) -lt 0) }
    if ($hubUp) { $hR = 255; $hG = [int](170 - 70 * $ulEnergy); $hB = [int](40 - 25 * $ulEnergy) }
    else { $hR = 0; $hG = [int](200 - 90 * $dlE); $hB = 255 }
    $actE = [math]::Max($dlE, $ulEnergy)
    # Cahaya lembut berlapis
    for ($k = 7; $k -ge 1; $k--) {
        $rr = [single](40 + $k * 6 + $pulse)
        $g.FillEllipse((Get-Brush ([int](9 * (8 - $k))) $hR $hG $hB), $hx - $rr, $hy - $rr, 2 * $rr, 2 * $rr)
    }
    # Radar sweep: irisan tipis yang berputar
    $sweepA = [single](($fr * 4) % 360)
    $g.FillPie((Get-Brush 26 $hR $hG $hB), [single]($hx - 92), [single]($hy - 92), [single]184, [single]184, $sweepA, [single]40)
    $sa = $sweepA * [math]::PI / 180
    $g.DrawLine((Get-Pen 170 $hR $hG $hB 1), [single]$hx, [single]$hy, [single]($hx + [math]::Cos($sa) * 92), [single]($hy + [math]::Sin($sa) * 92))
    # Cincin denyut yang memancar keluar, lebih cepat saat trafik tinggi
    $spd = 0.01 + 0.09 * $dlE
    for ($i = 0; $i -lt 3; $i++) {
        $f = (($fr * $spd) + $i / 3.0) % 1
        $r3 = [single](42 + $f * 50)
        $g.DrawEllipse((Get-Pen ([int]((150 + 80 * $actE) * (1 - $f))) $hR $hG $hB 1), [single]($hx - $r3), [single]($hy - $r3), [single](2 * $r3), [single](2 * $r3))
    }
    # Tick yang berputar pelan di sekeliling hub
    $rot = $fr * 0.8
    for ($t = 0; $t -lt 48; $t++) {
        $a = ($t * 7.5 + $rot) * [math]::PI / 180
        $len = 64
        if ($t % 4 -eq 0) { $len = 68 }
        $g.DrawLine((Get-Pen 80 120 200 230 1), [single]($hx + [math]::Cos($a) * 62), [single]($hy + [math]::Sin($a) * 62), [single]($hx + [math]::Cos($a) * $len), [single]($hy + [math]::Sin($a) * $len))
    }
    # Paket data yang berputar di sekeliling bola: makin cepat dan makin terang saat trafik tinggi
    $pk = 8
    for ($q = 0; $q -lt $pk; $q++) {
        $pa = ($fr * (1.5 + 6 * $actE) + $q * (360 / $pk)) * [math]::PI / 180
        $pr = 74 + 4 * [math]::Sin($fr * 0.1 + $q)
        $px = $hx + [math]::Cos($pa) * $pr; $py = $hy + [math]::Sin($pa) * $pr
        $g.FillEllipse((Get-Brush ([int](90 + 150 * $actE)) $hR $hG $hB), [single]($px - 2.5), [single]($py - 2.5), 5, 5)
    }
    # Gauge download (hijau) dan upload (oranye), mengikuti proporsi trafik dan bergerak halus
    $tot = [double]$script:DispDl + [double]$script:DispUl
    $tgt = 0.5
    if ($tot -gt 0) { $tgt = [double]$script:DispDl / $tot }
    $script:ShareDl = $script:ShareDl + ($tgt - $script:ShareDl) * 0.25
    $sw = [single]([math]::Max(0.5, [math]::Min(359.5, $script:ShareDl * 360)))
    $g.DrawEllipse($script:PenTrack, [single]($hx - 50), [single]($hy - 50), [single]100, [single]100)
    $g.DrawEllipse($script:PenTrack, [single]($hx - 58), [single]($hy - 58), [single]116, [single]116)
    $gaDl = [int]([math]::Floor(130 * $dlE / 10) * 10)
    if ($gaDl -gt 0) { $g.DrawArc((Get-Pen $gaDl 110 255 160 12), [single]($hx - 50), [single]($hy - 50), [single]100, [single]100, [single]-90, $sw) }
    $gaUl = [int]([math]::Floor(130 * $ulEnergy / 10) * 10)
    if ($gaUl -gt 0) { $g.DrawArc((Get-Pen $gaUl 255 190 60 12), [single]($hx - 58), [single]($hy - 58), [single]116, [single]116, [single]-90, [single]([math]::Max(0.5, 360 - $sw))) }
    $g.DrawArc($script:PenArcDl, [single]($hx - 50), [single]($hy - 50), [single]100, [single]100, [single]-90, $sw)
    $g.DrawArc($script:PenArcUl, [single]($hx - 58), [single]($hy - 58), [single]116, [single]116, [single]-90, [single]([math]::Max(0.5, 360 - $sw)))
    $g.FillEllipse((Get-Brush 255 14 50 80), $hx - 43, $hy - 43, 86, 86)
    $g.DrawEllipse((Get-Pen 255 0 210 255 2), $hx - 43, $hy - 43, 86, 86)
    $netAct = Get-Activity $script:NetDown $script:NetUp
    $ispTxt = 'Looking up ISP...'
    if ($script:MyPub) {
        $ispTxt = [string]$script:MyPub.Isp -replace '^PT\.?\s+', '' -replace '\s+Tbk\.?$', ''
        if ($ispTxt.Length -gt 44) { $ispTxt = $ispTxt.Substring(0, 43) + '...' }
    } elseif ($script:MyPubOnline -eq $false) { $ispTxt = 'requires internet' }
    Draw-CenterText $g 'INTERNET' $fontM (Get-Brush 255 150 240 255) $hx ($hy - 30)
    $ispSz = $g.MeasureString($ispTxt, $fontIsp)
    $ispX = [single]($hx - $ispSz.Width / 2)
    $ispY = [single]($hy + 66)
    $g.FillRectangle((Get-Brush 215 4 10 18), [single]($ispX - 3), $ispY, [single]($ispSz.Width + 6), [single]($ispSz.Height - 2))
    $g.DrawString($ispTxt, $fontIsp, (Get-Brush 255 255 80 80), $ispX, $ispY)
    Draw-CenterText $g $netAct $fontS (Get-ActBrush $netAct) $hx ($hy - 16)
    Draw-CenterText $g ('DL ' + (Format-Rate $script:NetDown)) $fontS (Get-Brush 255 150 240 255) $hx ($hy - 2)
    Draw-CenterText $g ('UL ' + (Format-Rate $script:NetUp)) $fontS (Get-Brush 255 150 240 255) $hx ($hy + 12)

    $nodes = @($script:Nodes)
    $lblQueue = New-Object System.Collections.ArrayList
    $n = $nodes.Count
    $cols = 2
    if ($n -gt 6) { $cols = 3 }
    $rowsN = [math]::Max(1, [math]::Ceiling($n / $cols))
    $top = 96; $bottom = $CH - 36

    # Node yang baru aktif maju ke depan dan ditahan; mundur hanya setelah 2 menit tanpa aktivitas
    $nowS2 = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    # Node hanya bergerak saat jaringan sedang ada trafik; kalau tidak, posisi dipertahankan
    $netBusy = (([double]$script:DispDl + [double]$script:DispUl) -gt 512)
    $lerpK = 0.0
    if ($netBusy) { $lerpK = 0.03 }
    $graceS = 120
    $order = @($nodes | Sort-Object -Property `
        @{Expression={ $st = $script:ActState[$_.Pid]; if ($st -and (($nowS2 - [long]$st.LastAct) -lt $graceS)) { 1 } else { 0 } }; Descending=$true}, `
        @{Expression={ $st = $script:ActState[$_.Pid]; if (-not $st) { 0.0 } elseif (($nowS2 - [long]$st.LastAct) -lt $graceS) { [double]$st.ActStart } else { [double]$st.LastAct } }; Descending=$true})
    $rankOf = @{}
    for ($j = 0; $j -lt $order.Count; $j++) { $rankOf[[int]$order[$j].Pid] = $j }
    # Tiap kolom berisi beberapa node; kolom makin jauh dari bola untuk node yang makin idle
    $rowsPer = [math]::Max(1, [math]::Min(3, [math]::Floor(($bottom - $top) / 110)))
    $colsN = [math]::Max(1, [math]::Ceiling($n / $rowsPer))
    # Jarak antarkolom tetap cukup lebar supaya label tidak saling menimpa; kanvas bisa digeser jika melebar
    $colStep = 150
    # Node aktif dihitung dulu: mereka disusun melingkar di sekitar bola internet
    $activeN = 0
    foreach ($nd in $nodes) {
        $st = $script:ActState[$nd.Pid]
        if ($st -and (($nowS2 - [long]$st.LastAct) -lt $graceS)) { $activeN++ }
    }
    # Tinggi lingkaran menyesuaikan ruang kanvas yang tersedia
    $rv = [math]::Min(($hy - $top - 30), ($bottom - $hy - 30))
    $ringRy = [math]::Max(120.0, [math]::Min(200.0, $rv + 90))
    # Posisi bintang tetap: node aktif menempati slot sejak mulai aktif dan ditahan selama ada aktivitas
    if (-not $script:StarSlot) { $script:StarSlot = @{} }
    $activeIds = @{}
    foreach ($nd in $order) {
        $stB = $script:ActState[$nd.Pid]
        if ($stB -and (($nowS2 - [long]$stB.LastAct) -lt $graceS)) { $activeIds[[int]$nd.Pid] = $true }
    }
    foreach ($k in @($script:StarSlot.Keys)) { if (-not $activeIds.ContainsKey([int]$k)) { [void]$script:StarSlot.Remove($k) } }
    $usedStar = @{}
    foreach ($k in @($script:StarSlot.Keys)) { $usedStar[[int]$script:StarSlot[$k]] = $true }
    # Node aktif yang paling lama aktif dapat slot paling depan (dekat bola); yang baru masuk mengisi slot berikutnya
    $activeOrd = @($order | Where-Object { $activeIds.ContainsKey([int]$_.Pid) } | Sort-Object -Property @{Expression={ [double]$script:ActState[$_.Pid].ActStart }; Descending=$false})
    foreach ($nd in $activeOrd) {
        $pidS = [int]$nd.Pid
        if ($activeIds.ContainsKey($pidS) -and -not $script:StarSlot.ContainsKey($pidS)) {
            $f = 0
            while ($usedStar.ContainsKey($f)) { $f++ }
            $script:StarSlot[$pidS] = $f
            $usedStar[$f] = $true
        }
    }
    # Slot idle: kisi dipadatkan ulang hanya saat ada node yang masuk/keluar status idle (bukan tiap detik),
    # sehingga node idle diam di posisinya dan tidak tersebar jauh karena slot kosong yang tertinggal
    $idleList = @()
    foreach ($nd in $order) {
        $stA = $script:ActState[$nd.Pid]
        $isAct = ($stA -and (($nowS2 - [long]$stA.LastAct) -lt $graceS))
        if (-not $isAct) { $idleList += [int]$nd.Pid }
    }
    $idleKey = ($idleList -join ',')
    if ($idleKey -ne [string]$script:IdleKey) {
        $script:IdleKey = $idleKey
        $script:IdleSlot = @{}
        for ($q = 0; $q -lt $idleList.Count; $q++) { $script:IdleSlot[$idleList[$q]] = $q }
    }
    for ($i = 0; $i -lt $n; $i++) {
        $nd = $nodes[$i]
        $rk = [int]$rankOf[[int]$nd.Pid]
        $isNew = $false
        if (-not $script:Pos.ContainsKey($nd.Pid)) {
            $script:Pos[$nd.Pid] = New-Object PSObject -Property @{ X = 0.0; Y = 0.0; Ph = (Get-Random -Maximum 1.0); Manual = $false; Slot = $null }
            $isNew = $true
        }
        $ps = $script:Pos[$nd.Pid]
        $flP = $script:Flow[$nd.Pid]
        $totP = 0.0
        if ($flP) { $totP = [double]$flP[0] + [double]$flP[1] }
        # Node aktif melingkar: rank 0 di atas, berikutnya berputar ke kiri; node idle di kisi sebelah kiri
        # Pola posisi dari pengaturan pengguna: selisih (x, y) dari pusat bola
        $offAX = @(-23, -60, -37, -68, -102, -89)
        $offAY = @(-52, -10, 38, -55, -13, 35)
        $offIX = @(-193, -190, -152, -234, -278, -236, -150, -283)
        $offIY = @(-58, 26, -58, 26, -58, -58, 26, 26)
        if ($script:StarSlot.ContainsKey([int]$nd.Pid)) {
            $sI = [int]$script:StarSlot[[int]$nd.Pid]
            if ($sI -lt 6) { $tx = $hx + $offAX[$sI] * 2.6 - 110; $ty = $hy + $offAY[$sI] * 1.3 }
            else { $tx = $hx - 110 - 110 * 2.6 - ($sI - 6) * 80; $ty = $hy }
            $ty = [math]::Max($top + 30, [math]::Min($bottom - 30, $ty))
        } else {
            $iI = [int]$script:IdleSlot[[int]$nd.Pid]
            if ($iI -lt 8) { $tx = $hx + $offIX[$iI] * 2.8; $ty = $hy + $offIY[$iI] }
            else {
                $j = $iI - 8
                $rowDy = -58
                if (($j % 2) -eq 1) { $rowDy = 26 }
                $tx = $hx - 320 * 2.8 - [math]::Floor($j / 2) * 110
                $ty = $hy + $rowDy
            }
            $ty = [math]::Max($top + 30, [math]::Min($bottom - 30, $ty))
        }
        $tx = [double]$tx; $ty = [double]$ty
        if ($isNew) { $ps.X = $tx; $ps.Y = $ty }
        # Node hanya berpindah jika urutannya berubah (misalnya ada aplikasi baru atau yang lebih aktif)
        if (-not $ps.Manual) {
            $ps.X = $ps.X + ($tx - $ps.X) * 0.05
            $ps.Y = $ps.Y + ($ty - $ps.Y) * 0.05
        }
        $eP = [math]::Min(1.0, [math]::Log10(1 + $totP / 1KB) / 3.0)
        if ($totP -ge 256) { $ps.Ph = $ps.Ph + 0.002 + 0.01 * $eP }

        $x = [int]$ps.X; $y = [int]$ps.Y
        $c = Get-ScoreColor $nd.Score
        $cr = [int]$c.R; $cg = [int]$c.G; $cb = [int]$c.B
        $rad = Get-Rad $nd.MemMB
        $isSel = ($script:Selected -eq $nd.Pid)
        $isHov = ($script:HoverPid -eq $nd.Pid)
        $nconn = $nd.Conns.Count
        $tc = Get-ToneColor $script:Tone[$nd.Pid]
        $tr = [int]$tc.R; $tgn = [int]$tc.G; $tb = [int]$tc.B
        $fl = $script:Flow[$nd.Pid]
        $dlN = 0.0; $ulN = 0.0
        if ($fl) { $dlN = [double]$fl[0]; $ulN = [double]$fl[1] }
        $totN = $dlN + $ulN

        if ($nconn -gt 0) {
            $lw = [int][math]::Min(3, 1 + [math]::Floor($nconn * 0.4))
            $dxh = [double]($x - $hx); $dyh = [double]($y - $hy)
            $dh = [math]::Sqrt($dxh * $dxh + $dyh * $dyh)
            if ($dh -lt 1) { $dh = 1 }
            $exh = $hx + $dxh / $dh * 46; $eyh = $hy + $dyh / $dh * 46
            $g.DrawLine((Get-Pen 120 $tr $tgn $tb $lw), [single]$x, [single]$y, [single]$exh, [single]$eyh)
            if ($script:EstOk) {
                $cnt = [math]::Min(8, 1 + [int][math]::Floor([math]::Log10(1 + $totN / 1KB) * 2))
                if ($totN -lt 256) { $cnt = 0 }
                $nDown = 0
                if ($totN -gt 0) { $nDown = [int][math]::Round($cnt * $dlN / $totN) }
                for ($k = 0; $k -lt $cnt; $k++) {
                    $t = ($ps.Ph + $k / $cnt) % 1
                    if ($k -lt $nDown) {
                        $px = $hx + ($x - $hx) * $t; $py = $hy + ($y - $hy) * $t
                        $pbr = Get-Brush 255 120 255 160
                        $pcr = 120; $pcg = 255; $pcb = 160
                    } else {
                        $px = $x + ($hx - $x) * $t; $py = $y + ($hy - $y) * $t
                        $pbr = Get-Brush 255 255 190 60
                        $pcr = 255; $pcg = 190; $pcb = 60
                    }
                    $g.FillEllipse((Get-Brush 70 $pcr $pcg $pcb), $px - 7, $py - 7, 14, 14)
                    $g.FillEllipse($pbr, $px - 3, $py - 3, 6, 6)
                }
            } else {
                $cntOld = [math]::Min(6, 1 + [int][math]::Floor([math]::Log10(1 + $nd.IoBps / 1KB) * 2))
                if ($totP -lt 256) { $cntOld = 0 }
                for ($k = 0; $k -lt $cntOld; $k++) {
                    $t = ($ps.Ph + $k / $cntOld) % 1
                    if ($k % 2 -eq 1) { $t = 1 - $t; $pbr = Get-Brush 255 150 240 255; $pcr = 150; $pcg = 240; $pcb = 255 } else { $pbr = Get-Brush 255 $tr $tgn $tb; $pcr = $tr; $pcg = $tgn; $pcb = $tb }
                    $px = $x + ($hx - $x) * $t
                    $py = $y + ($hy - $y) * $t
                    $g.FillEllipse((Get-Brush 70 $pcr $pcg $pcb), $px - 7, $py - 7, 14, 14)
                    $g.FillEllipse($pbr, $px - 3, $py - 3, 6, 6)
                }
            }
        }

        if ($nd.WbSession -and $nconn -eq 0) { $g.DrawLine((Get-Pen 110 0 210 255 1), [single]$x, [single]$y, [single]$hx, [single]$hy) }
        $gAlpha = 70
        if ($isHov -or $isSel) { $gAlpha = 140 }
        $gr = $rad + 8
        # Node aktif berdenyut; cepat dan kuat mengikuti kecepatan download node itu
        # Warna denyut node aktif: oranye neon, supaya beda dengan warna risiko node biasa
        $pulseA = 0.0; $dlEn = 0.0; $glR = $cr; $glG = $cg; $glB = $cb
        if ($script:StarSlot.ContainsKey([int]$nd.Pid)) {
            $dlEn = [math]::Min(1.0, [math]::Log10(1 + $dlN / 1KB) / 3.0)
            $pulseA = [math]::Abs([math]::Sin($script:Frame * (0.06 + 0.22 * $dlEn)))
            $gr = $rad + 8 + $pulseA * (3 + 10 * $dlEn)
            $gAlpha = [int](90 + 120 * $pulseA)
            # Upload dominan = oranye, download dominan = biru; makin cepat, warna makin gelap
            $ulEn = [math]::Min(1.0, [math]::Log10(1 + $ulN / 1KB) / 3.0)
            # Dua arah (keduanya cukup besar): warna bergantian biru dan oranye tiap denyut
            $mxN = [math]::Max($dlN, $ulN); $mnN = [math]::Min($dlN, $ulN)
            $bidi = (($mxN -ge 1024) -and ($mnN -ge 0.3 * $mxN))
            $flipS = [math]::Sin($script:Frame * (0.06 + 0.22 * $dlEn))
            $useOrange = ($ulN -gt $dlN)
            if ($bidi) { $useOrange = ($flipS -lt 0) }
            if ($useOrange) {
                $glR = 255; $glG = [int](150 - 80 * $ulEn); $glB = [int](30 - 25 * $ulEn)
                $rimR = 255; $rimG = [int](200 - 90 * $ulEn); $rimB = [int](140 - 100 * $ulEn)
            } else {
                $glR = [int](40 - 40 * $dlEn); $glG = [int](170 - 120 * $dlEn); $glB = [int](255 - 95 * $dlEn)
                $rimR = [int](150 - 110 * $dlEn); $rimG = [int](230 - 150 * $dlEn); $rimB = [int](255 - 50 * $dlEn)
            }
        }
        $g.FillEllipse((Get-Brush $gAlpha $glR $glG $glB), $x - $gr, $y - $gr, $gr * 2, $gr * 2)
        if ($script:StarSlot.ContainsKey([int]$nd.Pid)) {
            # Efek neon: lapisan cahaya luar + garis tepi terang yang ikut berdenyut
            $g.FillEllipse((Get-Brush ([int](40 + 70 * $pulseA)) $glR $glG $glB), $x - $gr - 6, $y - $gr - 6, ($gr + 6) * 2, ($gr + 6) * 2)
            $g.DrawEllipse((Get-Pen ([int](180 + 75 * $pulseA)) $rimR $rimG $rimB 2), $x - $gr, $y - $gr, $gr * 2, $gr * 2)
        }
        if ($pulseA -gt 0.05) {
            # Cincin yang memancar keluar saat denyut
            $rr = $rad + 12 + 16 * $pulseA * (0.3 + $dlEn)
            $ra = [int](30 + 120 * (1 - $pulseA) * (0.3 + $dlEn))
            if ($ra -gt 255) { $ra = 255 }
            $g.DrawEllipse((Get-Pen $ra $glR $glG $glB 2), $x - $rr, $y - $rr, $rr * 2, $rr * 2)
        }

        if ($nd.Score -ge 2) {
            $ringR = $rad + 6
            if ($totP -ge 256) { $ringR = $rad + 6 + [math]::Abs([math]::Sin($script:Frame * 0.1)) * 6 }
            $g.DrawEllipse((Get-Pen 200 $cr $cg $cb 2), $x - $ringR, $y - $ringR, $ringR * 2, $ringR * 2)
        }

        $g.FillEllipse((Get-Brush 235 ([int]($cr / 4)) ([int]($cg / 4)) ([int]($cb / 4))), $x - $rad, $y - $rad, $rad * 2, $rad * 2)
        $g.DrawEllipse((Get-Pen 255 $cr $cg $cb 2), $x - $rad, $y - $rad, $rad * 2, $rad * 2)

        if ($isSel) {
            $sr = $rad + 3
            $g.DrawEllipse((Get-Pen 255 255 255 255 2), $x - $sr, $y - $sr, $sr * 2, $sr * 2)
        }

        $nm = ([string]$nd.Name) -replace '\.exe$', ''
        [void]$lblQueue.Add(@([string]$nconn, $fontM, $brWhite, [single]$x, [single]($y - 9), $false, $true))
        $wantLbl = $script:StarSlot.ContainsKey([int]$nd.Pid)
        [void]$lblQueue.Add(@([string]$nm, $fontS, $brWhite, [single]$x, [single]($y + $rad + 3), $true, $true))
        $rl = ''
        if ($nd.Score -ge 2) { $rl = '  ' + (Get-RiskLabel $nd.Score) }
        $stName = 'KONEKSI'
        $stBrush = Get-ActBrush 'KONEKSI'
        if ($script:EstOk) {
            $stName = Get-Activity $dlN $ulN
            $stBrush = Get-ActBrush $stName
        }
        if ($nd.WbSession -and $nconn -eq 0) { $stName = 'SESI WINBOX'; $stBrush = Get-Brush 255 0 210 255 }
        $stLbl = $stName + $rl
        if ($nd.LanTcp -gt 0 -or $nd.LanUdp -gt 0) { $stLbl = $stLbl + '  LAN' }
        [void]$lblQueue.Add(@([string]$stLbl, $fontS, $stBrush, [single]$x, [single]($y + $rad + 15), $true, $true))
        if ($script:EstOk) {
            $rateLbl = 'DL ' + (Format-Rate $dlN) + '  UL ' + (Format-Rate $ulN)
            if ($wantLbl) { [void]$lblQueue.Add(@([string]$rateLbl, $fontS, $brDim, [single]$x, [single]($y + $rad + 27), $true, $true)) }
        }
    }
    # Label digambar paling akhir, di atas garis dan bubble, dengan latar agar tetap terbaca
    foreach ($lq in $lblQueue) {
        $tsz = $g.MeasureString((Tr ([string]$lq[0])), $lq[1])
        $lx = [single]$lq[3]
        if ($lq[6]) { $lx = [single]($lq[3] - $tsz.Width / 2) }
        if ($lq[5]) {
            $g.FillRectangle((Get-Brush 190 10 13 20), ($lx - 3), ([single]$lq[4] - 1), [single]($tsz.Width + 4), [single]($tsz.Height - 2))
        }
        $g.DrawString((Tr ([string]$lq[0])), $lq[1], $lq[2], $lx, [single]$lq[4])
    }
    $shown = @{}
    foreach ($nd in $nodes) { $shown[$nd.Pid] = $true }
    foreach ($k2 in @($script:Pos.Keys)) {
        if (-not $shown.ContainsKey($k2)) { [void]$script:Pos.Remove($k2) }
    }

    if ($script:HoverPid -ge 0 -and $script:ByPid.ContainsKey($script:HoverPid)) {
        $hp2 = $script:ByPid[$script:HoverPid]
        $ps2 = [string]$hp2.Path
        if ($ps2.Length -gt 70) { $ps2 = '...' + $ps2.Substring($ps2.Length - 67) }
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add([string]$hp2.Name + '  (PID ' + $hp2.Pid + ')  ' + $hp2.User)
        [void]$lines.Add('CPU ' + $hp2.Cpu + '%  |  RAM ' + $hp2.MemMB + ' MB  |  I/O ' + (Format-Rate $hp2.IoBps))
        [void]$lines.Add('Thread ' + $hp2.Threads + '  |  Handle ' + $hp2.Handles + '  |  Listen ' + $hp2.Listen + '  |  Koneksi ' + $hp2.Conns.Count)
        [void]$lines.Add('Path: ' + $ps2)
        $shownC = 0
        foreach ($cc in $hp2.Conns) {
            if ($shownC -ge 2) { break }
            [void]$lines.Add('-> ' + $cc.RAddr + ':' + $cc.RPort + '  ' + $cc.Kind + '  ' + [string]$script:RdnsCache[$cc.RAddr])
            $shownC++
        }
        if ($hp2.Score -gt 0) { [void]$lines.Add('Risiko ' + (Get-RiskLabel $hp2.Score) + ': ' + (($hp2.Why) -join ', ')) } else { [void]$lines.Add('Risiko: AMAN') }
        $tw = 500; $th = 16 * $lines.Count + 12
        $tx2 = [int]((Get-WX $script:Mouse.X) + 16 / $script:Zoom); $ty2 = [int]((Get-WY $script:Mouse.Y) + 16 / $script:Zoom)
        if ($tx2 + $tw -gt $CW) { $tx2 = $CW - $tw - 8 }
        if ($ty2 + $th -gt $CH) { $ty2 = $CH - $th - 8 }
        $g.FillRectangle((Get-Brush 240 12 14 22), $tx2, $ty2, $tw, $th)
        $sc = Get-ScoreColor $hp2.Score
        $g.DrawRectangle((Get-Pen 255 ([int]$sc.R) ([int]$sc.G) ([int]$sc.B) 1), $tx2, $ty2, $tw, $th)
        for ($li = 0; $li -lt $lines.Count; $li++) {
            $g.DrawString((Tr ([string]$lines[$li])), $fontS, $brWhite, ($tx2 + 8), ($ty2 + 6 + $li * 16))
        }
    }
    $g.ResetTransform()
    if (-not $script:Loaded -and -not $script:LastErr) { Draw-Loading $g $CW $CH }
}

# ---------- Bilah atas: gradien, kapsul status, dan tata letak ----------
function Fill-Round($g, $rect, [int]$radius, $brush, $pen) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $radius * 2
    $p.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $p.AddArc(($rect.Right - $d), $rect.Y, $d, $d, 270, 90)
    $p.AddArc(($rect.Right - $d), ($rect.Bottom - $d), $d, $d, 0, 90)
    $p.AddArc($rect.X, ($rect.Bottom - $d), $d, $d, 90, 90)
    $p.CloseFigure()
    $g.FillPath($brush, $p)
    if ($pen) { $g.DrawPath($pen, $p) }
    $p.Dispose()
}

function Draw-Top($g, [int]$W, [int]$H) {
    $g.SmoothingMode = 'AntiAlias'
    $bgRect = New-Object System.Drawing.Rectangle -ArgumentList @(0, 0, $W, $H)
    $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush -ArgumentList @($bgRect, (Get-Col 255 28 34 52), (Get-Col 255 10 13 22), [single]90)
    $g.FillRectangle($bg, $bgRect)
    $bg.Dispose()
    $g.DrawLine((Get-Pen 255 0 210 255 2), 0, ($H - 1), $W, ($H - 1))
    $g.DrawLine((Get-Pen 60 0 210 255 1), 0, 47, $W, 47)
    # Kapsul status digambar di sini bersama teksnya, sehingga kotak dan isi selalu sejajar
    # Lebar tiap kapsul dikunci ke ukuran terbesar yang pernah tampil, supaya kapsul lain tidak ikut bergeser
    if (-not $script:PillW) { $script:PillW = @{} }
    $px = 16
    foreach ($k in @('proc', 'net', 'rate', 'susp', 'upd')) {
        $c = $script:PillLbl[$k]
        if (-not $c) { continue }
        $txt = [string]$c.Text
        $sz = $g.MeasureString($txt, $c.Font)
        $tw = [int][math]::Ceiling($sz.Width)
        if (-not $script:PillW.ContainsKey($k) -or $tw -gt [int]$script:PillW[$k]) { $script:PillW[$k] = $tw }
        $pw = [int]$script:PillW[$k] + 40
        $pr = New-Object System.Drawing.Rectangle -ArgumentList @([int]$px, 55, [int]$pw, 34)
        $fc = $c.ForeColor
        Fill-Round $g $pr 10 (Get-Brush 235 24 32 48) (Get-Pen 200 ([int]$fc.R) ([int]$fc.G) ([int]$fc.B) 1)
        # Titik kecil di kiri tiap kapsul; untuk download/upload warnanya mengikuti status aktivitas
        $cy = $pr.Y + [single]($pr.Height / 2)
        $dotBr = Get-Brush 255 ([int]$fc.R) ([int]$fc.G) ([int]$fc.B)
        if ($k -eq 'rate') { $dotBr = Get-ActBrush $script:NetAct }
        $g.FillEllipse($dotBr, ([single]($px + 10)), ($cy - 4), [single]8, [single]8)
        $ty = $pr.Y + ($pr.Height - $sz.Height) / 2
        $g.DrawString($txt, $c.Font, (Get-Brush 255 ([int]$fc.R) ([int]$fc.G) ([int]$fc.B)), [single]($px + 26), [single]$ty)
        $px = $px + $pw + 10
    }
}

function Layout-Top {
    if (-not $pnlTop) { return }
    $W = $pnlTop.Width
    # Baris 1 (tinggi 48 px, pusat y = 24): judul, pilihan bahasa, dan tombol sejajar di tengah
    $mid = 24
    $lblTitle.Location = New-Object System.Drawing.Point 16, ($mid - [int]($lblTitle.Height / 2))
    $btnExport.Size  = New-Object System.Drawing.Size 90, 28
    $btnRefresh.Size = New-Object System.Drawing.Size 90, 28
    $btnExport.Location  = New-Object System.Drawing.Point ($W - 106), ($mid - 14)
    $btnRefresh.Location = New-Object System.Drawing.Point ($W - 204), ($mid - 14)
    if ($cmbLang) {
        $cmbLang.Size = New-Object System.Drawing.Size 170, 28
        $cmbLang.Location = New-Object System.Drawing.Point ($W - 204 - 12 - 170), ($mid - 14)
    }
}

# Status aktivitas dari kecepatan download dan upload (B/s)
function Get-Activity($dl, $ul) {
    $dv = [double]$dl; $uv = [double]$ul
    if (($dv + $uv) -lt 256) { return 'IDLE' }
    if ($dv -gt (3 * $uv)) { return 'DOWNLOAD' }
    if ($uv -gt (3 * $dv)) { return 'UPLOAD' }
    return 'BIDIRECTIONAL'
}

function Get-ActBrush($name) {
    if ($name -eq 'DOWNLOAD') { return (Get-Brush 255 120 255 160) }
    if ($name -eq 'UPLOAD')   { return (Get-Brush 255 255 190 60) }
    if ($name -eq 'BIDIRECTIONAL') { return (Get-Brush 255 0 210 255) }
    return (Get-Brush 255 150 160 180)
}

# Konversi koordinat layar ke koordinat dunia (bubble) sesuai zoom dan geser
function Get-WX($x) { return ([double]$x - $script:PanX) / $script:Zoom }
function Get-WY($y) { return ([double]$y - $script:PanY) / $script:Zoom }

# Ubah zoom dengan titik pusat (sx, sy) tetap di tempatnya
function Set-ZoomAt([double]$z, [double]$sx, [double]$sy) {
    $z = [math]::Max(0.4, [math]::Min(3.0, $z))
    $ratio = $z / $script:Zoom
    $script:PanX = $sx - ($sx - $script:PanX) * $ratio
    $script:PanY = $sy - ($sy - $script:PanY) * $ratio
    $script:Zoom = $z
    $script:LayerDirty = $true
    $canvas.Invalidate()
}

function Do-Zoom([string]$name) {
    $cx = $canvas.Width / 2.0
    $cy = $canvas.Height / 2.0
    if ($name -eq 'Zoom +') { Set-ZoomAt ($script:Zoom * 1.2) $cx $cy; return }
    if ($name -eq 'Zoom -') { Set-ZoomAt ($script:Zoom / 1.2) $cx $cy; return }
    if ($name -eq 'Zoom reset') {
        $script:Zoom = 1.0; $script:PanX = 0.0; $script:PanY = 0.0
        $script:LayerDirty = $true
        $canvas.Invalidate()
    }
}

function Find-Hit($mx, $my) {
    $mx = Get-WX $mx
    $my = Get-WY $my
    foreach ($nd in $script:Nodes) {
        if (-not $script:Pos.ContainsKey($nd.Pid)) { continue }
        $ps = $script:Pos[$nd.Pid]
        $rad = Get-Rad $nd.MemMB
        $dx = $mx - $ps.X
        $dy = $my - $ps.Y
        if ([math]::Sqrt($dx * $dx + $dy * $dy) -le ($rad + 4)) { return [int]$nd.Pid }
    }
    return -1
}

function Find-Chip($mx, $my) {
    foreach ($chip in $script:Chips) {
        if (($mx -ge $chip.X) -and ($mx -le ($chip.X + $chip.W)) -and ($my -ge $chip.Y) -and ($my -le ($chip.Y + $chip.H))) {
            return [string]$chip.Name
        }
    }
    return $null
}

function Set-DoubleBuffer($ctrl) {
    $prop = $ctrl.GetType().GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'Instance,NonPublic')
    if ($prop) { $prop.SetValue($ctrl, $true, $null) }
}

Add-Type -ReferencedAssemblies 'System.Windows.Forms' -TypeDefinition @'
using System;
using System.Collections;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Windows.Forms;
public class LvSorter : IComparer {
    public int Column = 0;
    public bool Desc = false;
    public int Compare(object a, object b) {
        string x = ((ListViewItem)a).SubItems[Column].Text;
        string y = ((ListViewItem)b).SubItems[Column].Text;
        double dx, dy;
        int c;
        if (TryNum(x, out dx) && TryNum(y, out dy)) c = dx.CompareTo(dy);
        else c = string.Compare(x, y, StringComparison.CurrentCultureIgnoreCase);
        return Desc ? -c : c;
    }
    static bool TryNum(string s, out double v) {
        v = 0;
        if (string.IsNullOrEmpty(s)) return false;
        Match m = Regex.Match(s, @"^\s*(-?\d[\d.,]*)\s*(B|KB|MB|GB|TB)?(/s)?\s*$");
        if (!m.Success) return false;
        double n;
        if (!double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.CurrentCulture, out n)) return false;
        double mul = 1;
        switch (m.Groups[2].Value) {
            case "KB": mul = 1024; break;
            case "MB": mul = 1048576; break;
            case "GB": mul = 1073741824; break;
            case "TB": mul = 1099511627776; break;
        }
        v = n * mul;
        return true;
    }
}
'@

# Panah urutan di judul kolom: (naik) atau (turun)
function Set-SortArrows($lv) {
    $sorter = $lv.ListViewItemSorter
    for ($i = 0; $i -lt $lv.Columns.Count; $i++) {
        $baseText = Tr ([string]$lv.Columns[$i].Tag)
        $t = $baseText
        if ($sorter -and $sorter.Column -eq $i) { if ($sorter.Desc) { $t = $baseText + ' (turun)' } else { $t = $baseText + ' (naik)' } }
        $lv.Columns[$i].Text = $t
    }
}

function Sort-List($lv) { if ($lv.ListViewItemSorter) { $lv.Sort() } }

function New-LV($cols, $widths) {
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'
    $lv.FullRowSelect = $true
    $lv.GridLines = $true
    $lv.Dock = 'Fill'
    $lv.BorderStyle = 'None'
    $lv.BackColor = Get-Col 255 22 25 34
    $lv.ForeColor = Get-Col 255 225 230 240
    for ($i = 0; $i -lt $cols.Count; $i++) { [void]$lv.Columns.Add([string]$cols[$i], [int]$widths[$i]); $lv.Columns[$i].Tag = [string]$cols[$i] }
    $lv.ContextMenuStrip = $ctx
    $lv.Add_ColumnClick({ param($s, $e)
        $sorter = $s.ListViewItemSorter
        if ($sorter -and $sorter.Column -eq $e.Column) { $sorter.Desc = -not $sorter.Desc }
        else { $sorter = New-Object LvSorter; $sorter.Column = [int]$e.Column; $s.ListViewItemSorter = $sorter }
        $s.Sort()
        Set-SortArrows $s
    })
    # Double klik baris: salin seluruh isi baris (dipisah tab, bisa langsung ditempel ke Excel)
    $lv.Add_DoubleClick({ param($s, $e)
        $pt = $s.PointToClient([System.Windows.Forms.Control]::MousePosition)
        $it = $s.GetItemAt($pt.X, $pt.Y)
        if (-not $it) { return }
        # Hanya kolom (sel) yang diklik yang dipakai
        $cell = $it.GetSubItemAt($pt.X, $pt.Y)
        if (-not $cell) { $cell = $it.SubItems[0] }
        $line = [string]$cell.Text
        try { [System.Windows.Forms.Clipboard]::SetText($line) } catch { }
        # Tampilkan sel sebagai kotak putih (mode salin) tepat di atas sel yang diklik
        if (-not $script:CopyBox) {
            $script:CopyBox = New-Object System.Windows.Forms.TextBox
            $script:CopyBox.ReadOnly = $true
            $script:CopyBox.BorderStyle = 'FixedSingle'
            $script:CopyBox.BackColor = [System.Drawing.Color]::White
            $script:CopyBox.ForeColor = [System.Drawing.Color]::Black
            $script:CopyBox.Font = New-Object System.Drawing.Font('Consolas', 9)
            $script:CopyBox.Add_KeyDown({ param($bx, $ke)
                if ($ke.KeyCode -eq 'Escape') { $bx.Visible = $false }
            })
            $script:CopyBox.Add_LostFocus({ $script:CopyBox.Visible = $false })
        }
        if ($script:CopyBox.Parent) { [void]$script:CopyBox.Parent.Controls.Remove($script:CopyBox) }
        [void]$s.Controls.Add($script:CopyBox)
        $cb = $cell.Bounds
        $script:CopyBox.Bounds = New-Object System.Drawing.Rectangle $cb.X, $cb.Y, $cb.Width, $cb.Height
        $script:CopyBox.Text = $line
        $script:CopyBox.Visible = $true
        $script:CopyBox.BringToFront()
        $script:CopyBox.Focus()
        $script:CopyBox.SelectAll()
    })
    # Klik kanan langsung memilih baris di bawah kursor, sehingga menu tahu proses yang dimaksud
    $lv.Add_MouseDown({ param($s, $e)
        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
            $it = $s.GetItemAt($e.X, $e.Y)
            $script:CtxPid = -1
            if ($it) {
                $s.SelectedItems.Clear()
                $it.Selected = $true
                $it.Focused = $true
                if ($it.Tag -is [int]) { $script:CtxPid = [int]$it.Tag }
            }
        }
    })
    Set-DoubleBuffer $lv
    return $lv
}

# Kotak cari di atas tabel: mengosongkan kata cari menampilkan semua baris lagi
function New-SearchBar($tp, $lv) {
    $pnl = New-Object System.Windows.Forms.Panel
    $pnl.Dock = 'Top'; $pnl.Height = 30
    $pnl.BackColor = Get-Col 255 18 20 28
    $lbl = New-Lbl 'Cari:' 8 6 50 $fontM
    $lbl.ForeColor = Get-Col 255 150 240 255
    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Location = New-Object System.Drawing.Point 60, 4
    $tb.Size = New-Object System.Drawing.Size 320, 22
    $tb.BackColor = Get-Col 255 22 25 34
    $tb.ForeColor = Get-Col 255 225 230 240
    $tb.BorderStyle = 'FixedSingle'
    $tb.Font = $fontM
    $tb.Tag = $lv
    $tb.Add_TextChanged({ param($s, $e)
        $script:SearchText[$s.Tag] = [string]$s.Text
        $script:TabVer = @{}
        Update-Tab
    })
    [void]$pnl.Controls.Add($lbl)
    [void]$pnl.Controls.Add($tb)
    [void]$tp.Controls.Add($pnl)
}

function New-Lbl($text, $x, $y, $w, $font) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text
    $l.Location = New-Object System.Drawing.Point $x, $y
    $l.Size = New-Object System.Drawing.Size $w, 22
    $l.Font = $font
    $l.ForeColor = Get-Col 255 225 230 240
    return $l
}

function New-Btn($text, $x, $y) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.FlatStyle = 'Flat'
    $b.Location = New-Object System.Drawing.Point $x, $y
    $b.Size = New-Object System.Drawing.Size 74, 28
    $b.BackColor = Get-Col 255 40 60 90
    $b.ForeColor = Get-Col 255 230 240 255
    $b.FlatAppearance.BorderColor = Get-Col 255 0 210 255
    return $b
}

# ---------- Font & kuas global ----------
$fontS    = New-Object System.Drawing.Font('Segoe UI', 7.5)
$fontM    = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
$fontT    = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
$fontIsp  = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
$fontMono = New-Object System.Drawing.Font('Consolas', 9)
$brWhite  = New-Object System.Drawing.SolidBrush (Get-Col 255 235 240 250)
$brDim    = New-Object System.Drawing.SolidBrush (Get-Col 255 140 150 170)

# ---------- Form & kontrol ----------
try {
    # Siapkan background runspace dan muat skrip pengumpul data
    $script:Rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $script:Rs.Open()
    $script:TrRs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $script:TrRs.Open()
    $ini = [System.Management.Automation.PowerShell]::Create()
    $ini.Runspace = $script:Rs
    [void]$ini.AddScript("`$global:SelfPid = $SelfPid`n" + $CollectorScript)
    [void]$ini.Invoke()
    $ini.Dispose()

    # Aktifkan log DNS-Client agar nama situs per proses bisa dibaca (perlu hak admin)
    try { & wevtutil.exe sl 'Microsoft-Windows-DNS-Client/Operational' /e:true 2>$null | Out-Null } catch { }

    # Kompilasi pemanggilan iphlpapi di runspace background
    $ini2 = [System.Management.Automation.PowerShell]::Create()
    $ini2.Runspace = $script:Rs
    [void]$ini2.AddScript('param($src) try { Add-Type -TypeDefinition $src -ErrorAction Stop; $global:EstType = $true; $global:EstOk = $true } catch { $global:EstType = $false; $global:EstOk = $false }').AddArgument($TcpCs)
    [void]$ini2.Invoke()
    $ini2.Dispose()

    $isAdmin = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $modeText = 'Admin'
    if (-not $isAdmin) { $modeText = 'Terbatas (non-admin)' }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Borneo Monitor Proses v5.14  |  by Nanda Diaz Arizona  [' + $modeText + ']'
    $form.Size = New-Object System.Drawing.Size 1240, 820
    $form.StartPosition = 'CenterScreen'
    # Jendela tetap di atas jendela lain (termasuk Windows Explorer) agar tidak tertutup
    $form.TopMost = $true
    $form.BackColor = Get-Col 255 18 20 28
    $form.ForeColor = Get-Col 255 230 235 245
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    # Ikon jendela (taskbar dan judul) sama dengan ikon exe
    try {
        $icoPath = Join-Path $AppDir 'monitor.ico'
        if (Test-Path $icoPath) {
            $form.Icon = New-Object System.Drawing.Icon -ArgumentList $icoPath
        } else {
            $form.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
        }
    } catch {}

    $ctx = New-Object System.Windows.Forms.ContextMenuStrip
    $miOpen  = $ctx.Items.Add('Buka lokasi file')
    $miPick  = $ctx.Items.Add('Tampilkan detail')
    $miCopy  = $ctx.Items.Add('Salin detail ke clipboard')
    $miKill  = $ctx.Items.Add('Hentikan proses ini')
    $miRoute = $ctx.Items.Add('Lacak rute ke server')
    $miVt    = $ctx.Items.Add('Cek hash di VirusTotal')
    $miVt.Add_Click({
        $id = Get-CtxPid
        if ($id -le 0 -or -not $script:ByPid.ContainsKey($id)) { return }
        $pth = [string]$script:ByPid[$id].Path
        if (-not $pth -or -not (Test-Path -LiteralPath $pth -PathType Leaf)) {
            [void][System.Windows.Forms.MessageBox]::Show((Tr 'File program tidak ditemukan.'), 'VirusTotal')
            return
        }
        try {
            # Hanya hash SHA-256 yang dibuka di browser; file tidak diunggah
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $fs = [System.IO.File]::OpenRead($pth)
            try { $hb = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
            $hash = ([System.BitConverter]::ToString($hb)).Replace('-', '')
            Start-Process ('https://www.virustotal.com/gui/file/' + $hash)
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show((Tr 'Gagal menghitung hash: ') + $_.Exception.Message, 'VirusTotal')
        }
    })

    $miOpen.Add_Click({
        $id = Get-CtxPid
        $p = $null
        if ($id -gt 0) { $p = $script:ByPid[$id] }
        if (-not $p) { return }
        if (-not $p.Path) {
            [void][System.Windows.Forms.MessageBox]::Show((Tr 'Path proses tidak terbaca. Coba jalankan sebagai Administrator, atau proses sudah berhenti.'), 'Info')
            return
        }
        Start-Process explorer.exe -ArgumentList ('/select,"' + $p.Path + '"')
    })
    $miPick.Add_Click({
        $id = Get-CtxPid
        if ($id -gt 0) { $script:Selected = $id; Update-Detail; $tabs.SelectedTab = $tpDetail }
    })
    $miCopy.Add_Click({
        $id = Get-CtxPid
        if ($id -gt 0 -and $script:ByPid.ContainsKey($id)) {
            [System.Windows.Forms.Clipboard]::SetText((Get-DetailText $script:ByPid[$id]))
        }
    })
    $miRoute.Add_Click({
        $id = Get-CtxPid
        if ($id -eq -2) {
            if (-not $script:MyPub -or -not $script:MyPub.IP) {
                [void][System.Windows.Forms.MessageBox]::Show($(if ($script:Lang -eq 'en') { 'Public IP is not available yet. Wait a moment or check the internet connection.' } else { 'IP publik belum tersedia. Tunggu sebentar atau cek koneksi internet.' }), 'Rute')
                return
            }
            $tabs.SelectedTab = $tpRoute
            Start-Trace ([string]$script:MyPub.IP) $(if ($script:Lang -eq 'en') { 'internet connection' } else { 'koneksi internet' })
            return
        }
        if ($id -le 0 -or -not $script:ByPid.ContainsKey($id)) { return }
        $p = $script:ByPid[$id]
        $target = $null
        foreach ($c in $p.Conns) {
            if ($c.Kind -eq 'publik') { $target = $c; break }
        }
        if (-not $target) {
            [void][System.Windows.Forms.MessageBox]::Show((Tr 'Proses ini tidak punya koneksi internet aktif.'), 'Rute')
            return
        }
        $ip = ([string]$target.RAddr).Trim('[', ']')
        $tabs.SelectedTab = $tpRoute
        Start-Trace $ip ([string]$p.Name)
    })
    $miKill.Add_Click({
        $id = Get-CtxPid
        if ($id -lt 0) { return }
        if ($id -le 4 -or $id -eq $SelfPid) {
            [void][System.Windows.Forms.MessageBox]::Show((Tr 'Proses sistem / aplikasi ini tidak boleh dihentikan dari sini.'), 'Info')
            return
        }
        $p = $script:ByPid[$id]
        if (-not $p) { return }
        $ans = [System.Windows.Forms.MessageBox]::Show((Tr ("Hentikan '" + $p.Name + "' (PID " + $id + ")?`nData yang belum disimpan bisa hilang.")), 'Konfirmasi', 'YesNo', 'Warning')
        if ($ans -eq 'Yes') {
            Stop-Process -Id $id -Force
            Start-Collect
        }
    })

    $pnlTop = New-Object System.Windows.Forms.Panel
    $pnlTop.Dock = 'Top'; $pnlTop.Height = 96
    $pnlTop.BackColor = Get-Col 255 26 30 42
    $pnlTop.Add_Paint({ param($s, $e) Draw-Top $e.Graphics $s.Width $s.Height })
    $pnlTop.Add_Resize({ Layout-Top; $pnlTop.Invalidate() })
    $cmbLang = New-Object System.Windows.Forms.ComboBox
    $cmbLang.DropDownStyle = 'DropDownList'
    $cmbLang.FlatStyle = 'Flat'
    $cmbLang.BackColor = Get-Col 255 40 60 90
    $cmbLang.ForeColor = Get-Col 255 230 235 245
    $cmbLang.Size = New-Object System.Drawing.Size 160, 26
    [void]$cmbLang.Items.Add('Bahasa Indonesia')
    [void]$cmbLang.Items.Add('English')
    $cmbLang.SelectedIndex = $(if ($script:Lang -eq 'en') { 1 } else { 0 })
    $cmbLang.Add_SelectedIndexChanged({ Set-Lang ($cmbLang.SelectedIndex -eq 1) })
    [void]$pnlTop.Controls.Add($cmbLang)

    $lblTitle = New-Lbl 'BORNEO MONITOR PROSES' 16 13 360 $fontT
    $lblTitle.AutoSize = $true
    $lblTitle.ForeColor = Get-Col 255 0 210 255
    $lblProc = New-Lbl 'Memuat data...' 0 56 120 $fontM
    $lblProc.AutoSize = $true
    $lblProc.ForeColor = Get-Col 255 235 240 250
    $lblNet = New-Lbl '' 0 56 300 $fontM
    $lblNet.AutoSize = $true
    $lblNet.ForeColor = Get-Col 255 190 150 255
    $lblRate = New-Lbl '' 0 56 240 $fontM
    $lblRate.AutoSize = $true
    $lblRate.ForeColor = Get-Col 255 120 255 160
    $lblSusp = New-Lbl '' 0 56 130 $fontM
    $lblSusp.AutoSize = $true
    $lblSusp.ForeColor = Get-Col 255 70 220 150
    $lblUpd = New-Lbl '' 0 56 120 $fontS
    $lblUpd.AutoSize = $true
    $lblUpd.ForeColor = Get-Col 255 150 160 180
    $lblNet.Text  = 'Internet: menunggu data'
    $lblRate.Text = 'DL -   UL -'
    $lblSusp.Text = 'Mencurigakan: -'
    $lblUpd.Text  = 'Update: -'
    $btnRefresh = New-Btn 'Refresh' 0 8
    $btnExport  = New-Btn 'Ekspor' 0 8
    $btnRefresh.Size = New-Object System.Drawing.Size 90, 30
    $btnExport.Size  = New-Object System.Drawing.Size 90, 30
    $btnRefresh.Add_Click({ Start-Collect })
    $btnExport.Add_Click({ Export-Report })
    $script:PillLbl = @{ proc = $lblProc; net = $lblNet; rate = $lblRate; susp = $lblSusp; upd = $lblUpd }
    # Label hanya sumber teks; kapsulnya digambar oleh Draw-Top
    foreach ($pl in @($lblProc, $lblNet, $lblRate, $lblSusp, $lblUpd)) { $pl.Visible = $false }
    Set-DoubleBuffer $pnlTop
    foreach ($c0 in @($lblTitle, $lblProc, $lblNet, $lblRate, $lblSusp, $lblUpd, $btnRefresh, $btnExport)) { [void]$pnlTop.Controls.Add($c0) }
    Layout-Top

    $canvas = New-Object System.Windows.Forms.Panel
    $canvas.Dock = 'Top'; $canvas.Height = 380
    $canvas.BackColor = Get-Col 255 16 20 32
    $canvas.ContextMenuStrip = $ctx
    Set-DoubleBuffer $canvas
    $canvas.Add_Paint({ param($s, $e) Draw-Canvas $e.Graphics $s.Width $s.Height })
    $canvas.Add_MouseMove({ param($s, $e)
        $script:Mouse = $e.Location
        if ($script:PanDrag -and $script:PanLast) {
            $script:PanX += ($e.X - $script:PanLast.X)
            $script:PanY += ($e.Y - $script:PanLast.Y)
            $script:PanLast = $e.Location
            return
        }
        if ($script:DragPid -ge 0 -and $script:Pos.ContainsKey($script:DragPid)) {
            $dp = $script:Pos[$script:DragPid]
            $dp.X = Get-WX $e.X
            $dp.Y = Get-WY $e.Y
            $dp.Manual = $true
            $script:HoverPid = $script:DragPid
            return
        }
        $script:HoverPid = Find-Hit $e.X $e.Y
        if ($script:HoverPid -ge 0) { $canvas.Cursor = [System.Windows.Forms.Cursors]::Hand } else { $canvas.Cursor = [System.Windows.Forms.Cursors]::Default }
    })
    $canvas.Add_MouseUp({ $script:DragPid = -1; $script:PanDrag = $false })
    $canvas.Add_MouseLeave({ $script:HoverPid = -1; $script:DragPid = -1; $script:PanDrag = $false })
    # Scroll mouse untuk zoom di posisi kursor; panel harus bisa menerima fokus agar event wheel sampai
    [void][System.Windows.Forms.Control].GetMethod('SetStyle', [System.Reflection.BindingFlags]'NonPublic,Instance').Invoke($canvas, [object[]]@([System.Windows.Forms.ControlStyles]::Selectable, $true))
    $canvas.Add_MouseEnter({ [void]$canvas.Focus() })
    $canvas.Add_MouseWheel({ param($s, $e)
        $f = 1.15
        if ($e.Delta -lt 0) { $f = 1 / 1.15 }
        Set-ZoomAt ($script:Zoom * $f) $e.X $e.Y
    })
    $canvas.Add_MouseDown({ param($s, $e)
        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
            $script:CtxPid = Find-Hit $e.X $e.Y
            if ($script:CtxPid -lt 0) {
                $rxSX = [double]$script:PanX + [int]($s.Width * 0.86) * [double]$script:Zoom
                $rxSY = [double]$script:PanY + [int]($s.Height * 0.5) * [double]$script:Zoom
                $rdX = [double]$e.X - $rxSX; $rdY = [double]$e.Y - $rxSY
                if ([math]::Sqrt($rdX * $rdX + $rdY * $rdY) -le 95 * [double]$script:Zoom) { $script:CtxPid = -2 }
            }
            return
        }
        if ($e.Button -ne [System.Windows.Forms.MouseButtons]::Left) { return }
        $chipName = Find-Chip $e.X $e.Y
        if ($chipName -like 'Zoom*') { Do-Zoom $chipName; return }
        if ($chipName -eq 'Susun ulang') {
            foreach ($k in @($script:Pos.Keys)) { $script:Pos[$k].Manual = $false }
            return
        }
        if ($chipName) {
            $script:Filter = $chipName
            Update-Nodes
            return
        }
        # Klik bola INTERNET membuka tab Info IP remote (sumber koneksi internet)
        $hubSX = [double]$script:PanX + [int]($s.Width * 0.86) * [double]$script:Zoom
        $hubSY = [double]$script:PanY + [int]($s.Height * 0.5) * [double]$script:Zoom
        $hubDX = [double]$e.X - $hubSX; $hubDY = [double]$e.Y - $hubSY
        if ([math]::Sqrt($hubDX * $hubDX + $hubDY * $hubDY) -le 95 * [double]$script:Zoom) { $script:Selected = -2; Update-Detail; $script:tabs.SelectedTab = $script:tpDetail; return }
        $hit = Find-Hit $e.X $e.Y
        if ($hit -ge 0) {
            if ($script:Selected -eq $hit) { $script:Selected = -1 } else { $script:Selected = $hit }
            $script:DragPid = $hit
        } else {
            $script:Selected = -1
            # Seret area kosong untuk menggeser tampilan
            $script:PanDrag = $true
            $script:PanLast = $e.Location
        }
        Update-Detail
    })

    $tabs = $script:tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tpDetail = New-Object System.Windows.Forms.TabPage 'Detail proses'
    $tpApp    = New-Object System.Windows.Forms.TabPage 'Aplikasi desktop'
    $tpConn   = New-Object System.Windows.Forms.TabPage 'Koneksi'
    $tpIp     = $script:tpIp = New-Object System.Windows.Forms.TabPage 'IP remote'
    $tpSus    = New-Object System.Windows.Forms.TabPage 'Mencurigakan'
    $tpAll    = New-Object System.Windows.Forms.TabPage 'Semua proses'
    $tpNic    = New-Object System.Windows.Forms.TabPage 'Info jaringan'
    $tpRoute  = New-Object System.Windows.Forms.TabPage 'Rute jaringan'
    $tpAuto   = New-Object System.Windows.Forms.TabPage 'Autorun'
    $tpPort   = New-Object System.Windows.Forms.TabPage 'Port terbuka'
    $lvAuto   = New-LV @('Sumber', 'Nama', 'Perintah / lokasi', 'Status', 'Catatan') @(130, 200, 420, 110, 280)
    [void]$tpAuto.Controls.Add($lvAuto)
    New-SearchBar $tpAuto $lvAuto
    $lvPort   = New-LV @('Status', 'Proto', 'Alamat', 'Port', 'PID', 'Proses', 'Dimiliki oleh', 'Layanan', 'Penerbit', 'Jangkauan', 'Catatan', 'Path') @(90, 55, 130, 60, 55, 150, 300, 200, 230, 130, 230, 340)
    [void]$tpPort.Controls.Add($lvPort)
    $pnlPort = New-Object System.Windows.Forms.Panel
    $pnlPort.Dock = 'Top'; $pnlPort.Height = 30
    $pnlPort.BackColor = Get-Col 255 18 20 28
    $lblPort = New-Lbl 'Port yang sedang terbuka (LISTENING) di komputer ini. "Semua antarmuka" bisa dihubungi dari jaringan lain.' 8 4 1000 $fontM
    $lblPort.ForeColor = Get-Col 255 150 240 255
    [void]$pnlPort.Controls.Add($lblPort)
    [void]$tpPort.Controls.Add($pnlPort)
    New-SearchBar $tpPort $lvPort
    $pnlRoute = New-Object System.Windows.Forms.Panel
    $pnlRoute.Dock = 'Top'; $pnlRoute.Height = 30
    $pnlRoute.BackColor = Get-Col 255 18 20 28
    $lblRoute = New-Lbl 'Klik kanan proses, lalu pilih "Lacak rute ke server".' 8 4 1000 $fontM
    $lblRoute.ForeColor = Get-Col 255 150 240 255
    [void]$pnlRoute.Controls.Add($lblRoute)
    $lvRoute = New-LV @('No', 'IP hop', 'Nama host', 'Jenis') @(50, 200, 420, 120)
    [void]$tpRoute.Controls.Add($lvRoute)
    [void]$tpRoute.Controls.Add($pnlRoute)

    $txtDetail = New-Object System.Windows.Forms.TextBox
    $txtDetail.Multiline = $true
    $txtDetail.ReadOnly = $true
    $txtDetail.ScrollBars = 'Vertical'
    $txtDetail.Dock = 'Fill'
    $txtDetail.BorderStyle = 'None'
    $txtDetail.BackColor = Get-Col 255 22 25 34
    $txtDetail.ForeColor = Get-Col 255 225 230 240
    $txtDetail.Font = $fontMono
    [void]$tpDetail.Controls.Add($txtDetail)

    $lnkMap = New-Object System.Windows.Forms.LinkLabel
    $lnkMap.Dock = 'Bottom'
    $lnkMap.Height = 28
    $lnkMap.Padding = New-Object System.Windows.Forms.Padding 8, 4, 8, 4
    $lnkMap.BackColor = Get-Col 255 22 25 34
    $lnkMap.LinkColor = Get-Col 255 90 200 255
    $lnkMap.ActiveLinkColor = Get-Col 255 255 255 255
    $lnkMap.VisitedLinkColor = Get-Col 255 90 200 255
    $lnkMap.LinkBehavior = 'HoverUnderline'
    $lnkMap.Font = $fontMono
    # Rendering kompatibel: area tautan memakai pengukuran GDI yang sama dengan teks yang digambar (tidak terpotong di akhir)
    $lnkMap.UseCompatibleTextRendering = $true
    $lnkMap.Visible = $false
    $lnkMap.Add_LinkClicked({ if ($script:MapUrl) { Start-Process $script:MapUrl } })
    [void]$tpDetail.Controls.Add($lnkMap)

    $lvApp  = New-LV @('Aplikasi','Judul jendela','PID','Memori MB','CPU %','I/O','Risiko') @(160,300,70,90,70,110,80)
    $lvConn = New-LV @('Proses','PID','Proto','Lokal','Remote','Host','Status','Jenis','I/O proses','Risiko') @(150,60,55,150,170,200,95,70,110,80)
    $lvIp   = New-LV @('IP remote','Nama host','Jenis','Koneksi','Port','Proses','Status','DL','UL') @(140,220,70,70,120,220,120,90,90)
    $lvSus  = New-LV @('Proses','PID','Risiko','Skor','Alasan','Path') @(160,70,80,60,330,400)
    $lvAll  = New-LV @('Proses','PID','PPID','User','Memori MB','CPU %','I/O','Thread','Koneksi','Listen','Risiko','Path') @(150,60,60,150,85,60,100,60,65,60,75,360)

    $lvNic = New-LV @('Adapter','IP','Gateway','DNS','MAC','DHCP') @(300,200,140,200,140,60)
    $pnlNic = New-Object System.Windows.Forms.Panel
    $pnlNic.Dock = 'Top'; $pnlNic.Height = 30
    $pnlNic.BackColor = Get-Col 255 18 20 28
    $lblTotal = New-Lbl '' 8 4 1000 $fontM
    $lblTotal.ForeColor = Get-Col 255 150 240 255
    [void]$pnlNic.Controls.Add($lblTotal)

    [void]$tpApp.Controls.Add($lvApp)
    New-SearchBar $tpApp $lvApp
    [void]$tpConn.Controls.Add($lvConn)
    New-SearchBar $tpConn $lvConn
    [void]$tpIp.Controls.Add($lvIp)
    New-SearchBar $tpIp $lvIp
    [void]$tpSus.Controls.Add($lvSus)
    New-SearchBar $tpSus $lvSus
    [void]$tpAll.Controls.Add($lvAll)
    New-SearchBar $tpAll $lvAll
    [void]$tpNic.Controls.Add($lvNic)
    [void]$tpNic.Controls.Add($pnlNic)
    New-SearchBar $tpNic $lvNic
    foreach ($tp in @($tpDetail, $tpApp, $tpConn, $tpIp, $tpSus, $tpAll, $tpNic, $tpRoute, $tpAuto, $tpPort)) { [void]$tabs.TabPages.Add($tp) }
    $tabs.Add_SelectedIndexChanged({ Update-Tab })

    [void]$form.Controls.Add($tabs)
    [void]$form.Controls.Add($canvas)
    [void]$form.Controls.Add($pnlTop)

    # Timer: pengumpulan data dimulai tiap 1 detik (dilewati jika masih berjalan), hasil diambil tiap 150 ms, animasi tiap 40 ms
    $tmrData = New-Object System.Windows.Forms.Timer
    $tmrData.Interval = 1000
    $tmrData.Add_Tick({ if ($form.WindowState -ne 'Minimized') { Start-Collect } })

    $tmrPoll = New-Object System.Windows.Forms.Timer
    $tmrPoll.Interval = 150
    $tmrPoll.Add_Tick({ Poll-Collect; Poll-Trace })

    $tmrAnim = New-Object System.Windows.Forms.Timer
    $tmrAnim.Interval = 40
    $tmrAnim.Add_Tick({
    if ($form.WindowState -ne 'Minimized') {
        $script:Frame++
        # Bersihkan cache GDI secara berkala di sela-sela paint (aman, tidak sedang dipakai menggambar)
        if ($script:BrCache.Count -gt 300) { foreach ($x in $script:BrCache.Values) { $x.Dispose() }; $script:BrCache = @{} }
        if ($script:PenCache.Count -gt 300) { foreach ($x in $script:PenCache.Values) { $x.Dispose() }; $script:PenCache = @{} }
        $canvas.Invalidate()
    }
})

    $form.Add_FormClosed({
        $tmrData.Stop(); $tmrPoll.Stop(); $tmrAnim.Stop()
        if ($script:Layer) { $script:Layer.Dispose(); $script:Layer = $null }
        if ($script:Rs) { $script:Rs.Close() }
        if ($script:TrRs) { $script:TrRs.Close() }
    })

    $form.Add_Shown({
        Start-Collect
        $tmrData.Start()
        $tmrPoll.Start()
        $tmrAnim.Start()
        Layout-Top
    })

    Apply-Lang
    [void][System.Windows.Forms.Application]::Run($form)
}
catch {
    [void][System.Windows.Forms.MessageBox]::Show(((Tr 'Terjadi kesalahan:') + "`n" + $_.Exception.Message), 'Monitor Proses', 'OK', 'Error')
}
