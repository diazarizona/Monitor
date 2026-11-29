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
    $items = New-Object System.Collections.Generic.List[object]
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
                $items.Add((New-AutoItem $rg[0] $pr.Name ([string]$pr.Value)))
            }
        } catch { }
    }
    $startDirs = @((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
    foreach ($sd in $startDirs) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $sd -File -ErrorAction Stop)) {
                $items.Add((New-AutoItem 'Folder Startup' $f.Name $f.FullName))
            }
        } catch { }
    }
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
        foreach ($t in $tasks) {
            foreach ($a in @($t.Actions)) {
                if ($a.Execute) { $items.Add((New-AutoItem 'Scheduled task' $t.TaskName ([string]($a.Execute + ' ' + $a.Arguments)))) }
            }
        }
    } catch { }
    $paths = @{}
    foreach ($it in $items) { if ($it.Exe) { $paths[([string]$it.Exe).ToLower()] = 1 } }
    $global:AutoPaths = $paths
    $global:AutoCache = @($items)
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

function Collect-Data {
    $global:SigBudget = 8

    $titles = @{}
    foreach ($g in (Get-Process)) { $titles[[int]$g.Id] = [string]$g.MainWindowTitle }

    $perf = @{}
    foreach ($pf in (Get-WmiObject Win32_PerfFormattedData_PerfProc_Process)) {
        $pn = [int]$pf.IDProcess
        if ($pn -gt 0) { $perf[$pn] = $pf }
    }

    $byPid = @{}
    $list  = @()
    foreach ($w in (Get-WmiObject Win32_Process)) {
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
    foreach ($ln in (netstat -ano)) {
        if ($ln -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?(\d+)\s*$') {
            $proto = $matches[1]; $loc = $matches[2]; $rem = $matches[3]
            $state = [string]$matches[4]; $cpid = [int]$matches[5]
            if ($state -eq 'LISTENING') { $listen[$cpid] = 1 + [int]$listen[$cpid]; continue }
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
    foreach ($o in $list) { $o.Listen = [int]$listen[$o.Pid] }

    # Byte masuk/keluar per koneksi TCP untuk arah download/upload (butuh Administrator)
    if ($global:EstType) {
        $tried = 0; $okCount = 0; $seen = @{}
        foreach ($cr in $rows) {
            if ($cr.Proto -ne 'TCP' -or $cr.State -ne 'ESTABLISHED') { continue }
            $key = $cr.LAddr + ':' + $cr.LPort + '>' + $cr.RAddr + ':' + $cr.RPort
            $seen[$key] = 1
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
        }
        foreach ($k in @($global:EstPrev.Keys)) {
            if (-not $seen.ContainsKey($k)) {
                # Simpan total koneksi yang sudah tertutup agar total proses tidak turun
                $gp = $global:EstPrev[$k]
                $dpid = [int]$gp.Pid
                $global:PidIn[$dpid]  = [double]$global:PidIn[$dpid] + [double]$gp.In
                $global:PidOut[$dpid] = [double]$global:PidOut[$dpid] + [double]$gp.Out
                [void]$global:EstPrev.Remove($k); [void]$global:EstOn.Remove($k)
            }
        }
        if ($tried -gt 0) { $global:EstOk = ($okCount -gt 0) }
    }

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
            $ipMap[$k] = @{ IP = $k; Kind = $cr.Kind; N = 0; Ports = @(); Procs = @(); States = @() }
        }
        $e = $ipMap[$k]
        $e.N = [int]$e.N + 1
        if (-not ($e.Ports -contains $cr.RPort)) { $e.Ports += $cr.RPort }
        $pn2 = '?'
        if ($byPid.ContainsKey($cr.Pid)) { $pn2 = $byPid[$cr.Pid].Name }
        if (-not ($e.Procs -contains $pn2)) { $e.Procs += $pn2 }
        if (-not ($e.States -contains $cr.State)) { $e.States += $cr.State }
    }
    $ipList = @()
    foreach ($e in $ipMap.Values) {
        $ipList += New-Object PSObject -Property @{
            IP = $e.IP; Kind = $e.Kind; N = $e.N
            Ports = (@($e.Ports) -join ','); Procs = (@($e.Procs) -join ', '); States = (@($e.States) -join ',')
        }
    }
    $ipList = @($ipList | Sort-Object -Property N -Descending)

    $down = 0.0; $up = 0.0
    foreach ($nic in (Get-WmiObject Win32_PerfFormattedData_Tcpip_NetworkInterface)) {
        $nm = [string]$nic.Name
        if ($nm -match 'Loopback|isatap|Teredo|6to4|Pseudo') { continue }
        $down += [double]$nic.BytesReceivedPersec
        $up   += [double]$nic.BytesSentPersec
    }

    $ads = @()
    foreach ($a in (Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true')) {
        $ads += New-Object PSObject -Property @{
            Nama    = [string]$a.Description
            IP      = (@($a.IPAddress) -join ', ')
            Gateway = (@($a.DefaultIPGateway) -join ', ')
            DNS     = (@($a.DNSServerSearchOrder) -join ', ')
            MAC     = [string]$a.MACAddress
            DHCP    = [string]$a.DHCPEnabled
        }
    }

    $autos = @(Get-Autoruns)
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
    }
}
'@

# ---------- Utilitas (thread UI) ----------
$script:Procs      = @()
$script:ByPid      = @{}
$script:NetRows    = @()
$script:IpRows     = @()
$script:Suspect    = @()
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
$script:NetAct    = 'IDLE'
$script:DragPid   = -1
$script:TrJob     = $null
$script:TrCache   = @{}
$script:TrIp      = ''
$script:PillLbl   = @{}

function Get-Col($a, $r, $g, $b) { return [System.Drawing.Color]::FromArgb([int]$a, [int]$r, [int]$g, [int]$b) }

# Brush dan pen di-cache agar tidak dibuat ulang setiap frame
function Get-Brush($a, $r, $g, $b) {
    $k = [string]$a + ',' + [string]$r + ',' + [string]$g + ',' + [string]$b
    if (-not $script:BrCache.ContainsKey($k)) {
        $script:BrCache[$k] = New-Object System.Drawing.SolidBrush (Get-Col $a $r $g $b)
    }
    return $script:BrCache[$k]
}

function Get-Pen($a, $r, $g, $b, $w) {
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

# ---------- Background collector ----------
function Start-Collect {
    if ($script:Job) { return }
    if (-not $script:Rs) { return }
    $p = [System.Management.Automation.PowerShell]::Create()
    $p.Runspace = $script:Rs
    [void]$p.AddScript('$global:CollectResult = Collect-Data')
    $script:Job = @{ PS = $p; Async = $p.BeginInvoke() }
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
    $lblProc.Text = 'Error data: lihat tab Detail'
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
            Apply-Data $payload
        }
    } catch {
        $errs += ('Baris ' + $_.InvocationInfo.ScriptLineNumber + ': ' + $_.Exception.Message)
    }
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

    [void]$script:Hist.Add($x['Rates'])
    if ($script:Hist.Count -gt 120) { $script:Hist.RemoveAt(0) }

    Update-Rdns @($script:IpRows | ForEach-Object { $_.IP })
    Update-Nodes
    $script:LayerDirty = $true
    $script:DataVer++
    Update-Stats
    Update-Tab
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

# Dihitung sekali per refresh data (bukan per frame)
function Update-Nodes {
    $all = @($script:Procs)
    if ($script:Filter -eq 'Jaringan') {
        $sel = @($all | Where-Object { $_.Conns.Count -gt 0 })
    } elseif ($script:Filter -eq 'Mencurigakan') {
        $sel = @($all | Where-Object { $_.Score -ge 2 })
    } else {
        $sel = @($all | Where-Object { $_.Conns.Count -gt 0 -or $_.Score -ge 2 })
    }
    $sorted = @($sel | Sort-Object -Property @{Expression={ [double]$_.Conns.Count * 1000000 + $_.IoBps }; Descending=$true})
    if ($sorted.Count -gt 12) { $sorted = @($sorted[0..11]) }
    $script:Nodes = $sorted
    $script:Tone = @{}
    foreach ($nd in $sorted) { $script:Tone[$nd.Pid] = Get-Tone $nd }
    $script:Flow = @{}
    foreach ($nd in $sorted) {
        $dl = 0.0; $ul = 0.0
        foreach ($c in $nd.Conns) { $dl += [double]$c.Dl; $ul += [double]$c.Ul }
        $script:Flow[$nd.Pid] = @($dl, $ul)
    }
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
    if ($txtDetail.Text -ne $txt) {
        # Simpan posisi scroll dan seleksi, lalu kembalikan setelah teks diganti (agar tidak loncat ke atas)
        $firstLine = [Win32.DetailMsg]::SendMessage($txtDetail.Handle, 0xCE, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        $selStart  = $txtDetail.SelectionStart
        $selLen    = $txtDetail.SelectionLength
        $txtDetail.Text = $txt
        $maxSel = $txtDetail.TextLength
        $txtDetail.SelectionStart  = [math]::Min($selStart, $maxSel)
        $txtDetail.SelectionLength = [math]::Max(0, [math]::Min($selLen, $maxSel - $txtDetail.SelectionStart))
        $nowLine = [Win32.DetailMsg]::SendMessage($txtDetail.Handle, 0xCE, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        $delta = $firstLine - $nowLine
        if ($delta -ne 0) { [void][Win32.DetailMsg]::SendMessage($txtDetail.Handle, 0xB6, [IntPtr]::Zero, [IntPtr]$delta) }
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
    [void][System.Windows.Forms.MessageBox]::Show(('Laporan disimpan:' + "`n" + $f1 + "`n" + $f2), 'Ekspor')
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
        $lblRoute.Text = 'Gagal melacak: ' + ([string]$hops[0]).Substring(4)
        $lvRoute.EndUpdate()
        return
    }
    $no = 0
    foreach ($h in $hops) {
        $no++
        $hip = [string]$h
        if (-not $hip -or $hip -eq '0.0.0.0') { Add-Item $lvRoute @($no, '*', '-', 'tidak merespons') $null $null; continue }
        Add-Item $lvRoute @($no, $hip, [string]$script:RdnsCache[$hip], (Get-KindUi $hip)) $null $null
    }
    $lblRoute.Text = 'Rute ke ' + $ip + ': ' + $hops.Count + ' hop (klik kanan proses untuk melacak lagi)'
    $lvRoute.EndUpdate()
    Update-Rdns @($hops | Where-Object { $_ -and $_ -ne '0.0.0.0' -and -not ([string]$_).StartsWith('ERR:') })
}

function Start-Trace([string]$ip, [string]$label) {
    if ($script:TrJob) {
        [void][System.Windows.Forms.MessageBox]::Show('Pelacakan lain masih berjalan, tunggu sebentar.', 'Rute')
        return
    }
    $script:TrIp = $ip
    if ($script:TrCache.ContainsKey($ip) -and ((Get-Date) - $script:TrCache[$ip].T).TotalMinutes -lt 5) {
        Show-Route $ip $script:TrCache[$ip].Hops
        return
    }
    $lblRoute.Text = 'Melacak rute ke ' + $ip + ' (' + $label + ') ...'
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
    $it = New-Object System.Windows.Forms.ListViewItem -ArgumentList ([string]$cols[0])
    for ($i = 1; $i -lt $cols.Count; $i++) { [void]$it.SubItems.Add([string]$cols[$i]) }
    $it.Tag = $tag
    if ($fore) { $it.ForeColor = $fore }
    [void]$lv.Items.Add($it)
}

function Update-Stats {
    $netProcs = @($script:Procs | Where-Object { $_.Conns.Count -gt 0 }).Count
    $lblProc.Text = 'Proses: ' + $script:Procs.Count
    $lblNet.Text  = 'Internet: ' + $netProcs + ' proses / ' + $script:NetRows.Count + ' koneksi / ' + $script:IpRows.Count + ' IP'
    $lblRate.Text = 'DL ' + (Format-Rate $script:NetDown) + '   UL ' + (Format-Rate $script:NetUp)
    $lblSusp.Text = 'Mencurigakan: ' + $script:Suspect.Count
    if ($script:Suspect.Count -gt 0) { $lblSusp.ForeColor = (Get-Col 255 255 90 100) } else { $lblSusp.ForeColor = (Get-Col 255 70 220 150) }
    $lblUpd.Text  = 'Update ' + (Get-Date).ToString('HH:mm:ss')
    $script:NetAct = Get-Activity $script:NetDown $script:NetUp
    Layout-Top
    $pnlTop.Invalidate()
    $lblTotal.Text = 'Total bandwidth semua adapter (kecuali loopback/tunnel)   DL: ' + (Format-Rate $script:NetDown) + '    UL: ' + (Format-Rate $script:NetUp)
    Update-Detail
}

# Hanya tab yang terbuka dan memang sudah basi yang dibangun ulang
function Update-Tab {
    $cur = $tabs.SelectedTab
    $key = [string]$cur.Text
    if ($script:TabVer.ContainsKey($key) -and $script:TabVer[$key] -eq $script:DataVer) { return }
    $script:TabVer[$key] = $script:DataVer

    if ($cur -eq $tpAuto) {
        $lvAuto.BeginUpdate(); $lvAuto.Items.Clear()
        foreach ($a in @($script:Autoruns | Sort-Object -Property Level -Descending)) {
            $stt = 'AMAN'; $col = Get-Col 255 120 255 160
            if ($a.Level -eq 1) { $stt = 'PERLU DICEK'; $col = Get-Col 255 255 190 60 }
            if ($a.Level -eq 2) { $stt = 'TINGGI'; $col = Get-Col 255 255 80 95 }
            Add-Item $lvAuto @($a.Source, $a.Name, $a.Command, $stt, $a.Note) $null $col
        }
        $lvAuto.EndUpdate()
        return
    }
    if ($cur -eq $tpApp) {
        $lvApp.BeginUpdate(); $lvApp.Items.Clear()
        foreach ($p in @($script:Procs | Where-Object { $_.Title -ne '' } | Sort-Object -Property Name)) {
            Add-Item $lvApp @($p.Name, $p.Title, [string]$p.Pid, [string]$p.MemMB, [string]$p.Cpu, (Format-Rate $p.IoBps), (Get-RiskLabel $p.Score)) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvApp.EndUpdate()
    } elseif ($cur -eq $tpConn) {
        $lvConn.BeginUpdate(); $lvConn.Items.Clear()
        foreach ($r in $script:NetRows) {
            $p = $script:ByPid[$r.Pid]
            $nm = '?'; $sc = 0; $io = 0
            if ($p) { $nm = $p.Name; $sc = $p.Score; $io = $p.IoBps }
            Add-Item $lvConn @($nm, [string]$r.Pid, $r.Proto, ($r.LAddr + ':' + $r.LPort), ($r.RAddr + ':' + $r.RPort), [string]$script:RdnsCache[$r.RAddr], $r.State, $r.Kind, (Format-Rate $io), (Get-RiskLabel $sc)) $r.Pid (Get-ScoreColor $sc)
        }
        $lvConn.EndUpdate()
    } elseif ($cur -eq $tpIp) {
        $lvIp.BeginUpdate(); $lvIp.Items.Clear()
        foreach ($e in $script:IpRows) {
            $tagColor = Get-Col 255 225 230 240
            if ($e.Kind -eq 'publik') { $tagColor = Get-Col 255 120 200 255 }
            Add-Item $lvIp @($e.IP, [string]$script:RdnsCache[$e.IP], $e.Kind, [string]$e.N, $e.Ports, $e.Procs, $e.States) $e.IP $tagColor
        }
        $lvIp.EndUpdate()
    } elseif ($cur -eq $tpSus) {
        $lvSus.BeginUpdate(); $lvSus.Items.Clear()
        foreach ($p in @($script:Procs | Where-Object { $_.Score -ge 2 } | Sort-Object -Property Score -Descending)) {
            Add-Item $lvSus @($p.Name, [string]$p.Pid, (Get-RiskLabel $p.Score), [string]$p.Score, (($p.Why) -join '; '), $p.Path) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvSus.EndUpdate()
    } elseif ($cur -eq $tpAll) {
        $lvAll.BeginUpdate(); $lvAll.Items.Clear()
        foreach ($p in @($script:Procs | Sort-Object -Property MemMB -Descending)) {
            Add-Item $lvAll @($p.Name, [string]$p.Pid, [string]$p.PPid, $p.User, [string]$p.MemMB, [string]$p.Cpu, (Format-Rate $p.IoBps), [string]$p.Threads, [string]$p.Conns.Count, [string]$p.Listen, (Get-RiskLabel $p.Score), $p.Path) $p.Pid (Get-ScoreColor $p.Score)
        }
        $lvAll.EndUpdate()
    } elseif ($cur -eq $tpNic) {
        $lvNic.BeginUpdate(); $lvNic.Items.Clear()
        foreach ($a in $script:Adapters) {
            Add-Item $lvNic @($a.Nama, $a.IP, $a.Gateway, $a.DNS, $a.MAC, $a.DHCP) $null $null
        }
        $lvNic.EndUpdate()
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
    if ($script:Layer) { $script:Layer.Dispose() }
    $bmp = New-Object System.Drawing.Bitmap -ArgumentList @($W, $H)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.TextRenderingHint = 'ClearTypeGridFit'

    $rect = New-Object System.Drawing.Rectangle -ArgumentList @(0, 0, $W, $H)
    $bgb = New-Object System.Drawing.Drawing2D.LinearGradientBrush -ArgumentList @($rect, (Get-Col 255 16 20 32), (Get-Col 255 5 7 12), [single]90)
    $g.FillRectangle($bgb, $rect); $bgb.Dispose()

    $gp = Get-Pen 22 90 140 220 1
    for ($gx = 0; $gx -lt $W; $gx += 40) { $g.DrawLine($gp, $gx, 0, $gx, $H) }
    for ($gy = 0; $gy -lt $H; $gy += 40) { $g.DrawLine($gp, 0, $gy, $W, $gy) }

    $legend = 'Garis cyan = publik  |  ungu = lokal  |  merah = port curiga  |  partikel hijau = download  |  oranye = upload  |  bubble = risiko  |  proses lokal: ' + $script:LocalCount
    $g.DrawString($legend, $fontS, $brDim, 12, 6)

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
        $g.DrawString($cnames[$ci], $fontS, $brWhite, ($cx + 10), 30)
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
        $g.DrawString($zc[1], $fontS, $brWhite, ($zc[2] + 8), 30)
        $chipList += New-Object PSObject -Property @{ Name = $zc[0]; X = $zc[2]; Y = 26; W = $zc[3]; H = 22 }
    }
    $script:Chips = $chipList

    $sx = $W - 330; $sy = 34; $sw = 318; $sh = 52
    $g.DrawRectangle((Get-Pen 60 120 160 220 1), $sx, $sy, $sw, $sh)
    $g.DrawString('Riwayat bandwidth: DL (cyan) / UL (kuning)', $fontS, $brDim, $sx, ($sy - 16))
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

function Draw-Canvas($g, [int]$CW, [int]$CH) {
    if ($script:LayerDirty -or $script:LayerW -ne $CW -or $script:LayerH -ne $CH) { Render-Layer $CW $CH }
    $g.DrawImageUnscaled($script:Layer, 0, 0)
    $g.SmoothingMode = 'AntiAlias'
    $g.TranslateTransform([single]$script:PanX, [single]$script:PanY)
    $g.ScaleTransform([single]$script:Zoom, [single]$script:Zoom)

    $hx = [int]($CW * 0.86); $hy = [int]($CH * 0.5)
    $amp = [math]::Min(8, [math]::Log10(1 + $script:NetDown / 1KB) * 2.5)
    $pulse = [math]::Sin($script:Frame * 0.08) * (2 + $amp)
    for ($k = 6; $k -ge 1; $k--) {
        $rr = [single](40 + $k * 8 + $pulse)
        $g.FillEllipse((Get-Brush (12 * (7 - $k)) 0 200 255), $hx - $rr, $hy - $rr, 2 * $rr, 2 * $rr)
    }
    $g.FillEllipse((Get-Brush 255 14 50 80), $hx - 40, $hy - 40, 80, 80)
    $g.DrawEllipse((Get-Pen 255 0 210 255 2), $hx - 40, $hy - 40, 80, 80)
    $netAct = Get-Activity $script:NetDown $script:NetUp
    $g.DrawString('INTERNET', $fontM, (Get-Brush 255 150 240 255), ($hx - 36), ($hy - 26))
    $g.DrawString($netAct, $fontS, (Get-ActBrush $netAct), ($hx - 36), ($hy - 10))
    $g.DrawString(('DL ' + (Format-Rate $script:NetDown)), $fontS, (Get-Brush 255 150 240 255), ($hx - 36), ($hy + 4))
    $g.DrawString(('UL ' + (Format-Rate $script:NetUp)), $fontS, (Get-Brush 255 150 240 255), ($hx - 36), ($hy + 18))

    $nodes = @($script:Nodes)
    $n = $nodes.Count
    $cols = 2
    if ($n -gt 6) { $cols = 3 }
    $rowsN = [math]::Max(1, [math]::Ceiling($n / $cols))
    $top = 96; $bottom = $CH - 36

    for ($i = 0; $i -lt $n; $i++) {
        $nd = $nodes[$i]
        $ccol = $i % $cols
        $crow = [math]::Floor($i / $cols)
        $tx = $CW * (0.12 + $ccol * 0.22)
        $ty = $top + ($crow + 0.5) * (($bottom - $top) / $rowsN)
        if (-not $script:Pos.ContainsKey($nd.Pid)) {
            $script:Pos[$nd.Pid] = New-Object PSObject -Property @{ X = [double]$hx; Y = [double]$hy; Ph = (Get-Random -Maximum 1.0); Manual = $false }
        }
        $ps = $script:Pos[$nd.Pid]
        # Bubble yang diseret manual tidak ditarik kembali ke susunan otomatis
        if (-not $ps.Manual) {
            $ps.X = $ps.X + ($tx - $ps.X) * 0.12
            $ps.Y = $ps.Y + ($ty - $ps.Y) * 0.12
        }
        $ps.Ph = $ps.Ph + 0.006 + [math]::Min(0.03, $nd.IoBps / 8MB)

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
            $g.DrawLine((Get-Pen 120 $tr $tgn $tb $lw), $x, $y, $hx, $hy)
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
                    } else {
                        $px = $x + ($hx - $x) * $t; $py = $y + ($hy - $y) * $t
                        $pbr = Get-Brush 255 255 190 60
                    }
                    $g.FillEllipse($pbr, $px - 3, $py - 3, 6, 6)
                }
            } else {
                $cntOld = [math]::Min(6, 1 + [int][math]::Floor([math]::Log10(1 + $nd.IoBps / 1KB) * 2))
                for ($k = 0; $k -lt $cntOld; $k++) {
                    $t = ($ps.Ph + $k / $cntOld) % 1
                    if ($k % 2 -eq 1) { $t = 1 - $t; $pbr = Get-Brush 255 150 240 255 } else { $pbr = Get-Brush 255 $tr $tgn $tb }
                    $px = $x + ($hx - $x) * $t
                    $py = $y + ($hy - $y) * $t
                    $g.FillEllipse($pbr, $px - 3, $py - 3, 6, 6)
                }
            }
        }

        $gAlpha = 70
        if ($isHov -or $isSel) { $gAlpha = 140 }
        $gr = $rad + 8
        $g.FillEllipse((Get-Brush $gAlpha $cr $cg $cb), $x - $gr, $y - $gr, $gr * 2, $gr * 2)

        if ($nd.Score -ge 2) {
            $ringR = $rad + 6 + [math]::Abs([math]::Sin($script:Frame * 0.1)) * 6
            $g.DrawEllipse((Get-Pen 200 $cr $cg $cb 2), $x - $ringR, $y - $ringR, $ringR * 2, $ringR * 2)
        }

        $g.FillEllipse((Get-Brush 235 ([int]($cr / 4)) ([int]($cg / 4)) ([int]($cb / 4))), $x - $rad, $y - $rad, $rad * 2, $rad * 2)
        $g.DrawEllipse((Get-Pen 255 $cr $cg $cb 2), $x - $rad, $y - $rad, $rad * 2, $rad * 2)

        if ($isSel) {
            $sr = $rad + 3
            $g.DrawEllipse((Get-Pen 255 255 255 255 2), $x - $sr, $y - $sr, $sr * 2, $sr * 2)
        }

        $nm = ([string]$nd.Name) -replace '\.exe$', ''
        $g.DrawString([string]$nconn, $fontM, $brWhite, ($x - 6), ($y - 9))
        $g.DrawString($nm, $fontS, $brWhite, ($x - $rad), ($y + $rad + 3))
        $rl = ''
        if ($nd.Score -ge 2) { $rl = '  ' + (Get-RiskLabel $nd.Score) }
        $stName = 'KONEKSI'
        $stBrush = Get-ActBrush 'KONEKSI'
        if ($script:EstOk) {
            $stName = Get-Activity $dlN $ulN
            $stBrush = Get-ActBrush $stName
        }
        $stLbl = $stName + $rl
        $g.DrawString($stLbl, $fontS, $stBrush, ($x - $rad), ($y + $rad + 15))
        if ($script:EstOk) {
            $rateLbl = 'DL ' + (Format-Rate $dlN) + '  UL ' + (Format-Rate $ulN)
            $g.DrawString($rateLbl, $fontS, $brDim, ($x - $rad), ($y + $rad + 27))
        }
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
            $g.DrawString([string]$lines[$li], $fontS, $brWhite, ($tx2 + 8), ($ty2 + 6 + $li * 16))
        }
    }
    $g.ResetTransform()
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
    $g.DrawLine((Get-Pen 60 0 210 255 1), 0, 44, $W, 44)
    foreach ($k in @('proc', 'net', 'rate', 'susp', 'upd')) {
        $c = $script:PillLbl[$k]
        if (-not $c) { continue }
        $r = New-Object System.Drawing.Rectangle -ArgumentList @(($c.Left - 14), ($c.Top - 8), ($c.Width + 28), ($c.Height + 16))
        $fc = $c.ForeColor
        Fill-Round $g $r 9 (Get-Brush 235 24 32 48) (Get-Pen 255 ([int]$fc.R) ([int]$fc.G) ([int]$fc.B) 1)
        if ($k -eq 'rate') {
            $cy = $c.Top + [int]($c.Height / 2)
            $g.FillEllipse((Get-ActBrush $script:NetAct), ($r.X + 9), ($cy - 4), 8, 8)
        }
    }
}

function Layout-Top {
    if (-not $pnlTop) { return }
    $W = $pnlTop.Width
    $lblTitle.Location = New-Object System.Drawing.Point 16, 10
    $btnRefresh.Location = New-Object System.Drawing.Point ($W - 200), 8
    $btnExport.Location  = New-Object System.Drawing.Point ($W - 104), 8
    $x = 18
    foreach ($k in @('proc', 'net', 'rate', 'susp', 'upd')) {
        $c = $script:PillLbl[$k]
        $pad = 14
        if ($k -eq 'rate') { $pad = 30 }
        $c.Location = New-Object System.Drawing.Point ($x + $pad), 56
        $x = $x + $pad + $c.Width + 14 + 10
    }
}

# Status aktivitas dari kecepatan download dan upload (B/s)
function Get-Activity($dl, $ul) {
    $dv = [double]$dl; $uv = [double]$ul
    if (($dv + $uv) -lt 256) { return 'IDLE' }
    if ($dv -gt (3 * $uv)) { return 'DOWNLOAD' }
    if ($uv -gt (3 * $dv)) { return 'UPLOAD' }
    return 'DUA ARAH'
}

function Get-ActBrush($name) {
    if ($name -eq 'DOWNLOAD') { return (Get-Brush 255 120 255 160) }
    if ($name -eq 'UPLOAD')   { return (Get-Brush 255 255 190 60) }
    if ($name -eq 'DUA ARAH') { return (Get-Brush 255 0 210 255) }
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

function New-LV($cols, $widths) {
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'
    $lv.FullRowSelect = $true
    $lv.GridLines = $true
    $lv.Dock = 'Fill'
    $lv.BorderStyle = 'None'
    $lv.BackColor = Get-Col 255 22 25 34
    $lv.ForeColor = Get-Col 255 225 230 240
    for ($i = 0; $i -lt $cols.Count; $i++) { [void]$lv.Columns.Add([string]$cols[$i], [int]$widths[$i]) }
    $lv.ContextMenuStrip = $ctx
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
            [void][System.Windows.Forms.MessageBox]::Show('File program tidak ditemukan.', 'VirusTotal')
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
            [void][System.Windows.Forms.MessageBox]::Show('Gagal menghitung hash: ' + $_.Exception.Message, 'VirusTotal')
        }
    })

    $miOpen.Add_Click({
        $id = Get-CtxPid
        $p = $null
        if ($id -gt 0) { $p = $script:ByPid[$id] }
        if (-not $p) { return }
        if (-not $p.Path) {
            [void][System.Windows.Forms.MessageBox]::Show('Path proses tidak terbaca. Coba jalankan sebagai Administrator, atau proses sudah berhenti.', 'Info')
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
        if ($id -le 0 -or -not $script:ByPid.ContainsKey($id)) { return }
        $p = $script:ByPid[$id]
        $target = $null
        foreach ($c in $p.Conns) {
            if ($c.Kind -eq 'publik') { $target = $c; break }
        }
        if (-not $target) {
            [void][System.Windows.Forms.MessageBox]::Show('Proses ini tidak punya koneksi internet aktif.', 'Rute')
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
            [void][System.Windows.Forms.MessageBox]::Show('Proses sistem / aplikasi ini tidak boleh dihentikan dari sini.', 'Info')
            return
        }
        $p = $script:ByPid[$id]
        if (-not $p) { return }
        $ans = [System.Windows.Forms.MessageBox]::Show(("Hentikan '" + $p.Name + "' (PID " + $id + ")?`nData yang belum disimpan bisa hilang."), 'Konfirmasi', 'YesNo', 'Warning')
        if ($ans -eq 'Yes') {
            Stop-Process -Id $id -Force
            Start-Collect
        }
    })

    $pnlTop = New-Object System.Windows.Forms.Panel
    $pnlTop.Dock = 'Top'; $pnlTop.Height = 92
    $pnlTop.BackColor = Get-Col 255 26 30 42
    $pnlTop.Add_Paint({ param($s, $e) Draw-Top $e.Graphics $s.Width $s.Height })
    $pnlTop.Add_Resize({ Layout-Top; $pnlTop.Invalidate() })

    $lblTitle = New-Lbl 'BORNEO MONITOR PROSES' 16 10 360 $fontT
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
    $btnRefresh = New-Btn 'Refresh' 0 8
    $btnExport  = New-Btn 'Ekspor' 0 8
    $btnRefresh.Size = New-Object System.Drawing.Size 90, 30
    $btnExport.Size  = New-Object System.Drawing.Size 90, 30
    $btnRefresh.Add_Click({ Start-Collect })
    $btnExport.Add_Click({ Export-Report })
    $script:PillLbl = @{ proc = $lblProc; net = $lblNet; rate = $lblRate; susp = $lblSusp; upd = $lblUpd }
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
        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) { $script:CtxPid = Find-Hit $e.X $e.Y; return }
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

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tpDetail = New-Object System.Windows.Forms.TabPage 'Detail proses'
    $tpApp    = New-Object System.Windows.Forms.TabPage 'Aplikasi desktop'
    $tpConn   = New-Object System.Windows.Forms.TabPage 'Koneksi'
    $tpIp     = New-Object System.Windows.Forms.TabPage 'IP remote'
    $tpSus    = New-Object System.Windows.Forms.TabPage 'Mencurigakan'
    $tpAll    = New-Object System.Windows.Forms.TabPage 'Semua proses'
    $tpNic    = New-Object System.Windows.Forms.TabPage 'Info jaringan'
    $tpRoute  = New-Object System.Windows.Forms.TabPage 'Rute jaringan'
    $tpAuto   = New-Object System.Windows.Forms.TabPage 'Autorun'
    $lvAuto   = New-LV @('Sumber', 'Nama', 'Perintah / lokasi', 'Status', 'Catatan') @(130, 200, 420, 110, 280)
    [void]$tpAuto.Controls.Add($lvAuto)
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

    $lvApp  = New-LV @('Aplikasi','Judul jendela','PID','Memori MB','CPU %','I/O','Risiko') @(160,300,70,90,70,110,80)
    $lvConn = New-LV @('Proses','PID','Proto','Lokal','Remote','Host','Status','Jenis','I/O proses','Risiko') @(150,60,55,150,170,200,95,70,110,80)
    $lvIp   = New-LV @('IP remote','Nama host','Jenis','Koneksi','Port','Proses','Status') @(140,240,70,70,140,260,140)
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
    [void]$tpConn.Controls.Add($lvConn)
    [void]$tpIp.Controls.Add($lvIp)
    [void]$tpSus.Controls.Add($lvSus)
    [void]$tpAll.Controls.Add($lvAll)
    [void]$tpNic.Controls.Add($lvNic)
    [void]$tpNic.Controls.Add($pnlNic)
    foreach ($tp in @($tpDetail, $tpApp, $tpConn, $tpIp, $tpSus, $tpAll, $tpNic, $tpRoute, $tpAuto)) { [void]$tabs.TabPages.Add($tp) }
    $tabs.Add_SelectedIndexChanged({ Update-Tab })

    [void]$form.Controls.Add($tabs)
    [void]$form.Controls.Add($canvas)
    [void]$form.Controls.Add($pnlTop)

    # Timer: pengumpulan data dimulai tiap 3 detik, hasil diambil tiap 150 ms, animasi tiap 60 ms
    $tmrData = New-Object System.Windows.Forms.Timer
    $tmrData.Interval = 3000
    $tmrData.Add_Tick({ if ($form.WindowState -ne 'Minimized') { Start-Collect } })

    $tmrPoll = New-Object System.Windows.Forms.Timer
    $tmrPoll.Interval = 150
    $tmrPoll.Add_Tick({ Poll-Collect; Poll-Trace })

    $tmrAnim = New-Object System.Windows.Forms.Timer
    $tmrAnim.Interval = 60
    $tmrAnim.Add_Tick({ if ($form.WindowState -ne 'Minimized') { $script:Frame++; $canvas.Invalidate() } })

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

    [void][System.Windows.Forms.Application]::Run($form)
}
catch {
    [void][System.Windows.Forms.MessageBox]::Show(('Terjadi kesalahan:' + "`n" + $_.Exception.Message), 'Monitor Proses', 'OK', 'Error')
}
