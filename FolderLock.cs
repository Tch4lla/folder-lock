// Folder Lock: encrypts a folder into one .flock file, and back.
// Written for the C# 5 compiler that ships with Windows; see install.ps1.
//
// File layout:  header | AES-256-CBC(records) | tag | copy of header
//   tag    = HMAC(macKey, SHA256(header + ciphertext))
//   record = marker, blob length, blob, blob hash, padding [, file bytes, their SHA256, padding]
// Records start on 16-byte boundaries, so a damaged file can be scanned for the next readable one.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

// Without this attribute .NET falls back to old path rules and rejects long paths.
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]
[assembly: AssemblyTitle("Folder Lock")]

class UserError : Exception { public UserError(string m) : base(m) { } }
class WrongKey : UserError { public WrongKey(string m) : base(m) { } }
class Damaged : UserError { public Damaged(string m) : base(m) { } }

class Progress
{
    public volatile string Stage = "Starting";
    public volatile bool Cancel;
    public volatile bool CanCancel = true;
    public long Total = 1, Done;
    public void Begin(string stage, long total) { Stage = stage; Done = 0; Total = Math.Max(1, total); Tick(0); }
    public void Tick(long n)
    {
        Interlocked.Add(ref Done, n);
        if (Cancel && CanCancel) throw new OperationCanceledException();
    }
}

static class Native
{
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string n, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr t);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] i, int il, byte[] o, int ol, out int ret, IntPtr ov);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileEx(string a, string b, uint flags);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, IntPtr buf, int n, out int read, IntPtr ov);
    [DllImport("kernel32")]
    static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr size, uint type, uint prot);
    [DllImport("kernel32")]
    static extern bool VirtualFree(IntPtr a, UIntPtr size, uint type);
    [DllImport("shell32", CharSet = CharSet.Unicode)]
    static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
    [DllImport("user32")]
    public static extern bool SetProcessDPIAware();

    const uint OpenLink = 0x02200000; // OPEN_REPARSE_POINT | BACKUP_SEMANTICS

    static Win32Exception Last(string path)
    {
        int e = Marshal.GetLastWin32Error();
        return new Win32Exception(e, new Win32Exception(e).Message + " (" + Engine.Show(path) + ")");
    }

    // Raw link data, or null when the item is not a link at all.
    public static byte[] GetReparse(string path)
    {
        using (var h = CreateFile(path, 0, 7, IntPtr.Zero, 3, OpenLink, IntPtr.Zero))
        {
            if (h.IsInvalid) throw Last(path);
            var buf = new byte[16384];
            int n;
            if (!DeviceIoControl(h, 0x900A8, null, 0, buf, buf.Length, out n, IntPtr.Zero))
            {
                if (Marshal.GetLastWin32Error() == 4390) return null; // not a reparse point
                throw Last(path);
            }
            return buf.Take(n).ToArray();
        }
    }

    public static void SetReparse(string path, byte[] data)
    {
        using (var h = CreateFile(path, 0x40000000, 0, IntPtr.Zero, 3, OpenLink, IntPtr.Zero))
        {
            int n;
            if (h.IsInvalid || !DeviceIoControl(h, 0x900A4, data, data.Length, null, 0, out n, IntPtr.Zero)) throw Last(path);
        }
    }

    // Returns only once the rename itself is on the drive.
    public static void MoveDurably(string a, string b) { if (!MoveFileEx(a, b, 8)) throw Last(a); }

    public static string Downloads()
    {
        var id = new Guid("374DE290-123F-4565-9164-39C4925E467B");
        IntPtr p;
        if (SHGetKnownFolderPath(ref id, 0, IntPtr.Zero, out p) != 0) return null;
        try { return Marshal.PtrToStringUni(p); } finally { Marshal.FreeCoTaskMem(p); }
    }

    // Reads from the drive, bypassing the Windows cache, which needs page-aligned memory.
    public class UncachedReader : ReadStream
    {
        const int Size = 1 << 20;
        readonly SafeFileHandle h;
        readonly string path;
        IntPtr buf;
        int have, pos;
        public UncachedReader(string path)
        {
            this.path = path;
            h = CreateFile(path, 0x80000000, 1, IntPtr.Zero, 3, 0x20000000, IntPtr.Zero);
            if (h.IsInvalid) throw Last(path);
            buf = VirtualAlloc(IntPtr.Zero, (UIntPtr)Size, 0x3000, 4);
            if (buf == IntPtr.Zero) throw new OutOfMemoryException();
        }
        public override int Read(byte[] b, int off, int n)
        {
            if (pos == have)
            {
                pos = 0;
                if (!ReadFile(h, buf, Size, out have, IntPtr.Zero))
                {
                    have = 0;
                    if (Marshal.GetLastWin32Error() == 38) return 0; // end of file
                    throw Last(path);
                }
            }
            n = Math.Min(n, have - pos);
            Marshal.Copy(IntPtr.Add(buf, pos), b, off, n);
            pos += n;
            return n;
        }
        protected override void Dispose(bool d)
        {
            h.Dispose();
            if (buf != IntPtr.Zero) { VirtualFree(buf, UIntPtr.Zero, 0x8000); buf = IntPtr.Zero; }
            base.Dispose(d);
        }
    }
}

abstract class ReadStream : Stream
{
    public override bool CanRead { get { return true; } }
    public override bool CanWrite { get { return false; } }
    public override bool CanSeek { get { return false; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override void Flush() { }
    public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
    public override void Write(byte[] b, int o, int n) { throw new NotSupportedException(); }
}

// Hashes the ciphertext on its way to or from the file, and drives progress and cancelling.
class HashStream : ReadStream
{
    readonly Stream inner; readonly HashAlgorithm hash; readonly Progress p; readonly bool write;
    long left;
    public HashStream(Stream inner, HashAlgorithm hash, Progress p, long readLimit) { this.inner = inner; this.hash = hash; this.p = p; left = readLimit; }
    public HashStream(Stream inner, HashAlgorithm hash, Progress p) : this(inner, hash, p, 0) { write = true; }
    public override bool CanRead { get { return !write; } }
    public override bool CanWrite { get { return write; } }
    public override int Read(byte[] b, int off, int n)
    {
        n = (int)Math.Min(n, left);
        if (n == 0) return 0;
        n = inner.Read(b, off, n);
        left -= n;
        hash.TransformBlock(b, off, n, null, 0);
        p.Tick(n);
        return n;
    }
    public override void Write(byte[] b, int off, int n)
    {
        hash.TransformBlock(b, off, n, null, 0);
        inner.Write(b, off, n);
        p.Tick(n);
    }
}

static class Crypto
{
    public static int Iterations = 600000;

    public static byte[] Random(int n)
    {
        var b = new byte[n];
        using (var r = RandomNumberGenerator.Create()) r.GetBytes(b);
        return b;
    }

    public static byte[] Hmac(byte[] key, byte[] data) { using (var h = new HMACSHA256(key)) return h.ComputeHash(data); }

    public static bool Same(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        int d = 0;
        for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
        return d == 0;
    }

    public static byte[] FromPassword(string pw, byte[] salt, int iterations)
    {
        // Normalised so the same accented or Japanese text always gives the same bytes.
        using (var k = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(pw.Normalize()), salt, iterations, HashAlgorithmName.SHA256))
            return k.GetBytes(32);
    }

    public static Aes NewAes(byte[] key, byte[] iv)
    {
        return new AesCryptoServiceProvider { Mode = CipherMode.CBC, Padding = PaddingMode.None, Key = key, IV = iv };
    }

    // The wrapping key is used for exactly one message, so a fixed IV is safe here.
    public static byte[] Wrap(byte[] kek, byte[] keys)
    {
        using (var aes = NewAes(Hmac(kek, new byte[] { 1 }), new byte[16]))
        using (var t = aes.CreateEncryptor())
        {
            var c = t.TransformFinalBlock(keys, 0, keys.Length);
            return c.Concat(Hmac(Hmac(kek, new byte[] { 2 }), c)).ToArray();
        }
    }

    public static byte[] Unwrap(byte[] kek, byte[] wrapped)
    {
        var c = wrapped.Take(64).ToArray();
        if (!Same(Hmac(Hmac(kek, new byte[] { 2 }), c), wrapped.Skip(64).ToArray())) return null;
        using (var aes = NewAes(Hmac(kek, new byte[] { 1 }), new byte[16]))
        using (var t = aes.CreateDecryptor()) return t.TransformFinalBlock(c, 0, c.Length);
    }

    static ECParameters Point(byte[] q, byte[] d)
    {
        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = q.Take(32).ToArray(), Y = q.Skip(32).ToArray() },
            D = d
        };
    }

    public static void NewPair(out byte[] pub, out byte[] priv)
    {
        using (var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
        {
            var k = e.ExportParameters(true);
            pub = k.Q.X.Concat(k.Q.Y).ToArray();
            priv = k.D;
        }
    }

    public static byte[] Agree(byte[] myPub, byte[] myPriv, byte[] otherPub)
    {
        using (var me = ECDiffieHellman.Create(Point(myPub, myPriv)))
        using (var other = ECDiffieHellman.Create(Point(otherPub, null)))
            return me.DeriveKeyFromHash(other.PublicKey, HashAlgorithmName.SHA256);
    }

    // Recovery code: private key + 2 checksum bytes, in letters and digits that are hard to misread.
    const string Letters = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    public static string ToCode(byte[] priv)
    {
        byte[] all;
        using (var s = SHA256.Create()) all = priv.Concat(s.ComputeHash(priv).Take(2)).ToArray();
        var sb = new StringBuilder();
        int acc = 0, bits = 0, n = 0;
        foreach (var b in all.Concat(new byte[1]))
        {
            acc = (acc << 8 | b) & 0xFFFF; bits += 8;
            while (bits >= 5 && n < 55)
            {
                if (n > 0 && n % 5 == 0) sb.Append('-');
                sb.Append(Letters[acc >> (bits - 5) & 31]);
                bits -= 5; n++;
            }
        }
        return sb.ToString();
    }

    public static byte[] FromCode(string code)
    {
        var bytes = new List<byte>();
        int acc = 0, bits = 0, n = 0;
        foreach (var raw in code.ToUpperInvariant())
        {
            if (raw == '-' || char.IsWhiteSpace(raw)) continue;
            char c = raw == 'O' ? '0' : raw == 'I' || raw == 'L' ? '1' : raw;
            int v = Letters.IndexOf(c);
            if (v < 0) return null;
            acc = (acc << 5 | v) & 0xFFFF; bits += 5; n++;
            if (bits >= 8) { bytes.Add((byte)(acc >> (bits - 8))); bits -= 8; }
        }
        if (n != 55) return null;
        var priv = bytes.Take(32).ToArray();
        using (var s = SHA256.Create())
            return s.ComputeHash(priv).Take(2).SequenceEqual(bytes.Skip(32).Take(2)) ? priv : null;
    }
}

class Header
{
    static readonly byte[] Magic = Encoding.ASCII.GetBytes("FLOCK001");
    public const int Size = 8 + 4 + 1 + 16 + 16 + 96 + 64 + 64 + 96 + 32;
    public int Iterations; public bool InPlace;
    public byte[] Salt, Iv, ForPassword, RecoveryPub, OneTimePub, ForRecovery, Raw;

    public static Header Create(string pw, byte[] recoveryPub, bool inPlace, out byte[] keys)
    {
        keys = Crypto.Random(64);
        var h = new Header { Iterations = Crypto.Iterations, InPlace = inPlace, Salt = Crypto.Random(16), Iv = Crypto.Random(16), RecoveryPub = recoveryPub };
        h.ForPassword = Crypto.Wrap(Crypto.FromPassword(pw, h.Salt, h.Iterations), keys);
        byte[] priv;
        Crypto.NewPair(out h.OneTimePub, out priv);
        h.ForRecovery = Crypto.Wrap(Crypto.Agree(h.OneTimePub, priv, recoveryPub), keys);
        var m = new MemoryStream();
        foreach (var part in new[] { Magic, BitConverter.GetBytes(h.Iterations), new[] { (byte)(inPlace ? 1 : 0) }, h.Salt, h.Iv, h.ForPassword, h.RecoveryPub, h.OneTimePub, h.ForRecovery })
            m.Write(part, 0, part.Length);
        using (var s = SHA256.Create()) m.Write(s.ComputeHash(m.ToArray()), 0, 32);
        h.Raw = m.ToArray();
        return h;
    }

    // The unkeyed checksum tells a damaged header apart from a wrong password.
    static Header Parse(byte[] raw)
    {
        using (var s = SHA256.Create())
            if (!raw.Take(8).SequenceEqual(Magic) || !Crypto.Same(s.ComputeHash(raw, 0, Size - 32), raw.Skip(Size - 32).ToArray())) return null;
        var r = new BinaryReader(new MemoryStream(raw));
        r.ReadBytes(8);
        var h = new Header { Raw = raw, Iterations = r.ReadInt32(), InPlace = r.ReadByte() == 1, Salt = r.ReadBytes(16), Iv = r.ReadBytes(16),
            ForPassword = r.ReadBytes(96), RecoveryPub = r.ReadBytes(64), OneTimePub = r.ReadBytes(64), ForRecovery = r.ReadBytes(96) };
        return h.Iterations > 0 && h.Iterations <= 10000000 ? h : null;
    }

    static Header At(FileStream f, long pos)
    {
        if (pos < 0 || pos + Size > f.Length) return null;
        f.Position = pos;
        return Parse(new BinaryReader(f).ReadBytes(Size));
    }

    public static Header Read(string file)
    {
        using (var f = Engine.OpenRead(file))
        {
            var h = At(f, 0) ?? At(f, f.Length - Size);
            if (h == null) throw new UserError("This is not a Folder Lock file, or both copies of its header are damaged.");
            return h;
        }
    }

    public static bool HasEnd(string file) { using (var f = Engine.OpenRead(file)) return At(f, f.Length - Size) != null; }

    public byte[] KeysFromPassword(string pw)
    {
        var k = Crypto.Unwrap(Crypto.FromPassword(pw, Salt, Iterations), ForPassword);
        if (k == null) throw new WrongKey("That password is not correct.");
        return k;
    }

    public byte[] KeysFromRecovery(string code)
    {
        var priv = Crypto.FromCode(code);
        if (priv == null) throw new WrongKey("That recovery key has a typing mistake or is incomplete.");
        byte[] k = null;
        try { k = Crypto.Unwrap(Crypto.Agree(RecoveryPub, priv, OneTimePub), ForRecovery); }
        catch (CryptographicException) { } // a private key that does not belong to this file
        if (k == null) throw new WrongKey("That recovery key does not belong to this locked folder.");
        return k;
    }
}

enum Kind : byte { Folder = 0, File = 1, Junction = 2, End = 255 }

class Item
{
    public Kind Kind; public string Path = ""; public int Attr; public long Created, Modified, Length; public byte[] Link = new byte[0];

    public byte[] ToBlob()
    {
        var m = new MemoryStream();
        var w = new BinaryWriter(m, Encoding.Unicode);
        w.Write((byte)Kind); w.Write(Path.Length); w.Write(Path.ToCharArray().SelectMany(c => BitConverter.GetBytes(c)).ToArray());
        w.Write(Attr); w.Write(Created); w.Write(Modified); w.Write(Length); w.Write(Link.Length); w.Write(Link);
        return m.ToArray();
    }

    public static Item FromBlob(byte[] b)
    {
        var r = new BinaryReader(new MemoryStream(b));
        var i = new Item { Kind = (Kind)r.ReadByte() };
        var chars = new char[r.ReadInt32()];
        for (int n = 0; n < chars.Length; n++) chars[n] = (char)r.ReadUInt16();
        i.Path = new string(chars);
        i.Attr = r.ReadInt32(); i.Created = r.ReadInt64(); i.Modified = r.ReadInt64(); i.Length = r.ReadInt64(); i.Link = r.ReadBytes(r.ReadInt32());
        return i;
    }
}

class RecordWriter
{
    readonly Stream s; readonly byte[] marker; readonly byte[] buf = new byte[1 << 17];
    long pos;
    public RecordWriter(Stream s, byte[] marker) { this.s = s; this.marker = marker; }
    void Put(byte[] b, int n) { s.Write(b, 0, n); pos += n; }
    void Pad() { int n = (int)(-pos & 15); Put(new byte[16], n); }

    public void Write(Item i, Stream content)
    {
        var blob = i.ToBlob();
        Put(marker, 16); Put(BitConverter.GetBytes(blob.Length), 4); Put(blob, blob.Length);
        using (var h = new SHA256Cng())
        {
            Put(h.ComputeHash(blob), 16);
            Pad();
            if (content == null) return;
            h.Initialize();
            for (long left = i.Length; left > 0; )
            {
                int n = content.Read(buf, 0, (int)Math.Min(buf.Length, left));
                if (n == 0) throw new UserError("A file changed while it was being locked: " + i.Path);
                h.TransformBlock(buf, 0, n, null, 0);
                Put(buf, n);
                left -= n;
            }
            h.TransformFinalBlock(buf, 0, 0);
            Put(h.Hash, 32);
            Pad();
        }
    }
}

class RecordReader
{
    readonly Stream s; readonly byte[] marker; readonly bool tolerant; readonly byte[] buf = new byte[1 << 17];
    long pos;
    public bool Skipped; // tolerant mode only: something unreadable was passed over
    public RecordReader(Stream s, byte[] marker, bool tolerant) { this.s = s; this.marker = marker; this.tolerant = tolerant; }

    int Get(byte[] b, int n)
    {
        int got = 0;
        while (got < n) { int k = s.Read(b, got, n - got); if (k == 0) break; got += k; }
        pos += got;
        return got;
    }
    byte[] Get(int n) { var b = new byte[n]; return Get(b, n) == n ? b : null; }
    void Pad() { Get((int)(-pos & 15)); }

    // Null at the end of the data.
    public Item Next()
    {
        while (true)
        {
            var m = Get(16);
            if (m == null) { if (!tolerant) throw new Damaged("The locked file ends too early."); Skipped = true; return null; }
            if (m.SequenceEqual(marker))
            {
                var len = Get(4);
                int n = len == null ? -1 : BitConverter.ToInt32(len, 0);
                if (n > 0 && n < 200000)
                {
                    var blob = Get(n); var sum = Get(16);
                    Pad();
                    using (var h = new SHA256Cng())
                        if (blob != null && sum != null && h.ComputeHash(blob).Take(16).SequenceEqual(sum))
                        {
                            var i = Item.FromBlob(blob);
                            return i.Kind == Kind.End ? null : i;
                        }
                }
                else Pad();
            }
            if (!tolerant) throw new Damaged("The locked file is damaged.");
            Skipped = true;
        }
    }

    // Feeds the file's bytes to the sink; false if they do not match their checksum.
    public bool Content(long length, Action<byte[], int> sink)
    {
        using (var h = new SHA256Cng())
        {
            for (long left = length; left > 0; )
            {
                int n = Get(buf, (int)Math.Min(buf.Length, left));
                if (n == 0) return false;
                h.TransformBlock(buf, 0, n, null, 0);
                sink(buf, n);
                left -= n;
            }
            h.TransformFinalBlock(buf, 0, 0);
            var sum = Get(32);
            Pad();
            return sum != null && sum.SequenceEqual(h.Hash);
        }
    }
}

static class Engine
{
    public const string Ext = ".flock", Orig = ".flock-original", Part = ".flock-partial", Unpack = ".flock-unpacking";
    const int KeptAttributes = (int)(FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive | FileAttributes.NotContentIndexed);

    // Folders Windows expects to exist: their contents are locked, not the folder itself.
    public static List<string> Standard = new[] {
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        Environment.GetFolderPath(Environment.SpecialFolder.MyPictures), Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
        Environment.GetFolderPath(Environment.SpecialFolder.MyMusic), Native.Downloads() }.Where(p => !string.IsNullOrEmpty(p)).ToList();

    // Self-test hook: kills the program at a named moment.
    public static string CrashAt;
    static void Moment(string name) { if (CrashAt == name) { System.Diagnostics.Process.GetCurrentProcess().Kill(); Thread.Sleep(-1); } }

    static string Long(string p) { return p.StartsWith(@"\\?\") ? p : @"\\?\" + p; }
    public static string Show(string p) { return p.StartsWith(@"\\?\") ? p.Substring(4) : p; }
    static string Join(string root, string rel) { return rel == "" ? root : root + "\\" + rel; }
    static bool Exists(string p) { return File.Exists(p) || Directory.Exists(p); }
    public static bool IsStandard(string p) { return Standard.Any(k => string.Equals(k.TrimEnd('\\'), Show(p), StringComparison.OrdinalIgnoreCase)); }
    public static string StemFor(string folder, bool inPlace) { return inPlace ? folder + "\\" + Path.GetFileName(folder) : folder; }
    public static FileStream OpenRead(string p) { return new FileStream(Long(p), FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan); }
    static byte[] Marker(byte[] keys) { return Crypto.Hmac(MacKey(keys), Encoding.ASCII.GetBytes("record")).Take(16).ToArray(); }
    static byte[] MacKey(byte[] keys) { return keys.Skip(32).ToArray(); }
    static byte[] Tag(byte[] keys, HashAlgorithm h) { h.TransformFinalBlock(new byte[0], 0, 0); return Crypto.Hmac(MacKey(keys), h.Hash); }

    static bool Within(string p, string root)
    {
        return (p.TrimEnd('\\') + "\\").StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    }

    // Why this folder must not be locked, or null if it may be.
    public static string Refuse(string f)
    {
        if (f.StartsWith(@"\\")) return "Folders on a network cannot be locked.";
        if (Path.GetPathRoot(f).TrimEnd('\\') == f.TrimEnd('\\')) return "A whole drive cannot be locked.";
        if (!Directory.Exists(f)) return "That folder does not exist.";
        if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0 && IsLink(Native.GetReparse(Long(f)))) return "This is a link to another folder. Lock the real folder instead.";
        var sys = new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData,
            Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.LocalApplicationData }.Select(Environment.GetFolderPath)
            .Concat(new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData"), Settings.Dir }).Where(s => !string.IsNullOrEmpty(s)).ToList();
        if (sys.Any(s => Within(f, s) || Within(s, f))) return "Windows or your programs need this folder to work, so it cannot be locked.";
        var whole = new[] { Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.GetEnvironmentVariable("OneDrive") };
        if (whole.Any(w => !string.IsNullOrEmpty(w) && Within(w, f)) || (!IsStandard(f) && Standard.Any(k => Within(k, f))))
            return "This folder holds your Windows folders, such as Documents. Lock the folders inside it one at a time instead.";
        return null;
    }

    // "Name surrogate" tags mean the item points somewhere else; other tags (cloud sync) are ordinary files.
    static bool IsLink(byte[] reparse) { return reparse != null && (BitConverter.ToUInt32(reparse, 0) & 0x20000000) != 0; }

    // Things inside a standard folder that Windows owns.
    static bool StaysPut(FileSystemInfo e)
    {
        var hiddenSystem = FileAttributes.Hidden | FileAttributes.System;
        return e.Name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)
            || ((e.Attributes & FileAttributes.ReparsePoint) != 0 && (e.Attributes & hiddenSystem) == hiddenSystem && e is DirectoryInfo);
    }

    // Every item under root, folders before their contents.
    static List<Item> Scan(string root, bool skipWindowsItems, Progress p)
    {
        var list = new List<Item> { Describe(new DirectoryInfo(root), "", p) };
        var todo = new Stack<string>(new[] { "" });
        while (todo.Count > 0)
        {
            var rel = todo.Pop();
            foreach (var e in new DirectoryInfo(Join(root, rel)).EnumerateFileSystemInfos())
            {
                if (rel == "" && skipWindowsItems && StaysPut(e)) continue;
                var i = Describe(e, rel == "" ? e.Name : rel + "\\" + e.Name, p);
                list.Add(i);
                if (i.Kind == Kind.Folder) todo.Push(i.Path);
            }
        }
        return list;
    }

    static Item Describe(FileSystemInfo e, string rel, Progress p)
    {
        p.Tick(0);
        e.Refresh(); // folder listings can carry out-of-date sizes and dates
        var file = e as FileInfo;
        var i = new Item { Kind = file != null ? Kind.File : Kind.Folder, Path = rel, Attr = (int)e.Attributes & KeptAttributes,
            Created = e.CreationTimeUtc.ToFileTimeUtc(), Modified = e.LastWriteTimeUtc.ToFileTimeUtc(), Length = file != null ? file.Length : 0 };
        if ((e.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            var link = Native.GetReparse(e.FullName);
            if (IsLink(link))
            {
                if (BitConverter.ToUInt32(link, 0) != 0xA0000003)
                    throw new UserError("This folder contains a symbolic link, which cannot be locked:\n" + Show(e.FullName) + "\n\nRemove the link and try again.");
                i.Kind = Kind.Junction; i.Link = link; i.Length = 0;
            }
        }
        return i;
    }

    static void NeedSpace(string path, long bytes)
    {
        long free = new DriveInfo(Show(path).Substring(0, 1)).AvailableFreeSpace;
        bytes += 200L << 20;
        if (free < bytes) throw new UserError(string.Format("Not enough free space. This needs about {0:N1} GB, and the drive has {1:N1} GB free.", bytes / 1073741824.0, free / 1073741824.0));
    }

    // Virus scanners and the search index briefly hold files open.
    static void Retry(Action a)
    {
        for (int n = 0; ; n++)
        {
            try { a(); return; }
            catch (Exception e) { if (!(e is IOException || e is UnauthorizedAccessException) || n == 9) throw; Thread.Sleep(100); }
        }
    }

    static void MoveAny(string a, string b) { if (Directory.Exists(a)) Directory.Move(a, b); else File.Move(a, b); }

    // Deletes exactly the listed items, so anything that appeared later survives. Returns what could not be deleted.
    static List<string> Delete(string root, List<Item> items, Progress p)
    {
        var failed = new List<string>();
        int n = 0;
        foreach (var i in items.Where(x => x.Kind != Kind.Folder).Concat(items.Where(x => x.Kind == Kind.Folder).Reverse()))
        {
            var path = Join(root, i.Path);
            try
            {
                Retry(() =>
                {
                    if ((i.Attr & (int)FileAttributes.ReadOnly) != 0) File.SetAttributes(path, FileAttributes.Normal);
                    if (i.Kind == Kind.File) File.Delete(path); else Directory.Delete(path, false);
                });
            }
            catch (Exception e)
            {
                if (!(e is IOException || e is UnauthorizedAccessException)) throw;
                failed.Add(Show(path));
            }
            p.Tick(1);
            if (++n == 3) Moment("deleting");
        }
        return failed;
    }

    static void DeleteTree(string root, Progress p)
    {
        var failed = Delete(root, Scan(root, false, p), p);
        if (failed.Count > 0) throw new UserError("Could not delete a temporary folder:\n" + failed[0]);
    }

    // Puts the original back after a cancelled, failed or interrupted lock.
    static void Restore(string stem, bool inPlace)
    {
        var orig = stem + Orig;
        if (!Directory.Exists(orig)) return;
        var home = inPlace ? Path.GetDirectoryName(stem) : stem;
        if (!inPlace)
        {
            if (Directory.Exists(home) && !Directory.EnumerateFileSystemEntries(home).Any()) Directory.Delete(home, false);
            if (!Exists(home)) { Retry(() => Directory.Move(orig, home)); return; }
        }
        else
        {
            foreach (var e in Directory.GetFileSystemEntries(orig))
            {
                var to = Join(home, Path.GetFileName(e));
                if (!Exists(to)) Retry(() => MoveAny(e, to));
            }
            if (!Directory.EnumerateFileSystemEntries(orig).Any()) { Retry(() => Directory.Delete(orig, false)); return; }
        }
        throw new UserError("Your files are safe and unencrypted, but could not all be put back because items with the same names now exist. They are in:\n" + Show(orig));
    }

    // Tidies up after an interrupted run. True if nothing is left to do.
    public static bool Recover(string shownStem, bool inPlace, Progress p)
    {
        var stem = Long(shownStem);
        if (!Directory.Exists(Path.GetDirectoryName(stem))) return false; // drive not connected
        if (File.Exists(stem + Part)) Retry(() => File.Delete(stem + Part));
        if (File.Exists(stem + Ext))
        {
            if (Directory.Exists(stem + Unpack)) DeleteTree(stem + Unpack, p);
            return !Directory.Exists(stem + Orig); // leftovers are handled when the file is opened
        }
        Restore(stem, inPlace);
        return true;
    }

    public static bool HasLeftovers(string file) { return Directory.Exists(Long(file.Substring(0, file.Length - Ext.Length) + Orig)); }

    // Returns a warning to show, or null.
    public static string Lock(string folder, bool inPlace, string pw, byte[] recoveryPub, Progress p)
    {
        string shown = StemFor(folder, inPlace), home = Long(folder), stem = Long(shown), orig = stem + Orig, part = stem + Part, done = stem + Ext;
        if (Exists(done)) throw new UserError("There is already a locked file here:\n" + Show(done) + "\n\nUnlock or move it first.");
        if (Exists(orig)) throw new UserError("An earlier lock was interrupted. Its files are in:\n" + Show(orig));

        p.Begin("Checking the folder", 1);
        var items = Scan(home, inPlace, p);
        if (inPlace && items.Count == 1) throw new UserError("This folder is empty.");
        NeedSpace(home, items.Sum(i => i.Length + 400));

        Settings.AddPending(shown, inPlace);
        try
        {
            try
            {
                if (!inPlace) Directory.Move(home, orig);
                else
                {
                    Directory.CreateDirectory(orig);
                    foreach (var i in items.Where(x => x.Path != "" && x.Path.IndexOf('\\') < 0)) MoveAny(Join(home, i.Path), Join(orig, i.Path));
                }
            }
            catch (Exception e)
            {
                if (!(e is IOException || e is UnauthorizedAccessException)) throw;
                throw new UserError("Something in this folder is in use. Close any programs or windows using it and try again.\n\n" + e.Message.Replace(@"\\?\", ""));
            }
            Moment("staged");

            items = Scan(orig, false, p); // again, now that nothing else is likely to touch it
            byte[] keys;
            var header = Header.Create(pw, recoveryPub, inPlace, out keys);
            p.Begin("Encrypting", items.Sum(i => i.Length + 200));
            Encrypt(orig, items, part, header, keys, p);
            Moment("encrypted");

            p.Begin("Checking the encrypted copy", new FileInfo(part).Length);
            using (var f = new Native.UncachedReader(part))
                if (Compare(f, new FileInfo(part).Length, header, keys, orig, false, p) != items.Count)
                    throw new UserError("The encrypted copy did not match the original, so nothing was locked.");
            Moment("verified");
            p.Tick(0);
            p.CanCancel = false;
            Native.MoveDurably(part, done);
        }
        catch
        {
            if (File.Exists(part)) Retry(() => File.Delete(part));
            Restore(stem, inPlace);
            Settings.RemovePending(shown);
            throw;
        }
        Moment("renamed");
        p.Begin("Removing the unencrypted original", items.Count);
        var failed = Delete(orig, items, p);
        if (failed.Count > 0)
            return "The folder is locked, but " + failed.Count + " unencrypted item(s) could not be removed. The first is:\n" + failed[0] + "\n\nOpen the locked file to try again.";
        Settings.RemovePending(shown);
        return null;
    }

    static void Encrypt(string root, List<Item> items, string to, Header header, byte[] keys, Progress p)
    {
        using (var f = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
        using (var hash = new SHA256Cng())
        using (var aes = Crypto.NewAes(keys.Take(32).ToArray(), header.Iv))
        using (var enc = aes.CreateEncryptor())
        {
            var hs = new HashStream(f, hash, p);
            hs.Write(header.Raw, 0, Header.Size);
            var cs = new CryptoStream(hs, enc, CryptoStreamMode.Write);
            var bs = new BufferedStream(cs, 1 << 20);
            var w = new RecordWriter(bs, Marker(keys));
            int n = 0;
            foreach (var i in items)
            {
                if (i.Kind == Kind.File) using (var src = OpenRead(Join(root, i.Path))) w.Write(i, src);
                else w.Write(i, null);
                if (++n == 3) Moment("encrypting");
            }
            w.Write(new Item { Kind = Kind.End }, null);
            bs.Flush();
            cs.FlushFinalBlock();
            f.Write(Tag(keys, hash), 0, 32);
            f.Write(header.Raw, 0, Header.Size);
            f.Flush(true);
        }
    }

    static long BodyLength(long fileLength) { return fileLength - 2 * Header.Size - 32; }

    // Checks the whole file against its tag and the originals. Returns how many items were found in root.
    static int Compare(Stream f, long length, Header header, byte[] keys, string root, bool allowMissing, Progress p)
    {
        int found = 0;
        using (var hash = new SHA256Cng())
        using (var aes = Crypto.NewAes(keys.Take(32).ToArray(), header.Iv))
        using (var dec = aes.CreateDecryptor())
        {
            var hs = new HashStream(f, hash, p, Header.Size + BodyLength(length));
            var start = new BinaryReader(hs).ReadBytes(Header.Size);
            var bs = new BufferedStream(new CryptoStream(hs, dec, CryptoStreamMode.Read), 1 << 20);
            var r = new RecordReader(bs, Marker(keys), false);
            var other = new byte[1 << 17];
            for (Item i; (i = r.Next()) != null; )
            {
                var path = Join(root, i.Path);
                bool here = i.Kind == Kind.File ? File.Exists(path) : Directory.Exists(path);
                if (!here && !allowMissing) throw new UserError("An item disappeared while locking: " + i.Path);
                bool same = true;
                if (i.Kind == Kind.File)
                {
                    using (var o = here ? OpenRead(path) : null)
                    {
                        same = o == null || o.Length == i.Length;
                        same &= r.Content(i.Length, (b, n) =>
                        {
                            if (o == null || !same) return;
                            int got = 0;
                            while (got < n) { int k = o.Read(other, got, n - got); if (k == 0) break; got += k; }
                            same = got == n;
                            for (int x = 0; same && x < n; x++) same = b[x] == other[x];
                        });
                    }
                }
                else if (here && i.Kind == Kind.Junction) same = i.Link.SequenceEqual(Native.GetReparse(path) ?? new byte[0]);
                if (!same) throw new UserError("The encrypted copy does not match the original: " + i.Path);
                if (here) found++;
            }
            var rest = new byte[1 << 16];
            while (hs.Read(rest, 0, rest.Length) > 0) { }
            var end = new BinaryReader(f).ReadBytes(32 + Header.Size);
            if (!start.SequenceEqual(header.Raw) || end.Length != 32 + Header.Size || !Crypto.Same(end.Take(32).ToArray(), Tag(keys, hash)) || !end.Skip(32).SequenceEqual(header.Raw))
                throw new Damaged("The encrypted copy was not written correctly.");
        }
        return found;
    }

    static void CheckWhole(string file, Header header, byte[] keys, Progress p)
    {
        using (var f = OpenRead(file))
        using (var hash = new SHA256Cng())
        {
            const string msg = "This locked file is damaged.";
            if (BodyLength(f.Length) < 16) throw new Damaged(msg);
            p.Begin("Checking the locked file", f.Length);
            var hs = new HashStream(f, hash, p, Header.Size + BodyLength(f.Length));
            var start = new BinaryReader(hs).ReadBytes(Header.Size);
            var buf = new byte[1 << 20];
            while (hs.Read(buf, 0, buf.Length) > 0) { }
            var end = new BinaryReader(f).ReadBytes(32 + Header.Size);
            if (!start.SequenceEqual(header.Raw) || !end.Skip(32).SequenceEqual(header.Raw) || !Crypto.Same(end.Take(32).ToArray(), Tag(keys, hash))) throw new Damaged(msg);
        }
    }

    static bool SafePath(string rel)
    {
        return rel == "" || rel.Split('\\').All(part => part != "" && part != "." && part != ".." && part.IndexOfAny(new[] { '/', ':', '\0' }) < 0);
    }

    // Writes everything readable into a new folder. Returns the number of problems (always 0 unless tolerant).
    static int Extract(string file, Header header, byte[] keys, string root, bool tolerant, Progress p)
    {
        int problems = 0;
        var made = new List<Item>();
        using (var f = OpenRead(file))
        using (var hash = new SHA256Cng())
        using (var aes = Crypto.NewAes(keys.Take(32).ToArray(), header.Iv))
        using (var dec = aes.CreateDecryptor())
        {
            // A cut-off file has no trailer, so everything after the header may be data.
            long body = !tolerant || Header.HasEnd(file) ? BodyLength(f.Length) : f.Length - Header.Size;
            f.Position = Header.Size;
            p.Begin(tolerant ? "Recovering files" : "Decrypting", body);
            var bs = new BufferedStream(new CryptoStream(new HashStream(f, hash, p, body & ~15L), dec, CryptoStreamMode.Read), 1 << 20);
            var r = new RecordReader(bs, Marker(keys), tolerant);
            Directory.CreateDirectory(root);
            int n = 0;
            for (Item i; (i = r.Next()) != null; )
            {
                if (!SafePath(i.Path)) throw new UserError("The locked file contains an unsafe path, so it was not opened.");
                var path = Join(root, i.Path);
                if (tolerant && i.Path != "") Directory.CreateDirectory(Path.GetDirectoryName(path));
                if (i.Kind == Kind.Folder) Directory.CreateDirectory(path);
                else if (i.Kind == Kind.File)
                {
                    bool ok;
                    using (var o = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096))
                        ok = r.Content(i.Length, (b, k) => o.Write(b, 0, k));
                    if (!ok)
                    {
                        if (!tolerant) throw new Damaged("This locked file is damaged.");
                        problems++;
                        File.Move(path, path + ".damaged");
                        i.Path += ".damaged";
                    }
                }
                made.Add(i);
                if (++n == 3) Moment("unpacking");
            }
            if (r.Skipped) problems++;
        }

        // Links last, so nothing can be written through them. Folder dates last of all, as adding items changes them.
        foreach (var i in made.Where(x => x.Kind == Kind.Junction))
        {
            Directory.CreateDirectory(Join(root, i.Path));
            Native.SetReparse(Join(root, i.Path), i.Link);
        }
        var files = made.Where(x => x.Kind == Kind.File).ToList();
        p.Begin("Saving to the drive", files.Count);
        try
        {
            // Flushing one file at a time is many times slower.
            Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
            {
                var path = Join(root, i.Path);
                using (var o = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.Read, 1)) o.Flush(true);
                Stamp(path, i);
                p.Tick(1);
            });
        }
        catch (AggregateException e) { throw e.InnerExceptions[0]; }
        foreach (var i in made.Where(x => x.Kind == Kind.Folder).Reverse()) Stamp(Join(root, i.Path), i);
        return problems;
    }

    static void Stamp(string path, Item i)
    {
        Retry(() =>
        {
            if (i.Kind == Kind.File) { File.SetCreationTimeUtc(path, DateTime.FromFileTimeUtc(i.Created)); File.SetLastWriteTimeUtc(path, DateTime.FromFileTimeUtc(i.Modified)); }
            else { Directory.SetCreationTimeUtc(path, DateTime.FromFileTimeUtc(i.Created)); Directory.SetLastWriteTimeUtc(path, DateTime.FromFileTimeUtc(i.Modified)); }
            int attr = i.Attr & KeptAttributes;
            File.SetAttributes(path, attr == 0 ? FileAttributes.Normal : (FileAttributes)attr);
        });
    }

    static string Unused(string path)
    {
        var p = path;
        for (int n = 2; Exists(p); n++) p = path + " " + n;
        return p;
    }

    // Deletes what an interrupted lock left behind, but only if the locked file really holds all of it.
    public static void FinishLocking(string file, Header header, byte[] keys, Progress p)
    {
        var shown = file.Substring(0, file.Length - Ext.Length);
        var orig = Long(shown) + Orig;
        var items = Scan(orig, false, p);
        using (var f = OpenRead(file))
        {
            p.Begin("Checking the locked file", f.Length);
            if (Compare(f, f.Length, header, keys, orig, true, p) != items.Count)
                throw new UserError("The leftover folder holds files that are not in the locked file, so nothing was deleted:\n" + Show(orig));
        }
        p.CanCancel = false;
        p.Begin("Removing the unencrypted original", items.Count);
        var failed = Delete(orig, items, p);
        if (failed.Count > 0) throw new UserError("Some unencrypted items could not be removed. The first is:\n" + failed[0]);
        Settings.RemovePending(shown);
    }

    // Returns a message to show, or null.
    public static string Unlock(string file, Header header, byte[] keys, Progress p)
    {
        string shown = file.Substring(0, file.Length - Ext.Length), stem = Long(shown), home = Path.GetDirectoryName(stem), unpack = stem + Unpack;
        bool inPlace = header.InPlace && IsStandard(home);
        if (!inPlace && Exists(stem)) throw new UserError("Something with this name already exists:\n" + shown + "\n\nRename or move it, then try again.");
        NeedSpace(stem, new FileInfo(Long(file)).Length);
        CheckWhole(file, header, keys, p);
        if (HasLeftovers(file)) { FinishLocking(file, header, keys, p); p.CanCancel = true; }

        Settings.AddPending(shown, inPlace);
        string message = null;
        try
        {
            if (Directory.Exists(unpack)) DeleteTree(unpack, p);
            Extract(file, header, keys, unpack, false, p);
            p.CanCancel = false;
        }
        catch
        {
            p.Cancel = false;
            if (Directory.Exists(unpack)) DeleteTree(unpack, p);
            Settings.RemovePending(shown);
            throw;
        }
        Moment("unpacked");
        if (!inPlace) Retry(() => Directory.Move(unpack, stem));
        else
        {
            var names = Directory.GetFileSystemEntries(unpack).Select(Path.GetFileName).ToList();
            if (names.Any(n => Exists(Join(home, n))))
            {
                var to = Unused(stem + " (unlocked)");
                Retry(() => Directory.Move(unpack, to));
                message = "Some items with the same names already exist here, so your unlocked files are in:\n" + Show(to);
            }
            else
            {
                foreach (var n in names) { Retry(() => MoveAny(Join(unpack, n), Join(home, n))); Moment("moving"); }
                Retry(() => { File.SetAttributes(unpack, FileAttributes.Normal); Directory.Delete(unpack, false); });
            }
        }
        Moment("moved");
        try { Retry(() => { File.SetAttributes(Long(file), FileAttributes.Normal); File.Delete(Long(file)); }); }
        catch (Exception e)
        {
            if (!(e is IOException || e is UnauthorizedAccessException)) throw;
            message = (message == null ? "" : message + "\n\n") + "Your files are unlocked, but the locked copy could not be deleted:\n" + file;
        }
        Settings.RemovePending(shown);
        return message;
    }

    // For damaged files: saves what it can and leaves the locked file alone.
    public static string Salvage(string file, Header header, byte[] keys, Progress p)
    {
        var to = Unused(Long(file.Substring(0, file.Length - Ext.Length)) + " (recovered)");
        NeedSpace(to, new FileInfo(Long(file)).Length);
        int problems = Extract(file, header, keys, to, true, p);
        return "Readable files were saved to:\n" + Show(to) + (problems == 0 ? "\n\nNo file was found to be damaged."
            : "\n\nSome data could not be read. Files ending in .damaged are incomplete or altered, and others may be missing.") + "\n\nThe locked file was kept.";
    }
}

// Plain text beside the program. Nothing in it can open a locked folder.
static class Settings
{
    public static string Dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
    static string FilePath { get { return Path.Combine(Dir, "settings.txt"); } }
    static byte[] salt = Crypto.Random(16);
    static int iterations = Crypto.Iterations;
    static readonly List<string> passwords = new List<string>();
    public static readonly List<string> Pending = new List<string>(); // "0|path" or "1|path" (1 = contents locked in place)
    public static byte[] RecoveryPub;

    public static void Load()
    {
        passwords.Clear(); Pending.Clear(); RecoveryPub = null; salt = Crypto.Random(16); iterations = Crypto.Iterations;
        if (!File.Exists(FilePath)) return;
        foreach (var line in File.ReadAllLines(FilePath))
        {
            int at = line.IndexOf('=');
            if (at < 0) continue;
            string k = line.Substring(0, at), v = line.Substring(at + 1);
            if (k == "salt") salt = Convert.FromBase64String(v);
            else if (k == "iterations") iterations = int.Parse(v);
            else if (k == "password") passwords.Add(v);
            else if (k == "recovery") RecoveryPub = Convert.FromBase64String(v);
            else if (k == "pending") Pending.Add(v);
        }
    }

    static void Save()
    {
        var lines = new List<string> { "salt=" + Convert.ToBase64String(salt), "iterations=" + iterations };
        lines.AddRange(passwords.Select(p => "password=" + p));
        if (RecoveryPub != null) lines.Add("recovery=" + Convert.ToBase64String(RecoveryPub));
        lines.AddRange(Pending.Select(p => "pending=" + p));
        var bytes = Encoding.UTF8.GetBytes(string.Join("\r\n", lines) + "\r\n");
        using (var f = new FileStream(FilePath + ".new", FileMode.Create)) { f.Write(bytes, 0, bytes.Length); f.Flush(true); }
        if (File.Exists(FilePath)) File.Replace(FilePath + ".new", FilePath, null); else File.Move(FilePath + ".new", FilePath);
    }

    static string Fingerprint(string pw) { return Convert.ToBase64String(Crypto.FromPassword(pw, salt, iterations)); }
    public static bool HasPasswords { get { return passwords.Count > 0; } }
    public static bool Knows(string pw) { return passwords.Contains(Fingerprint(pw)); }
    public static void Remember(string pw) { var f = Fingerprint(pw); if (!passwords.Contains(f)) { passwords.Add(f); Save(); } }
    public static void SetRecovery(byte[] pub) { RecoveryPub = pub; Save(); }
    public static void AddPending(string stem, bool inPlace) { RemovePending(stem); Pending.Add((inPlace ? "1|" : "0|") + stem); Save(); }
    public static void RemovePending(string stem) { if (Pending.RemoveAll(p => p.Substring(2).Equals(stem, StringComparison.OrdinalIgnoreCase)) > 0) Save(); }
}
