// FolderLock.exe --selftest            round-trip, tamper, crash and recovery tests in a new temp folder
//                --selftest killed     only tests whose name contains "killed"; "!killed" runs the others
// FolderLock.exe --selftest-big DIR    locks and unlocks DIR with timings, checking contents and memory use
// FolderLock.exe --selftest-crash ...  child process used by --selftest
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

static class SelfTest
{
    const string Pw = "correct horse \u30d1\u30b9";
    static string root;
    static int passed, failed;
    static byte[] pub, priv;
    static string filter = "";

    public static int Run(string[] a)
    {
        Crypto.Iterations = 1000; // one test below uses the real count
        if (a[0] == "--selftest-crash") return Crash(a);
        if (a[0] == "--selftest" && a.Length > 1) filter = a[1];
        root = Path.Combine(a[0] == "--selftest-big" ? Path.GetDirectoryName(Path.GetFullPath(a[1])) : Path.GetTempPath(), "FolderLockTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Settings.Dir = root;
        Settings.Load();
        Crypto.NewPair(out pub, out priv);
        try
        {
            if (a[0] == "--selftest-big") Big(Path.GetFullPath(a[1])); else All();
        }
        finally { Wipe(root); }
        Console.WriteLine("{0} passed, {1} failed", passed, failed);
        return failed == 0 ? 0 : 1;
    }

    static void Test(string name, Action t)
    {
        if (filter.StartsWith("!") ? name.Contains(filter.Substring(1)) : !name.Contains(filter)) return;
        try { t(); passed++; Console.WriteLine("ok    " + name); }
        catch (Exception e) { failed++; Console.WriteLine("FAIL  " + name + "\n      " + e.ToString().Replace("\n", "\n      ")); }
    }
    static void Check(bool ok, string what) { if (!ok) throw new Exception("expected: " + what); }
    static void SameAs(string before, string dir, string what)
    {
        var after = Snap(dir);
        if (after == before) return;
        var a = before.Split('\n'); var b = after.Split('\n');
        throw new Exception("expected: " + what + "\n  before: " + string.Join("\n          ", a.Except(b).Take(3)) + "\n  after:  " + string.Join("\n          ", b.Except(a).Take(3)));
    }
    static void Throws<T>(Action t) where T : Exception
    {
        try { t(); } catch (T) { return; }
        throw new Exception("expected " + typeof(T).Name);
    }

    static void Wipe(string d)
    {
        foreach (var e in new DirectoryInfo(@"\\?\" + d).GetFileSystemInfos())
        {
            bool link = (e.Attributes & FileAttributes.ReparsePoint) != 0;
            e.Attributes = FileAttributes.Normal;
            if (e is DirectoryInfo && !link) Wipe(e.FullName.Substring(4)); else e.Delete();
        }
        Directory.Delete(@"\\?\" + d, false);
    }

    static string Make(string name)
    {
        string d = Path.Combine(root, name), l = @"\\?\" + d;
        Directory.CreateDirectory(l + @"\a\b\empty");
        File.WriteAllText(l + @"\a\one.txt", "one");
        File.WriteAllBytes(l + @"\a\b\zero.bin", new byte[0]);
        var rnd = new byte[300001]; new Random(7).NextBytes(rnd);
        File.WriteAllBytes(l + @"\big.bin", rnd);
        File.WriteAllText(l + "\\\u30bb\u30e9\u30d4\u30b9\u30c8 \u00e9 \ud83d\ude00.txt", "unicode");
        for (int n = 0; n < 16; n++) File.WriteAllBytes(l + @"\a\len" + n, new byte[n]);
        var deep = l + "\\" + string.Join("\\", Enumerable.Repeat(new string('d', 60), 7));
        Directory.CreateDirectory(deep);
        File.WriteAllText(deep + @"\deep.txt", "deep");
        File.WriteAllText(l + @"\ro.txt", "read only");
        File.SetLastWriteTimeUtc(l + @"\ro.txt", new DateTime(2001, 2, 3, 4, 5, 6, DateTimeKind.Utc));
        File.SetCreationTimeUtc(l + @"\ro.txt", new DateTime(2000, 2, 3, 4, 5, 6, DateTimeKind.Utc));
        File.SetAttributes(l + @"\ro.txt", FileAttributes.ReadOnly | FileAttributes.Hidden);
        Directory.SetLastWriteTimeUtc(l + @"\a\b", new DateTime(2002, 2, 3, 4, 5, 6, DateTimeKind.Utc));
        return d;
    }

    // Everything that must survive: names, attributes, dates, contents, links.
    static string Snap(string d) { var sb = new StringBuilder(); Snap(@"\\?\" + d, "", sb); return sb.ToString(); }
    static void Snap(string d, string rel, StringBuilder sb)
    {
        foreach (var e in new DirectoryInfo(d).GetFileSystemInfos().OrderBy(x => x.Name, StringComparer.Ordinal))
        {
            e.Refresh();
            // Windows sets Archive ("needs backup") whenever a file is moved.
            sb.Append(rel + e.Name + "|" + (e.Attributes & ~FileAttributes.Normal & ~FileAttributes.Archive) + "|" + e.LastWriteTimeUtc.Ticks + "|" + e.CreationTimeUtc.Ticks + "|");
            if ((e.Attributes & FileAttributes.ReparsePoint) != 0) { sb.AppendLine("link " + Convert.ToBase64String(Native.GetReparse(e.FullName))); continue; }
            if (e is DirectoryInfo) { sb.AppendLine(); Snap(e.FullName, rel + e.Name + "\\", sb); continue; }
            using (var s = new SHA256Cng()) using (var f = File.OpenRead(e.FullName)) sb.AppendLine(Convert.ToBase64String(s.ComputeHash(f)));
        }
    }

    static string LockIt(string d, bool inPlace = false, string pw = Pw) { Engine.Lock(d, inPlace, pw, pub, new Progress()); return Engine.StemFor(d, inPlace) + ".flock"; }
    static string OpenIt(string f, string pw = Pw) { var h = Header.Read(f); return Engine.Unlock(f, h, h.KeysFromPassword(pw), new Progress()); }
    static void Flip(string f, long at) { using (var s = new FileStream(f, FileMode.Open)) { s.Position = at; int b = s.ReadByte(); s.Position = at; s.WriteByte((byte)(b ^ 1)); } }
    static void NoTemps(string dir) { Check(!Directory.GetFileSystemEntries(dir).Any(e => e.Contains(".flock-")), "no temporary items left"); Check(Settings.Pending.Count == 0, "nothing pending"); }

    static void All()
    {
        Test("round trip keeps contents, dates, attributes, long and unicode names", () =>
        {
            var d = Make("rt"); var before = Snap(d);
            var f = LockIt(d);
            Check(!Directory.Exists(d) && File.Exists(f), "only the locked file remains");
            NoTemps(root);
            Check(!Encoding.Unicode.GetString(File.ReadAllBytes(f)).Contains("one.txt"), "file names are not readable");
            OpenIt(f);
            SameAs(before, d, "identical after unlocking");
            Check(!File.Exists(f), "locked file removed");
            NoTemps(root);
        });
        Test("real password strength setting works", () =>
        {
            Crypto.Iterations = 600000;
            var t = Stopwatch.StartNew();
            try { var d = Make("it"); var f = LockIt(d); Check(Header.Read(f).Iterations == 600000, "600,000 rounds"); OpenIt(f); }
            finally { Crypto.Iterations = 1000; }
            Console.WriteLine("      two key derivations: " + t.ElapsedMilliseconds + " ms");
        });
        Test("wrong password is rejected and changes nothing", () =>
        {
            var f = LockIt(Make("wp")); var b = File.ReadAllBytes(f);
            Throws<WrongKey>(() => OpenIt(f, "nope"));
            Check(File.ReadAllBytes(f).SequenceEqual(b), "file untouched");
        });
        Test("recovery key works alone, another person's does not, typos are caught", () =>
        {
            var d = Make("rk"); var before = Snap(d); var f = LockIt(d); var h = Header.Read(f);
            byte[] pub2, priv2; Crypto.NewPair(out pub2, out priv2);
            Throws<WrongKey>(() => h.KeysFromRecovery(Crypto.ToCode(priv2)));
            var code = Crypto.ToCode(priv);
            Check(code.Length == 65, "55 characters in 11 groups");
            Throws<WrongKey>(() => h.KeysFromRecovery((code[0] == '2' ? "3" : "2") + code.Substring(1)));
            Throws<WrongKey>(() => h.KeysFromRecovery(code.Substring(5)));
            Engine.Unlock(f, h, h.KeysFromRecovery(code.ToLower().Replace("-", " ").Replace('0', 'o').Replace('1', 'l')), new Progress());
            SameAs(before, d, "identical");
        });
        Test("recovery codes survive 200 random keys", () =>
        {
            for (int n = 0; n < 200; n++) { var k = Crypto.Random(32); Check(Crypto.FromCode(Crypto.ToCode(k)).SequenceEqual(k), "same key back"); }
        });
        Test("password memory: known, unknown, reloaded, missing file", () =>
        {
            var f = LockIt(Make("pm1"), false, "first pw");
            Settings.Remember("first pw"); Settings.Remember("second pw"); Settings.SetRecovery(pub);
            Settings.Load();
            Check(Settings.Knows("first pw") && Settings.Knows("second pw") && !Settings.Knows("third"), "knows only used passwords");
            Check(Settings.RecoveryPub.SequenceEqual(pub), "recovery public key kept");
            var text = File.ReadAllText(Path.Combine(root, "settings.txt"));
            Check(!text.Contains("first") && !text.Contains(Crypto.ToCode(priv)) && !text.Contains(Convert.ToBase64String(priv)), "no secrets in settings");
            Throws<WrongKey>(() => OpenIt(f, "second pw"));
            File.Delete(Path.Combine(root, "settings.txt")); Settings.Load();
            OpenIt(f, "first pw");
        });
        Test("altered or cut-off files are refused and kept", () =>
        {
            var f = LockIt(Make("tam")); var good = File.ReadAllBytes(f);
            foreach (var at in new long[] { 0, 20, Header.Size + 5, good.Length / 2, good.Length - Header.Size - 10, good.Length - 5 })
            {
                File.WriteAllBytes(f, good); Flip(f, at);
                var bad = File.ReadAllBytes(f);
                Throws<Damaged>(() => OpenIt(f));
                Check(File.ReadAllBytes(f).SequenceEqual(bad), "file untouched");
            }
            foreach (var len in new[] { good.Length - 1, good.Length / 2, Header.Size + 3 })
            {
                File.WriteAllBytes(f, good.Take(len).ToArray());
                Throws<Damaged>(() => OpenIt(f));
            }
            NoTemps(root);
            File.WriteAllBytes(f, good); OpenIt(f);
        });
        Test("damaged files give back everything readable", () =>
        {
            var d = Path.Combine(root, "sal"); Directory.CreateDirectory(d);
            for (int n = 0; n < 200; n++) File.WriteAllText(d + "\\f" + n.ToString("000"), new string('x', 1000) + n);
            var f = LockIt(d); var good = File.ReadAllBytes(f);
            Func<int> intact = () =>
            {
                var h = Header.Read(f); Engine.Salvage(f, h, h.KeysFromPassword(Pw), new Progress());
                var o = d + " (recovered)";
                int n = Directory.GetFiles(o).Count(x => !x.EndsWith(".damaged") && File.ReadAllText(x) == new string('x', 1000) + int.Parse(Path.GetFileName(x).Substring(1)));
                Wipe(o); return n;
            };
            for (int step = 0; step < 90; step++) // hits both contents and record headers
            {
                File.WriteAllBytes(f, good); Flip(f, good.Length / 2 + step * 16);
                Check(intact() >= 198, "at most two files lost to one bad byte");
            }
            File.WriteAllBytes(f, good); Flip(f, 30); Check(intact() == 200, "all files with a damaged first header");
            File.WriteAllBytes(f, good); Flip(f, good.Length - 30); Check(intact() == 200, "all files with a damaged last header");
            File.WriteAllBytes(f, good.Take(good.Length / 2 + 7).ToArray()); int half = intact(); Check(half > 95 && half < 105, "half the files from half the file, got " + half);
            Check(File.Exists(f), "locked file kept");
        });
        Test("junctions come back as links, targets untouched", () =>
        {
            var target = Make("jt"); var before = Snap(target);
            var d = Make("j");
            Process.Start(new ProcessStartInfo("cmd", "/c mklink /J \"" + d + "\\link\" \"" + target + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }).WaitForExit();
            var linkBefore = Native.GetReparse(d + "\\link");
            var f = LockIt(d);
            SameAs(before, target, "target intact after locking");
            OpenIt(f);
            Check(Native.GetReparse(d + "\\link").SequenceEqual(linkBefore) && File.Exists(d + "\\link\\big.bin"), "link works");
            SameAs(before, target, "target intact after unlocking");
        });
        Test("standard folder: contents locked in place, Windows items stay", () =>
        {
            var d = Make("Docs"); File.WriteAllText(d + "\\desktop.ini", "x"); Engine.Standard.Add(d);
            var before = Snap(d);
            var f = LockIt(d, true);
            Check(Directory.GetFileSystemEntries(d).Select(Path.GetFileName).OrderBy(x => x).SequenceEqual(new[] { "desktop.ini", "Docs.flock" }), "only two items");
            OpenIt(f);
            SameAs(before, d, "identical");
            LockIt(d, true);
            File.WriteAllText(d + "\\big.bin", "newer");
            Check(OpenIt(f).Contains("Docs (unlocked)"), "told where the files went");
            Check(File.ReadAllText(d + "\\big.bin") == "newer" && new FileInfo(d + "\\Docs (unlocked)\\big.bin").Length == 300001, "both kept");
            NoTemps(d);
        });
        Test("moved standard-folder lock opens as a normal folder", () =>
        {
            var d = Make("Mv"); Engine.Standard.Add(d);
            var f = LockIt(d, true); var to = Path.Combine(root, "elsewhere.flock");
            File.Move(f, to); OpenIt(to);
            Check(File.Exists(Path.Combine(root, "elsewhere", "big.bin")), "unlocked beside the file");
        });
        foreach (var inPlace in new[] { false, true })
        {
            var tag = inPlace ? " (standard folder)" : "";
            Test("file in use: nothing changes" + tag, () =>
            {
                var d = Make("use" + inPlace); var before = Snap(d);
                using (File.Open(d + "\\a\\one.txt", FileMode.Open, FileAccess.Read, FileShare.Read)) Throws<UserError>(() => LockIt(d, inPlace));
                SameAs(before, d, "identical"); NoTemps(root); NoTemps(d);
            });
            Test("cancel at any point: nothing changes" + tag, () =>
            {
                var d = Make("can" + inPlace); var before = Snap(d);
                foreach (var stage in new[] { "Checking the folder", "Encrypting", "Checking the encrypted copy" })
                {
                    Throws<OperationCanceledException>(() => Engine.Lock(d, inPlace, Pw, pub, new CancelAt(stage)));
                    SameAs(before, d, "identical after " + stage); NoTemps(root); NoTemps(d);
                }
                if (inPlace) Engine.Standard.Add(d);
                var f = LockIt(d, inPlace); var h = Header.Read(f);
                foreach (var stage in new[] { "Checking the locked file", "Decrypting", "Saving to the drive" })
                {
                    Throws<OperationCanceledException>(() => Engine.Unlock(f, h, h.KeysFromPassword(Pw), new CancelAt(stage)));
                    Check(File.Exists(f), "still locked"); NoTemps(root); NoTemps(Path.GetDirectoryName(f));
                }
                OpenIt(f); SameAs(before, d, "identical at the end");
            });
            foreach (var at in new[] { "staged", "encrypting", "encrypted", "verified", "renamed", "deleting" }) CrashTest("lock", at, inPlace);
            foreach (var at in inPlace ? new[] { "unpacking", "unpacked", "moving", "moved" } : new[] { "unpacking", "unpacked", "moved" }) CrashTest("unlock", at, inPlace);
        }
        Test("leftovers that differ from the locked file are never deleted", () =>
        {
            var d = Make("lo"); var f = LockIt(d); var o = d + Engine.Orig;
            Directory.CreateDirectory(o); File.WriteAllText(o + "\\new.txt", "only copy");
            Throws<UserError>(() => OpenIt(f));
            File.Delete(o + "\\new.txt"); File.WriteAllText(o + "\\big.bin", "different");
            Throws<UserError>(() => OpenIt(f));
            Check(File.ReadAllText(o + "\\big.bin") == "different" && File.Exists(f), "both kept");
        });
        Test("never overwrites an existing folder or locked file", () =>
        {
            var d = Make("ov"); var f = LockIt(d);
            Directory.CreateDirectory(d); File.WriteAllText(d + "\\x", "x");
            Throws<UserError>(() => OpenIt(f)); Throws<UserError>(() => LockIt(d));
            Check(File.ReadAllText(d + "\\x") == "x" && File.Exists(f), "both kept");
        });
        Test("refuses system folders, allows personal ones", () =>
        {
            var up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            foreach (var bad in new[] { "C:\\", "C:\\Users", up, up + "\\AppData", up + "\\AppData\\Local\\Temp", "C:\\Windows", "C:\\Windows\\System32", "C:\\Program Files", "\\\\server\\share", up + "\\nope-not-here" })
                Check(Engine.Refuse(bad) != null, "refuse " + bad);
            var saved = Settings.Dir; Settings.Dir = "C:\\nowhere";
            foreach (var ok in new[] { Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.MyPictures, Environment.SpecialFolder.MyVideos }.Select(Environment.GetFolderPath))
                Check(Engine.Refuse(ok) == null && Engine.IsStandard(ok), "allow " + ok);
            Settings.Dir = saved;
        });
    }

    class CancelAt : Progress
    {
        readonly string at;
        public CancelAt(string at) { this.at = at; new System.Threading.Thread(Watch) { IsBackground = true }.Start(); }
        void Watch() { while (Stage != at) System.Threading.Thread.Yield(); Cancel = true; }
    }

    static void CrashTest(string op, string at, bool inPlace)
    {
        Test("killed while: " + op + ", " + at + (inPlace ? " (standard folder)" : ""), () =>
        {
            var d = Make("cr-" + op + "-" + at + "-" + inPlace); var before = Snap(d);
            if (inPlace) Engine.Standard.Add(d);
            string stem = Engine.StemFor(d, inPlace), f = stem + ".flock";
            if (op == "unlock") LockIt(d, inPlace);
            var c = Process.Start(new ProcessStartInfo(typeof(SelfTest).Assembly.Location,
                "--selftest-crash " + op + " " + at + " \"" + d + "\" " + inPlace + " \"" + root + "\" " + Convert.ToBase64String(pub)) { UseShellExecute = false });
            c.WaitForExit();
            Check(c.ExitCode == -1, "the child was killed, not finished (exit " + c.ExitCode + ")");

            Settings.Load();
            Check(Settings.Pending.Count == 1, "the interrupted job was noted");
            if (Engine.Recover(stem, inPlace, new Progress())) Settings.RemovePending(stem);
            if (op == "unlock" && (at == "moved" || at == "moving"))
            {
                // Both copies exist; unlocking again must not overwrite the first.
                Check(File.Exists(f), "locked file kept");
                if (!inPlace) { SameAs(before, d, "unlocked copy complete"); Throws<UserError>(() => OpenIt(f)); File.Delete(f); return; }
                OpenIt(f);
                var again = d + "\\" + Path.GetFileName(d) + " (unlocked)";
                SameAs(before, again, "complete second copy");
                return;
            }
            if (File.Exists(f)) OpenIt(f);
            SameAs(before, d, "identical after recovery");
            NoTemps(root); NoTemps(d);
        });
    }

    static int Crash(string[] a)
    {
        string op = a[1], d = a[3]; bool inPlace = bool.Parse(a[4]);
        Settings.Dir = a[5]; Settings.Load(); pub = Convert.FromBase64String(a[6]);
        if (inPlace) Engine.Standard.Add(d);
        Engine.CrashAt = a[2];
        if (op == "lock") LockIt(d, inPlace); else OpenIt(Engine.StemFor(d, inPlace) + ".flock");
        return 0;
    }

    static void Big(string d)
    {
        Test("large folder " + d, () =>
        {
            var before = Snap(d);
            var p = new Progress(); var t = Stopwatch.StartNew(); var last = "";
            using (new System.Threading.Timer(_ => { if (p.Stage != last) { last = p.Stage; Console.WriteLine("      {0,6:N1}s  {1}", t.Elapsed.TotalSeconds, last); } }, null, 0, 20))
            {
                Engine.Lock(d, false, Pw, pub, p);
                Console.WriteLine("      {0,6:N1}s  locked, {1:N0} bytes", t.Elapsed.TotalSeconds, new FileInfo(d + ".flock").Length);
                p = new Progress(); var h = Header.Read(d + ".flock");
                Engine.Unlock(d + ".flock", h, h.KeysFromPassword(Pw), p);
                Console.WriteLine("      {0,6:N1}s  unlocked", t.Elapsed.TotalSeconds);
            }
            SameAs(before, d, "identical");
            Console.WriteLine("      peak memory {0:N0} MB", Process.GetCurrentProcess().PeakWorkingSet64 / 1048576.0);
        });
    }
}
