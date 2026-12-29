// The windows, and the entry point.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Printing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

class Dialog : Form
{
    protected readonly FlowLayoutPanel Body = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(14) };
    protected int Wide { get { return Font.Height * 26; } }

    public Dialog(string title)
    {
        Text = title;
        Font = SystemFonts.MessageBoxFont;
        AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink;
        FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        Icon = SystemIcons.Shield;
        Controls.Add(Body);
        // Started from Explorer, so Windows may otherwise open it behind other windows.
        Shown += (s, e) => { TopMost = true; Activate(); TopMost = false; };
    }

    protected T Add<T>(T c) where T : Control { c.Margin = new Padding(3, 4, 3, 4); Body.Controls.Add(c); return c; }
    protected Label Say(string text) { return Add(new Label { Text = text, AutoSize = true, MaximumSize = new Size(Wide, 0), UseMnemonic = false }); }
    protected TextBox Secret(string name) { return Add(new TextBox { Width = Wide, UseSystemPasswordChar = true, AccessibleName = name }); }

    protected Button Buttons(string ok, EventHandler onOk)
    {
        var row = Add(new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, MinimumSize = new Size(Wide, 0) });
        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        var go = new Button { Text = ok, AutoSize = true };
        go.Click += onOk;
        row.Controls.Add(cancel); row.Controls.Add(go);
        AcceptButton = go; CancelButton = cancel;
        go.TabIndex = 0; cancel.TabIndex = 1;
        return go;
    }
}

class LockDialog : Dialog
{
    public string Password;

    public LockDialog(string folder, bool inPlace) : base("Lock folder")
    {
        Say("Lock \"" + Path.GetFileName(folder) + "\"");
        if (inPlace)
            Say("Everything inside this folder will be locked into one file. The folder itself stays, because Windows needs it.\n\n"
                + "Until you unlock it, programs that keep things here (game saves, projects, settings) will not find them.");
        var existing = Add(new RadioButton { Text = "Use an &existing password", AutoSize = true, Enabled = Settings.HasPasswords, Checked = Settings.HasPasswords });
        var fresh = Add(new RadioButton { Text = "Create a &new password", AutoSize = true, Checked = !Settings.HasPasswords });
        Say("Password");
        var first = Secret("Password");
        var againLabel = Say("Type it again");
        var again = Secret("Type the password again");
        var hint = Say("Longer is safer: several unrelated words work well.");
        var show = Add(new CheckBox { Text = "&Show password", AutoSize = true });
        show.CheckedChanged += (s, e) => first.UseSystemPasswordChar = again.UseSystemPasswordChar = !show.Checked;
        EventHandler sync = (s, e) => againLabel.Visible = again.Visible = hint.Visible = fresh.Checked;
        fresh.CheckedChanged += sync;
        sync(null, null);
        Buttons("Lock", (s, e) =>
        {
            string problem = null;
            UseWaitCursor = true; Cursor.Current = Cursors.WaitCursor;
            if (first.Text == "") problem = "Type a password.";
            else if (fresh.Checked && first.Text != again.Text) problem = "The two passwords are different.";
            else if (existing.Checked && !Settings.Knows(first.Text)) problem = "That does not match a password you have used before.\n\nCheck for typing mistakes, or choose \"Create a new password\".";
            UseWaitCursor = false;
            if (problem != null) { Ui.Warn(this, problem); first.Focus(); first.SelectAll(); return; }
            Password = first.Text;
            DialogResult = DialogResult.OK;
        });
        ActiveControl = first;
    }
}

class UnlockDialog : Dialog
{
    public byte[] Keys;

    public UnlockDialog(string file, Header header) : base("Unlock folder")
    {
        Say("Unlock \"" + Path.GetFileNameWithoutExtension(file) + "\"");
        var label = Say("Password");
        var box = Secret("Password or recovery key");
        var show = Add(new CheckBox { Text = "&Show", AutoSize = true });
        show.CheckedChanged += (s, e) => box.UseSystemPasswordChar = !show.Checked;
        var forgot = Add(new LinkLabel { Text = "Forgot password?", AutoSize = true });
        bool recovery = false;
        forgot.LinkClicked += (s, e) =>
        {
            recovery = !recovery;
            label.Text = recovery ? "Recovery key (dashes and capitals do not matter)" : "Password";
            forgot.Text = recovery ? "Use the password instead" : "Forgot password?";
            box.Clear(); show.Checked = recovery; box.Focus();
        };
        Buttons("Unlock", (s, e) =>
        {
            Cursor.Current = Cursors.WaitCursor;
            try { Keys = recovery ? header.KeysFromRecovery(box.Text) : header.KeysFromPassword(box.Text); DialogResult = DialogResult.OK; }
            catch (WrongKey x) { Ui.Warn(this, x.Message); box.Focus(); box.SelectAll(); }
        });
        ActiveControl = box;
    }
}

class RecoveryDialog : Dialog
{
    public RecoveryDialog(string code) : base("Your recovery key")
    {
        Say("This key opens your locked folders if you forget a password. It is shown only once, so print it or save it now.\n\n"
            + "Keep it away from this PC, such as on paper or a USB stick. Anyone who has it can open your folders. Do not keep it inside a folder you lock.");
        Add(new TextBox { Text = code, ReadOnly = true, Multiline = true, Width = Wide, Height = Font.Height * 3 + 8, Font = new Font("Consolas", Font.Size + 2), AccessibleName = "Recovery key", TabStop = false });
        string page = "Folder Lock recovery key\r\nCreated " + DateTime.Now.ToString("d MMMM yyyy") + "\r\n\r\n" + code
            + "\r\n\r\nTo use it: double-click the locked file, then choose \"Forgot password?\".\r\nAnyone who has this key can open your locked folders.\r\n";
        var row = Add(new FlowLayoutPanel { AutoSize = true });
        var print = new Button { Text = "&Print...", AutoSize = true };
        var save = new Button { Text = "&Save to a file...", AutoSize = true };
        row.Controls.Add(print); row.Controls.Add(save);
        print.Click += (s, e) => Ui.Try(this, () =>
        {
            using (var doc = new PrintDocument { DocumentName = "Folder Lock recovery key" })
            using (var pick = new PrintDialog { Document = doc, UseEXDialog = true })
            {
                doc.PrintPage += (o, a) => { using (var f = new Font("Consolas", 11)) a.Graphics.DrawString(page, f, Brushes.Black, a.MarginBounds); };
                if (pick.ShowDialog(this) == DialogResult.OK) doc.Print();
            }
        });
        save.Click += (s, e) => Ui.Try(this, () =>
        {
            using (var pick = new SaveFileDialog { FileName = "Folder Lock recovery key.txt", Filter = "Text file|*.txt" })
                if (pick.ShowDialog(this) == DialogResult.OK) File.WriteAllText(pick.FileName, page);
        });
        Say("To confirm you have it, type the last 5 characters:");
        var check = Add(new TextBox { Width = Font.Height * 8, AccessibleName = "Last 5 characters of the recovery key" });
        Buttons("I have saved it", (s, e) =>
        {
            if (check.Text.Trim().Equals(code.Substring(code.Length - 5), StringComparison.OrdinalIgnoreCase)) DialogResult = DialogResult.OK;
            else { Ui.Warn(this, "Those are not the last 5 characters of the key."); check.Focus(); check.SelectAll(); }
        });
        ActiveControl = check;
    }
}

class ProgressDialog : Dialog
{
    public Exception Error;
    bool finished;

    public ProgressDialog(string title, Action<Progress> work) : base(title)
    {
        var p = new Progress();
        var stage = Say("Starting");
        var bar = Add(new ProgressBar { Width = Wide, Maximum = 1000 });
        var cancel = Add(new Button { Text = "Cancel", AutoSize = true });
        cancel.Click += (s, e) => { p.Cancel = true; cancel.Enabled = false; };
        FormClosing += (s, e) => { if (!finished && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; if (p.CanCancel) p.Cancel = true; } };
        var timer = new System.Windows.Forms.Timer { Interval = 100 };
        timer.Tick += (s, e) =>
        {
            stage.Text = p.Cancel && p.CanCancel ? "Cancelling and putting things back" : p.Stage;
            bar.Value = (int)Math.Min(1000, Math.Max(0, 1000.0 * p.Done / p.Total));
            cancel.Enabled = p.CanCancel && !p.Cancel;
        };
        timer.Start();
        Shown += (s, e) => new Thread(() =>
        {
            try { work(p); } catch (Exception x) { Error = x; }
            BeginInvoke(new Action(() => { finished = true; timer.Dispose(); Close(); }));
        }).Start();
    }
}

class HomeDialog : Dialog
{
    public HomeDialog() : base("Folder Lock")
    {
        Say("To lock a folder, right-click it, choose \"Show more options\", then \"Lock folder\".\n\nTo unlock, double-click the .flock file.");
        Say(Settings.RecoveryPub == null ? "You will get a recovery key the first time you lock a folder."
            : "Lost your recovery key? You can create a new one. It works for folders you lock from now on. Older locked folders still need their password or the old key.");
        var b = Add(new Button { Text = "Create a new recovery key", AutoSize = true, Enabled = Settings.RecoveryPub != null });
        b.Click += (s, e) => { if (Ui.NewRecoveryKey()) MessageBox.Show(this, "Your new recovery key is ready.", Text); };
    }
}

static class Ui
{
    const string Title = "Folder Lock";
    public static void Warn(IWin32Window owner, string text) { MessageBox.Show(owner, text, Title, MessageBoxButtons.OK, MessageBoxIcon.Warning); }

    public static void Try(IWin32Window owner, Action a) { try { a(); } catch (Exception e) { Warn(owner, e.Message); } }

    public static bool NewRecoveryKey()
    {
        byte[] pub, priv;
        Crypto.NewPair(out pub, out priv);
        using (var d = new RecoveryDialog(Crypto.ToCode(priv))) if (d.ShowDialog() != DialogResult.OK) return false;
        Settings.SetRecovery(pub);
        return true;
    }

    // Runs with a progress window. Cancelling is not an error; it returns false.
    static bool Run(string title, Action<Progress> work)
    {
        using (var d = new ProgressDialog(title, work))
        {
            d.ShowDialog();
            if (d.Error is OperationCanceledException) return false;
            if (d.Error is UserError) throw d.Error;
            if (d.Error != null) throw new UserError(d.Error.Message.Replace(@"\\?\", ""));
            return true;
        }
    }

    static void Tell(string message) { if (message != null) MessageBox.Show(message, Title, MessageBoxButtons.OK, MessageBoxIcon.Information); }

    static void RecoverPending()
    {
        foreach (var entry in Settings.Pending.ToList())
        {
            var stem = entry.Substring(2);
            try { Run(Title, p => { if (Engine.Recover(stem, entry[0] == '1', p)) Settings.RemovePending(stem); }); }
            catch (UserError e) { Warn(null, "An earlier run was interrupted.\n\n" + e.Message); }
        }
    }

    static void LockFolder(string folder)
    {
        if (folder.EndsWith(Engine.Orig, StringComparison.OrdinalIgnoreCase))
        {
            // Only reached if settings.txt was lost; otherwise RecoverPending already dealt with it.
            var stem = folder.Substring(0, folder.Length - Engine.Orig.Length);
            var parent = Path.GetDirectoryName(stem);
            bool within = Engine.IsStandard(parent) && Path.GetFileName(parent).Equals(Path.GetFileName(stem), StringComparison.OrdinalIgnoreCase);
            if (Directory.Exists(folder)) Run(Title, p => Engine.Recover(stem, within, p));
            Tell(Directory.Exists(folder) ? "This was left by an interrupted lock. Open the .flock file beside it to finish." : "An earlier lock was interrupted. Your original files have been put back.");
            return;
        }
        var no = Engine.Refuse(folder);
        if (no != null) throw new UserError(no);
        bool inPlace = Engine.IsStandard(folder);
        if (File.Exists(Engine.StemFor(folder, inPlace) + Engine.Ext)) throw new UserError("This folder already has a locked file:\n" + Engine.StemFor(folder, inPlace) + Engine.Ext);

        string password;
        using (var d = new LockDialog(folder, inPlace)) { if (d.ShowDialog() != DialogResult.OK) return; password = d.Password; }
        if (Settings.RecoveryPub == null && !NewRecoveryKey()) return;
        Settings.Remember(password);
        string message = null;
        Run("Locking " + Path.GetFileName(folder), p => message = Engine.Lock(folder, inPlace, password, Settings.RecoveryPub, p));
        Tell(message);
    }

    static void UnlockFile(string file)
    {
        if (!file.EndsWith(Engine.Ext, StringComparison.OrdinalIgnoreCase)) throw new UserError("Locked files end in .flock.");
        var header = Header.Read(file);
        bool finish = false;
        if (Engine.HasLeftovers(file))
        {
            var a = MessageBox.Show("Locking this folder was interrupted, so some unencrypted files are still on the drive.\n\nFinish locking it now?\n\nYes: remove them and keep the folder locked.\nNo: unlock the folder.",
                Title, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (a == DialogResult.Cancel) return;
            finish = a == DialogResult.Yes;
        }
        byte[] keys;
        using (var d = new UnlockDialog(file, header)) { if (d.ShowDialog() != DialogResult.OK) return; keys = d.Keys; }
        string message = null;
        try
        {
            if (finish) Run("Finishing", p => Engine.FinishLocking(file, header, keys, p));
            else Run("Unlocking " + Path.GetFileNameWithoutExtension(file), p => message = Engine.Unlock(file, header, keys, p));
        }
        catch (Damaged e)
        {
            if (MessageBox.Show(e.Message + "\n\nSave whatever can still be read into a separate folder? The locked file will be kept.", Title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Run("Recovering files", p => message = Engine.Salvage(file, header, keys, p));
        }
        Tell(message);
    }

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length > 0 && args[0].StartsWith("--selftest")) return SelfTest.Run(args);
        Native.SetProcessDPIAware();
        Application.EnableVisualStyles();
        bool mine;
        using (var one = new Mutex(false, "FolderLock"))
        {
            try { mine = one.WaitOne(0); } catch (AbandonedMutexException) { mine = true; }
            if (!mine) { Warn(null, "Folder Lock is already open. Finish there first, then try again."); return 1; }
            try
            {
                Settings.Load();
                RecoverPending();
                if (args.Length == 2 && args[0] == "lock") LockFolder(Path.GetFullPath(args[1]).TrimEnd('\\'));
                else if (args.Length == 2 && args[0] == "unlock") UnlockFile(Path.GetFullPath(args[1]));
                else new HomeDialog().ShowDialog();
                return 0;
            }
            catch (Exception e) { Warn(null, e.Message.Replace(@"\\?\", "")); return 1; }
            finally { one.ReleaseMutex(); }
        }
    }
}
