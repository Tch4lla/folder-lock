# Folder Lock

Right-click a folder on Windows, lock it, and open it again only with your password.

The folder is encrypted, not just hidden: `Photos` becomes a single file, `Photos.flock`. It works on Windows Home and needs no admin rights, downloads or other software.

![The Lock folder window, asking for a new password](screenshots/lock.png)

> [!WARNING]
> If you lose both your password and your recovery key, your files are gone. Nobody can recover them.
> This is a personal project and its security has not been independently reviewed. Keep a backup of anything important.

## Install

You need 64-bit Windows 10 or 11 (tested only on Windows 11). The installer builds the program from source with the compiler already in Windows.

1. Download this repository (**Code > Download ZIP**) and extract it to a folder where it can stay. The menu entry points there.
2. Open PowerShell in that folder and run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```

It changes only your own Windows account. To remove the menu entry, run `uninstall.ps1` the same way. Unlock your folders first, or reinstall later to open them.

## Lock a folder

1. Right-click the folder and choose **Show more options > Lock folder** (on Windows 10, **Lock folder** is in the first menu).

   <img src="screenshots/right-click-menu.png" width="300" alt="The right-click menu of a folder, with Lock folder highlighted">

2. Use a password you have used before, or create a new one.
3. The first time, save your personal recovery key. It is shown only once. The key below is a sample.

![The recovery key window, with buttons to print or save the key](screenshots/recovery-key.png)

The original is deleted only after the encrypted copy has been read back from the drive and compared with it.

![The progress window while a folder is being encrypted](screenshots/progress.png)

Desktop, Documents, Pictures, Videos, Music and Downloads stay where they are, because Windows needs them. Their contents are locked into one file inside, such as `Documents\Documents.flock`. Programs that keep files there, such as games, will not find them until you unlock.

## Unlock a folder

Double-click the `.flock` file and type the password. Choose **Forgot password?** to use your recovery key instead. The folder stays unlocked until you lock it again.

![The Unlock folder window, with a Forgot password link](screenshots/unlock.png)

## If something goes wrong

- **Interrupted by a crash or power cut:** open Folder Lock again. A complete copy, original or encrypted, is kept at every stage, and the program puts back the original or offers to finish.
- **Damaged `.flock` file:** the program offers to save whatever it can still read into a separate folder, and keeps the damaged file.
- **Lost recovery key:** run `FolderLock.exe` to create a new one. It works only for folders you lock from then on.

## Limits

- Locking needs free space about equal to the folder's size.
- Deleted originals are not wiped, so forensic tools may still find traces. Backups and cloud copies are not touched.
- The locked folder's own name stays visible. The names of the files inside do not.
- Someone without the password cannot read a `.flock` file, but can still delete it.
- Custom file permissions and alternate data streams are not kept.
- Folders containing symbolic links are refused. Junctions are kept as links.

## How it works

| Part | Method |
|---|---|
| File contents and names | AES-256-CBC, with a new random key for every lock |
| Tamper and damage check | HMAC-SHA256 over the whole file |
| Password | PBKDF2-SHA256, 600,000 rounds, random salt |
| Recovery key | ECDH P-256. The PC keeps only the public half, which cannot unlock anything |

There is no master key or back door. `settings.txt`, created beside the program, holds salted password fingerprints and the public half of the recovery key. Do not share it. You can still unlock folders without it.

## Tests

```powershell
Start-Process .\FolderLock.exe --selftest -Wait -PassThru | Select-Object ExitCode
```

An exit code of 0 means every test passed. The tests use temporary folders only, and cover wrong passwords, tampering, damaged files, cancelling, and force-closing the program partway through.

## License

[MIT](LICENSE)
