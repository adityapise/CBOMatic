# Start here: your first scan, step by step

This page is for everyone. You do not need to be an engineer. You type **one line**; the rest is clicking.

- **Time:** about 10 minutes.
- **You need:** a Windows 10 or 11 computer (64-bit) and an internet connection for the download.
- **You do not need:** admin rights, Java, an account or money.
- **Your app stays private.** The scan runs on your computer and sends nothing.

New words: an **APK** is the file of an Android app. A **CBOM** is a list of the cryptography (locks and keys) inside
an app. Banks ask app suppliers for this list.

## Step 1: Download two files

Click each link. Your browser saves the files in your **Downloads** folder.

1. The tool: [cbomatic-0.2.0-windows-x64.zip](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/cbomatic-0.2.0-windows-x64.zip) (83 MB)
2. A practice app: [demo-bank-r8-universal.apk](https://github.com/adityapise/CBOMatic/raw/main/fixtures/bin/demo-bank-r8-universal.apk) (2 MB)

The practice app is a made-up bank app. We built it for testing, with mistakes in it on purpose. You do not install it.
If the browser warns about this file type, choose **Keep**.

## Step 2: Unblock the zip file

Windows marks files from the internet. Take the mark away first, so that Windows does not stop the tool later.

1. Open the **Downloads** folder.
2. Right-click `cbomatic-0.2.0-windows-x64.zip` and choose **Properties**.
3. If you see a box **Unblock** at the bottom, tick it. If there is no such box, that is fine.
4. Click **OK**.

## Step 3: Unzip it

1. Right-click the zip file again and choose **Extract All...**
2. Click **Extract**. This can take a minute.
3. A folder opens. Inside it is another folder, `cbomatic-0.2.0-windows-x64`. Open it.

You are in the right place when you see the folders `bin`, `examples`, `lib` and `runtime`.

## Step 4: Open the black window

1. Click once on the empty part of the **address bar** at the top of this folder window. The text turns blue.
2. Type `cmd` and press **Enter**.

A black window opens. Here you type the one line. You cannot break anything with it.

## Step 5: Scan the practice app

1. In the black window, type this, **with a space at the end**. Do not press Enter yet.

   ```text
   bin\cbomatic scan
   ```

2. Drag the file `demo-bank-r8-universal.apk` from your Downloads folder into the black window and let go. Its name
   appears after your text.
3. Now press **Enter** and wait. The practice app takes less than a minute on most computers.

It worked when the last lines contain this:

```text
exit 0 - OK: the scan finished and no check failed
```

A line that starts with `CBM-W003` is normal here. It says that a small part of the code could not be read.

## Step 6: Look at the result

1. Go back to the folder window from step 3. There is a new folder: `cbomatic-out`. Open it.
2. Open the folder inside it. Its name starts with `dev.droidcbom.demobank`.
3. Double-click these files:

| Open this | What it is |
|---|---|
| `READ-ME-FIRST.txt` | what to send, what is still empty, what the scan could not see |
| `internal` > `report.html` | the report for your own team: what was found and what to do |
| `submission` > `submission.html` | the page for the bank |

The practice app has 1 critical and 2 high findings. They are there on purpose.

**Well done. That was a complete scan.**

## Step 7: Scan your own app

1. Ask your app team for the **release APK**. If the app gets a protection tool (a "protector") at the end, ask for the
   file from **before** that step. More: [Which file to scan](which-file.md).
2. Do steps 4 and 5 again with your own file.
3. Scan only apps that you own or are allowed to check.

A large app can take several minutes. An app made with Flutter or React Native normally ends with `exit 5`. That is
expected: the tool cannot read the main code of these apps (of React Native code it reads only calls into known builds of
three libraries in Hermes bytecode), and it says so.

## Step 8: Prepare the files for the bank

1. Open `READ-ME-FIRST.txt` and read the part **OPEN ITEMS**. An app file cannot show everything, for example your
   company name. Your team fills in these fields: [The supplement file](supplement.md).
2. Open `submission.html`, print it or save it as a PDF, and let the right person sign the last page.
3. Send only files from the folder `submission`. Keep the folder `internal` in your company.
4. Need a letter? Use the [cover letter template](cover-letter-template.md).

CBOMatic helps you to make the list. It does not decide whether a bank accepts it.

## If something does not work

| What you see | What to do |
|---|---|
| `'bin\cbomatic' is not recognized` or `The system cannot find the path specified` | The black window is in the wrong folder. Close it. Open the folder where you see `bin` and `lib`, then do step 4 again. |
| `Windows protected your PC`, or a message from your company's IT | Do not go around it on a company computer. Give your IT team the [security pack](security-pack.md) and the checksum file below. |
| Dragging the file does nothing | Right-click the app file, choose **Copy as path**, then right-click in the black window to paste it. |
| `exit 2`, `exit 3` or `exit 4`, or a code such as `CBM-E002` | Look up the code: [Exit codes and messages](exit-codes.md). |
| `exit 5` | The scan worked, but a large part of the app could not be read. See [Reading your results](reading-results.md). |
| You are still stuck | Write to cbomatic@gmail.com or ask in [Discussions](../../../discussions). Tell us the step and the message. **Never send your app or its report.** |

## Extra: check that the download is genuine

This step is optional at home. Many companies ask for it. It compares a fingerprint of your file with the one we
published.

1. Download the fingerprints: [SHA256SUMS.txt](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/SHA256SUMS.txt)
2. Open the **Downloads** folder, click on the address bar, type `cmd` and press **Enter**.
3. Copy this line, right-click in the black window to paste it, and press **Enter**:

   ```text
   certutil -hashfile cbomatic-0.2.0-windows-x64.zip SHA256
   ```

4. Open `SHA256SUMS.txt`. Find the line that ends with `cbomatic-0.2.0-windows-x64.zip`. The long code in front of it
   must be the same as the code in the black window. If it is different, delete the zip and download it again.

## To remove the tool

Delete the folder from step 3 and the zip file. Also delete the folder `%LOCALAPPDATA%\cbomatic` if it exists: type that
name into the address bar of a folder window to find it. Nothing else was installed.

## Linux and Mac

- **Linux:** follow the [Linux steps in the README](../README.md#quickstart-linux).
- **Mac:** not tested yet. Please use a Windows or Linux computer.
