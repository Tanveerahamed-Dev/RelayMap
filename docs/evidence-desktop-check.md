# Check a native RelayMap evidence workflow

An offline CLI and readable HTML do not establish that the native app
can open, save and reopen a project. Use this explicit synthetic check
on an authorized local computer after you verify the exact build.

~~~powershell
relaymap evidence-desktop-check
# Alternative on the Python entry source:
python -B -m windows.entry --check-evidence-desktop
~~~

It uses temporary fictional input, not customer captures. It checks that
the real app-owned Tk controls create a review, export a separately
pinned ZIP and refuse an incorrect pin. It closes the first window and
uses a fresh Tk owner to reopen the moved project and verify the same
three recorded and three held questions. These two Tk owners run in
the same process. The check does not connect to equipment or use a browser.

A usable local Tk display is required. Exit **0** means the scripted
steps completed; exit **1** means **unavailable** or **failed** with a
reason. A no-display check does not count as a native pass. The receipt
distinguishes the Windows Tk backend from other hosts. If a worker cannot
finish promptly on an interrupted check, the receipt marks an isolated
incomplete synthetic fixture rather than deleting files while it writes.

Do a separate manual quality check under a standard Windows account.
Test fresh launch, keyboard access, dialog sizing and responsiveness,
close/reopen in two processes and the desired no-admin package.
The synthetic probe does not certify an installer, native code signing,
production access or equipment behavior.
