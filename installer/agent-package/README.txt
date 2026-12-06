NetShield Agent
===============
Checks the security of THIS computer: Windows Firewall, SMBv1, Remote Desktop, UAC, Defender, updates, auto sign-in,
installed software and every listening network port with the program that owns it. It is read-only: it changes nothing,
installs nothing and needs no .NET or Python on this PC.

HOW TO USE
 1. Copy this whole folder to the computer (a USB stick is fine).
 2. Double-click  Scan-This-PC.bat   (accept the Windows administrator prompt).
 3. The report opens: Results\<computer>-<time>\report.html  (and result.json for tools).

OTHER FILES
 netshield-agent.exe    the program itself. From a command prompt: netshield-agent --help

COMPARE BEFORE AND AFTER YOU FIX THINGS
 netshield-agent compare Results\<before>\result.json Results\<after>\result.json

Only run it on computers you own or are authorised to assess. Results contain the computer's installed software and open ports:
keep them private.
